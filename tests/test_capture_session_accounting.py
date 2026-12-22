from __future__ import annotations
from pathlib import Path
from types import SimpleNamespace
import json,multiprocessing as mp,os,socket,struct,subprocess,sys,time,tempfile
from packet_audit.capture import PcapyLiveSource,CaptureStats,CaptureError
from packet_audit.config import AuditConfig
from packet_audit.models import CapturedPacket
from packet_audit.supervisor import AuditSupervisor

ROOT=Path(tempfile.mkdtemp(prefix='packet-audit-accounting-'))

class FakeHandle:
    def __init__(self,received=257,dropped=0):
        self.phase='initial';self.filters=[];self.received=received;self.dropped=dropped
        self.remaining=received-dropped;self.closed=False;self.regress=False
    def activate(self):pass
    def set_snaplen(self,v):pass
    def set_promisc(self,v):pass
    def set_timeout(self,v):pass
    def set_buffer_size(self,v):pass
    def setfilter(self,v):self.filters.append(v);self.phase='reject' if v=='len = 0' else 'real'
    def setnonblock(self,v):self.nonblock=v
    def getnonblock(self):return self.nonblock
    def datalink(self):return 1
    def stats(self):
        if self.regress:return (15,0,0)
        return (16,3,2) if self.phase=='reject' else (16+self.received,3+self.dropped,2)
    def next(self):
        if self.phase=='reject' or self.remaining==0:return None,b''
        self.remaining-=1
        return SimpleNamespace(getts=lambda:(1,0),getcaplen=lambda:1,getlen=lambda:1),b'x'
    def close(self):self.closed=True

def fake_source_tests():
    out=[]
    for received,dropped in ((257,0),(10000,8635)):
        h=FakeHandle(received,dropped)
        s=PcapyLiveSource('synthetic0',read_timeout_ms=1,bpf='udp port 65000',pcapy_module=SimpleNamespace(create=lambda _:h))
        records=[]
        while b:=s.read_batch():records.extend(b)
        stats=s.stats();context=s.statistics_context()
        assert len(records)==received-dropped
        assert stats.received==received and stats.dropped==dropped and stats.interface_dropped==0
        assert context['pre_session_raw_counters']=={'received':16,'dropped':3,'interface_dropped':2}
        assert h.filters==['len = 0','udp port 65000']
        h.regress=True;assert s.stats().received is None
        s.close();assert h.closed
        out.append({'received':received,'dropped':dropped,'delivered':len(records),'raw_baseline':context['pre_session_raw_counters']})
    return out

def checksum(data):
    if len(data)%2:data+=b'\0'
    value=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while value>>16:value=(value&65535)+(value>>16)
    return (~value)&65535

def frame(index=0,*,arp=False,reverse=False,payload_size=16):
    cap=bytes.fromhex('020000cc0001');peer=bytes.fromhex('020000cc0002')
    dst,src=(peer,cap) if reverse else (cap,peer)
    if arp:return dst+src+b'\x08\x06'+bytes(46)
    payload=(b'SYNTHETIC-ONLY-'+str(index).encode()).ljust(payload_size,b'x')
    udp=struct.pack('!HHHH',44001,65000,8+len(payload),0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),index%65536,0,64,17,0,socket.inet_aton('198.18.0.11'),socket.inet_aton('198.19.0.2'))
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return dst+src+b'\x08\x00'+ip+udp

class TailSource:
    offline=False;datalink=1;eof=False
    def __init__(self,supervisor,count,received,dropped):
        self.supervisor=supervisor;self.remaining=count;self.total=count;self.received=received;self.dropped=dropped;self.closed=False
    def read_batch(self):
        if self.remaining==self.total:self.supervisor.request_stop()
        take=min(self.remaining,128);records=[]
        for _ in range(take):
            index=self.total-self.remaining+1;raw=frame(index)
            records.append(CapturedPacket(session_id=self.supervisor.session_id,packet_id=index,timestamp_ns=1_000_000_000+index,
              interface='qa0',datalink=1,captured_length=len(raw),wire_length=len(raw),raw=raw));self.remaining-=1
        if not records:time.sleep(.01)
        return records
    def stats(self):
        assert not self.closed,'final code queried counters after close instead of using its snapshot'
        return CaptureStats(self.received,self.dropped,0)
    def close(self):self.closed=True

def supervisor_case(label,count,received,dropped):
    output=ROOT/(label+'-'+str(time.time_ns()));output.mkdir(mode=0o700)
    cfg=AuditConfig(interface='qa0',workers=1,read_timeout_ms=1,raw_capture_enabled=False,
      output_jsonl=output/'findings.jsonl',operational_jsonl=output/'operations.jsonl')
    supervisor=AuditSupervisor(cfg)
    source=TailSource(supervisor,count,received,dropped);supervisor._source=lambda:source
    report=supervisor.run()
    assert report['captured_packets']==count and report['worker_packets_processed']==count
    assert source.closed and not mp.active_children()
    if count==received-dropped and dropped==0:
        assert report['verdict']=='complete',report['incomplete_reasons']
        assert report['capture_stop_drain']['outcome']=='accounted'
    else:
        assert report['verdict']=='incomplete'
        if dropped:assert any('dropped' in x for x in report['incomplete_reasons'])
        else:assert report['capture_stop_drain']['outcome']=='deadline_unresolved'
    return {k:report[k] for k in ('verdict','captured_packets','libpcap_received','libpcap_dropped','capture_stop_drain','incomplete_reasons')}

def live_tests():
    import pcapy
    results=[]
    outgoing=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);outgoing.bind(('qa-cap',0))
    incoming=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);incoming.bind(('qa-send',0))
    class Proxy:
        def __init__(self,h):self.h=h
        def __getattr__(self,k):return getattr(self.h,k)
        def activate(self):
            value=self.h.activate()
            for n in range(16):incoming.send(frame(n,arp=True))
            time.sleep(.01)
            return value
    module=SimpleNamespace(create=lambda name:Proxy(pcapy.create(name)))
    for count,overflow in ((257,False),(10000,True)):
        source=PcapyLiveSource('qa-cap',read_timeout_ms=10,buffer_mb=1,batch_size=128,
           bpf='not ether src 02:00:00:cc:00:01 and udp port 65000',pcapy_module=module)
        for n in range(17):outgoing.send(frame(n,reverse=True))
        for n in range(count):incoming.send(frame(n,payload_size=512 if overflow else 16))
        if overflow:time.sleep(.2)
        total=0;deadline=time.monotonic()+2
        while time.monotonic()<deadline:
            total+=len(source.read_batch());stats=source.stats()
            if stats.received==count and total+stats.dropped==count:break
        metadata=source.statistics_context();source.close()
        assert stats.received==count,(stats,count,metadata)
        assert total+stats.dropped==count,(total,stats)
        assert metadata['pre_session_raw_counters']['received']>=16
        assert (stats.dropped>0) if overflow else (stats.dropped==0 and total==257)
        results.append({'expected':count,'delivered':total,'dropped':stats.dropped,'accounting':metadata})
    outgoing.close();incoming.close();print(json.dumps(results))

def suite():
    results={'source_fake':fake_source_tests(),
      'stop_tail_257':supervisor_case('tail',257,257,0),
      'unresolved_deadline':supervisor_case('unresolved',3,100,0),
      'real_drop_negative':supervisor_case('drop',3,10,7)}
    ns='codex-pa-qa-'+str(os.getpid())
    def run(*args):subprocess.run(args,check=True,capture_output=True,text=True)
    try:
        run('ip','netns','add',ns)
        run('ip','netns','exec',ns,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=1')
        run('ip','-n',ns,'link','add','qa-cap','type','veth','peer','name','qa-send')
        for interface,mac in (('qa-cap','02:00:00:cc:00:01'),('qa-send','02:00:00:cc:00:02')):
            run('ip','-n',ns,'link','set',interface,'address',mac)
            run('ip','-n',ns,'link','set',interface,'up')
        live=subprocess.run(['ip','netns','exec',ns,sys.executable,str(__file__),'--live'],capture_output=True,text=True,timeout=15)
        assert live.returncode==0,(live.stdout,live.stderr)
        results['live_veth']=json.loads(live.stdout)
    finally:
        subprocess.run(['ip','netns','del',ns],check=False,capture_output=True)
    (ROOT/'accounting-test-results.json').write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(results,indent=2))

def test_pre_session_counter_normalization_and_real_drops():
    fake_source_tests()

def test_stop_drains_every_returned_and_pending_batch():
    supervisor_case('tail',257,257,0)

def test_stop_deadline_preserves_unresolved_verdict():
    supervisor_case('unresolved',3,100,0)

def test_accounted_real_drop_remains_incomplete():
    supervisor_case('drop',3,10,7)

if __name__=='__main__':
    if '--live' in sys.argv:live_tests()
    else:suite()
