from __future__ import annotations
import copy,importlib.util,json,random,sys
from pathlib import Path
from packet_audit.models import FlowKey
import packet_audit.detectors as old

ROOT=Path(__file__).resolve().parent
new=old
_reference_namespace=dict(vars(old))
exec('def _reference_scanner_gate(\n        self,\n        ctx: _ScanContext,\n        state: _FlowState,\n        scanner_name: str,\n    ) -> bool:\n        """Cheap signature/port gates before allocating a scanner window."""\n\n        if not ctx.data:\n            return False\n        ports = _ports(ctx.flow)\n        if scanner_name == "_scan_cards":\n            return True\n        if scanner_name == "_scan_ntlm_raw":\n            start, end = self._scanner_range(ctx, state, scanner_name, 16)\n            return state.ntlm_pending.get(ctx.direction, False) or ctx.data.find(\n                b"NTLMSSP\\x00", start, end\n            ) >= 0\n        if scanner_name == "_scan_ntlm_encoded":\n            return bool(ports & {25, 110, 143, 587})\n        if scanner_name == "_scan_cleartext":\n            return bool(ports & {5432, 6379}) and not ctx.is_datagram\n        if scanner_name == "_scan_socks5":\n            return 1080 in ports and not ctx.is_datagram\n        if scanner_name == "_scan_mqtt":\n            if state.mqtt_connect_done or ctx.is_datagram:\n                return False\n            source, destination = (\n                (ctx.flow.endpoint_a, ctx.flow.endpoint_b)\n                if ctx.direction == 0 else (ctx.flow.endpoint_b, ctx.flow.endpoint_a)\n            )\n            return destination.port == 1883 and source.port != 1883\n        if scanner_name == "_scan_http":\n            if state.http_pending.get(ctx.direction, False):\n                return True\n            start, end = self._scanner_range(ctx, state, scanner_name, 256)\n            probe = bytes(ctx.data[start:end]).lower()\n            if not any(token in probe for token in _HTTP_GATE_LITERALS):\n                return False\n            return _HTTP_GATE_RE.search(ctx.data, start, end) is not None\n        if scanner_name == "_scan_line_protocols":\n            if (\n                ctx.direction in state.smtp_pending\n                or ctx.direction in state.imap_pending\n                or state.line_pending.get(ctx.direction, False)\n            ):\n                return True\n            start, end = self._scanner_range(ctx, state, scanner_name, 128)\n            return _LINE_GATE_RE.search(ctx.data, start, end) is not None\n        if scanner_name == "_scan_ldap":\n            if ports & {389, 636, 3268, 3269}:\n                return True\n            start, end = self._scanner_range(ctx, state, scanner_name, 64)\n            return ctx.data.find(b"\\x60", start, end) >= 0\n        if scanner_name == "_scan_mssql":\n            if state.tls_opaque_seen:\n                return False\n            if 1433 in ports:\n                return True\n            start, end = self._scanner_range(ctx, state, scanner_name, 8)\n            return ctx.data.find(b"\\x10", start, end) >= 0\n        if scanner_name == "_scan_kerberos":\n            if ports & {88, 464}:\n                return True\n            start, end = self._scanner_range(ctx, state, scanner_name, 8)\n            return ctx.data.find(b"\\x6a", start, end) >= 0\n        if scanner_name == "_scan_generic_secrets":\n            if state.generic_pending.get(ctx.direction, False):\n                return True\n            start, end = self._scanner_range(ctx, state, scanner_name, 512)\n            probe = bytes(ctx.data[start:end]).lower()\n            if any(token in probe for token in _GENERIC_STRONG_PREFIXES):\n                return True\n            if _GENERIC_NAMED_GATE_RE.search(probe) is not None:\n                return True\n            # A segmented compact JWT can have its first dot beyond the\n            # ordinary gate lookback. Search the current bounded text line.\n            jwt_start, _ = self._scanner_range(ctx, state, scanner_name, _MAX_LINE + 128)\n            cursor = state.scan_cursors.get((ctx.direction, scanner_name), ctx.base_offset)\n            new_start = max(0, min(cursor, ctx.base_offset + len(ctx.data)) - ctx.base_offset)\n            previous_newline = ctx.data.rfind(b"\\n", jwt_start, new_start)\n            jwt_start = max(jwt_start, previous_newline + 1)\n            if (ctx.data.count(b".", jwt_start) >= 2\n                    and _JWT_CANDIDATE_RE.search(ctx.data, jwt_start) is not None):\n                return True\n            if self.sensitive_fields != _SENSITIVE_FIELDS:\n                return any(name.encode("utf-8", "ignore") in probe for name in self.sensitive_fields)\n            return False\n        if scanner_name == "_scan_pem_private_keys":\n            start, end = self._scanner_range(ctx, state, scanner_name, 64)\n            return (\n                state.pem_pending.get(ctx.direction, False)\n                or ctx.data.find(b"-----BEGIN ", start, end) >= 0\n                or ctx.data.find(b"-----END ", start, end) >= 0\n            )\n        return True',_reference_namespace)
_REFERENCE_GATE=_reference_namespace['_reference_scanner_gate']
flow,_=FlowKey.canonical(protocol=6,src='198.18.0.11',sport=44001,dst='198.19.0.2',dport=8080,interface='eth3')

def context(data,base=0):
    return old._ScanContext(flow=flow,flow_id='synthetic-equivalence',connection_epoch=1,direction=0,
        base_offset=base,data=data,packet_ids=(1,),provenance_spans=(),packet_ids_complete=True,
        observed_timestamp_ns=1,completeness='complete')

count=0
def compare(data,*,cursor=0,base=0,flags=None,extra=()):
    global count
    state=old._FlowState()
    if flags:
        for field,value in flags.items():getattr(state,field)[0]=value
    before=old.SensitiveDetector(session_id='equivalence',extra_sensitive_field_names=extra)
    after=new.SensitiveDetector(session_id='equivalence',extra_sensitive_field_names=extra)
    for scanner in ('_scan_line_protocols','_scan_generic_secrets'):
        state.scan_cursors[(0,scanner)]=base+cursor
        a=_REFERENCE_GATE(before,context(data,base),state,scanner)
        b=after._scanner_gate(context(data,base),state,scanner)
        assert a==b,(scanner,data.hex(),cursor,base,a,b)
        count+=1

def run_equivalence():
    global count
    count=0
    line_branches=[b'USER x',b'PASS x',b'AUTH PLAIN x',b'TAG LOGIN x',b'TAG AUTHENTICATE x',
     b'NICK x',b'PRIVMSG x',b'JOIN x',b'CAP x']
    for word in (b'login',b'logon',b'username',b'password',b'passwd',b'passcode'):
        for space in (b'',b' ',b'\t'):
            for separator in (b':',b'='):line_branches.append(word+space+separator+b'x')
    names=(b'password',b'passwd',b'pwd',b'passphrase',b'token',b'access_token',b'refresh_token',b'id_token',
     b'api_key',b'api-key',b'apikey',b'secret',b'client_secret',b'private_key',b'authorization',b'auth',
     b'session',b'sessionid',b'session_token',b'session-token',b'sid',b'pin')
    generic=[]
    for name in names:
        for quote in (b'',b'"',b"'"):
            for whitespace in (b'',b' ',b'\t\r\n'):
                for separator in (b':',b'='):generic.append(name+whitespace+quote+whitespace+separator+b'x')
    for branch in line_branches:
        assert old._LINE_GATE_RE.search(branch)
    for branch in generic:
        assert old._GENERIC_NAMED_GATE_RE.search(branch.lower())
    for branch in line_branches+generic:
        for variant in (branch.lower(),branch.upper(),branch.swapcase()):
            data=b'prefix\r\n'+variant+b'\r\n'
            for cursor in (0,len(data),max(0,len(data)-1)):
                compare(data,cursor=cursor)
            for prefix_size in (127,128,129,511,512,513):
                data=b'x'*prefix_size+b'\r\n'+variant+b'\r\n'
                for cursor in (prefix_size,len(data)):
                    compare(data,cursor=cursor,base=1_000_000)
    for flag in ('line_pending','smtp_pending','imap_pending','generic_pending'):
        compare(b'\x00\xff',cursor=2,flags={flag:True})
    compare(b'canaryfield = x\r\n',extra=('canaryfield',))
    compare(b'AKIA1234567890123456\r\n')
    compare(b'eyJhbGciOiJub25lIn0.eyJzdWIiOiJzeW50aGV0aWMifQ.\r\n')
    rng=random.Random(20261222)
    for _ in range(1500):
        data=rng.randbytes(rng.randrange(0,2049))
        compare(data,cursor=rng.randrange(0,len(data)+1),base=123_000)
    summary={'equivalent_gate_comparisons':count,'line_explicit_branches':len(line_branches),
     'named_explicit_variants':len(generic),'seeded_binary_samples':1500,'source_changed':False,
     'pending_strong_prefix_custom_and_jwt_paths_checked':True}
    return summary

def test_required_literal_equivalence():
    assert run_equivalence()['equivalent_gate_comparisons']>42000

if __name__=='__main__':
    print(json.dumps(run_equivalence(),indent=2))
