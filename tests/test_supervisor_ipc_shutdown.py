from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = b'x' * 65536
COUNT = 128

def load_patched():
    import packet_audit.supervisor as module
    return module


def consumer_once(q):
    assert q.get() == b'start'
    os._exit(7)

def consumer_flush(q, report):
    count = size = 0
    while True:
        value = q.get()
        if value is None:
            break
        count += 1
        size += len(value)
    report.send((count, size))
    report.close()

def forced_scenario(patched: bool):
    module = load_patched()
    ctx = mp.get_context('spawn')
    q = ctx.Queue()
    worker = ctx.Process(target=consumer_once, args=(q,))
    worker.start()
    q.put(b'start')
    worker.join(3)
    assert worker.exitcode == 7
    for _ in range(COUNT):
        q.put(PAYLOAD)
    supervisor = module.AuditSupervisor.__new__(module.AuditSupervisor)
    supervisor.worker_queues = [q]
    supervisor.workers = [worker]
    supervisor.worker_reports = {}
    supervisor.worker_queue_batch_counters = [ctx.Value('Q', COUNT)]
    supervisor.worker_queue_byte_counters = [ctx.Value('Q', COUNT * len(PAYLOAD))]
    supervisor.finding_queue = ctx.Queue()
    supervisor.operational_queue = ctx.Queue()
    supervisor.control_queue = ctx.Queue()
    supervisor.writer = None
    supervisor.writer_report = None
    supervisor.incomplete_reasons = ['synthetic consumer failed with exit code 7']
    supervisor.ipc_queue_cleanup = None
    if patched:
        supervisor._close_ipc_queues()
    record = {'verdict': 'incomplete', 'incomplete_reasons': supervisor.incomplete_reasons,
              'ipc_queue_cleanup': supervisor.ipc_queue_cleanup}
    print(json.dumps(record), flush=True)
    # The baseline now hangs in multiprocessing's implicit feeder join.

def normal_scenario():
    module = load_patched()
    ctx = mp.get_context('spawn')
    q = ctx.Queue()
    recv, send = ctx.Pipe(duplex=False)
    process = ctx.Process(target=consumer_flush, args=(q, send))
    process.start()
    send.close()
    for _ in range(COUNT):
        q.put(PAYLOAD)
    q.put(None)
    assert recv.poll(3), 'healthy consumer acknowledgement missing'
    received = recv.recv()
    process.join(3)
    assert process.exitcode == 0
    assert received == (COUNT, COUNT * len(PAYLOAD)), received
    supervisor = module.AuditSupervisor.__new__(module.AuditSupervisor)
    supervisor.worker_queues = [q]
    supervisor.workers = [process]
    supervisor.worker_reports = {(0, process.pid): {'state': 'stopped'}}
    supervisor.worker_queue_batch_counters = [ctx.Value('Q', 0)]
    supervisor.worker_queue_byte_counters = [ctx.Value('Q', 0)]
    supervisor.finding_queue = ctx.Queue()
    supervisor.operational_queue = ctx.Queue()
    supervisor.control_queue = ctx.Queue()
    supervisor.writer = process
    supervisor.writer_report = {'state': 'stopped'}
    supervisor.incomplete_reasons = []
    supervisor._close_ipc_queues()
    assert supervisor.incomplete_reasons == []
    assert supervisor.ipc_queue_cleanup['abandoned_worker_queues'] == []
    assert supervisor.ipc_queue_cleanup['abandoned_writer_queues'] is False
    print(json.dumps({'healthy_flush': True, 'messages': received[0], 'bytes': received[1],
                      'verdict': 'complete', 'ipc_queue_cleanup': supervisor.ipc_queue_cleanup}))

def suite():
    results = {}
    # The broken baseline remains an opt-in diagnostic. The release gate checks
    # that failed consumers exit promptly with visible loss and healthy queues
    # flush every byte, without depending on a particular baseline hang.
    for mode in ('patched-forced', 'normal'):
        command = [sys.executable, '-m', 'tests.test_supervisor_ipc_shutdown', '--scenario', mode]
        result = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, timeout=20
        )
        assert result.returncode == 0, (mode, result.stderr, result.stdout)
        record = json.loads(result.stdout.strip())
        if mode == 'patched-forced':
            assert record['verdict'] == 'incomplete'
            cleanup = record['ipc_queue_cleanup']
            assert cleanup['abandoned_worker_queues'] == [0]
            assert cleanup['unacknowledged_worker_payload_bytes'] == COUNT * len(PAYLOAD)
            assert cleanup['unacknowledged_worker_batches'] == COUNT
            assert cleanup['abandoned_writer_queues'] is True
            assert len(record['incomplete_reasons']) >= 3
        else:
            assert record['healthy_flush'] is True
        results[mode] = {'timed_out': False, 'result': record}
    (Path(tempfile.gettempdir()) / ('packet-audit-shutdown-regression-'+str(os.getpid())+'.json')).write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))

def test_supervisor_ipc_shutdown_regression():
    suite()

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario', choices=['baseline-forced', 'patched-forced', 'normal'])
    args = parser.parse_args()
    if args.scenario == 'baseline-forced': forced_scenario(False)
    elif args.scenario == 'patched-forced': forced_scenario(True)
    elif args.scenario == 'normal': normal_scenario()
    else: suite()
