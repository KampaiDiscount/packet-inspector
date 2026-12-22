"""Plain-byte regressions for FIN ordering and bounded TCP cleanup."""
from packet_audit.reassembly import TCPReassembler
from tests.test_reassembly import parsed as _parsed


def parsed(**kwargs):
    kwargs.setdefault('src', '192.0.2.1')
    kwargs.setdefault('dst', '192.0.2.2')
    return _parsed(**kwargs)


def begin(**kwargs):
    tcp = TCPReassembler(**kwargs)
    tcp.process(parsed(packet_id=1, payload=b'', sequence=1000, flags=0x02))
    chunks = tcp.process(parsed(packet_id=2, payload=b'ABC', sequence=1001, flags=0x10))
    return tcp, chunks


def test_fin_payload_waits_for_earlier_segment():
    tcp, chunks = begin()
    fin_chunks = tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11))
    assert fin_chunks == []
    chunks += tcp.process(parsed(packet_id=4, payload=b'DEF', sequence=1004, flags=0x10))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDEFGHI'
    assert all(chunk.completeness == 'complete' for chunk in chunks)
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0
    assert tcp.buffered_bytes == tcp.active_flows == 0


def test_empty_fin_waits_for_earlier_segment():
    tcp, chunks = begin()
    assert tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x10)) == []
    assert tcp.process(parsed(packet_id=4, payload=b'', sequence=1010, flags=0x11)) == []
    chunks += tcp.process(parsed(packet_id=5, payload=b'DEF', sequence=1004, flags=0x10))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDEFGHI'
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0
    assert tcp.buffered_bytes == tcp.active_flows == 0


def test_unresolved_fin_gap_remains_visible_on_final_flush():
    tcp, chunks = begin()
    chunks += tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCGHI'
    assert tcp.gap_bytes == 3
    assert any(chunk.completeness == 'gapped' for chunk in chunks)
    assert tcp.buffered_bytes == tcp.active_flows == 0


def test_fin_only_missing_tail_remains_visible_on_final_flush():
    tcp, chunks = begin()
    chunks += tcp.process(parsed(packet_id=3, payload=b'', sequence=1010, flags=0x11))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABC'
    assert tcp.gap_bytes == 6
    assert tcp.buffered_bytes == tcp.active_flows == 0


def test_rst_retains_immediate_gapped_cleanup():
    tcp, chunks = begin()
    chunks += tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x14))
    assert b''.join(chunk.data for chunk in chunks) == b'ABCGHI'
    assert tcp.gap_bytes == 3
    assert tcp.buffered_bytes == tcp.active_flows == 0


def test_actual_conflicting_retransmission_stays_visible():
    tcp, chunks = begin()
    chunks += tcp.process(parsed(packet_id=3, payload=b'AXC', sequence=1001, flags=0x10))
    chunks += tcp.process(parsed(packet_id=4, payload=b'', sequence=1004, flags=0x11))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABC'
    assert tcp.overlap_conflicts == 1
    assert tcp.gap_bytes == 0


def test_contiguous_two_way_fin_closes_and_releases_state():
    tcp, chunks = begin()
    tcp.process(parsed(packet_id=3, payload=b'', sequence=2000, flags=0x12,
                       src='192.0.2.2', dst='192.0.2.1', sport=80, dport=1234))
    chunks += tcp.process(parsed(packet_id=4, payload=b'', sequence=1004, flags=0x11))
    chunks += tcp.process(parsed(packet_id=5, payload=b'', sequence=2001, flags=0x11,
                                src='192.0.2.2', dst='192.0.2.1', sport=80, dport=1234))
    assert b''.join(chunk.data for chunk in chunks) == b'ABC'
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0
    assert tcp.buffered_bytes == tcp.active_flows == 0


def test_fin_reordering_across_sequence_wrap():
    tcp = TCPReassembler()
    tcp.process(parsed(packet_id=1, payload=b'', sequence=0xFFFFFFFC, flags=0x02))
    chunks = tcp.process(parsed(packet_id=2, payload=b'AB', sequence=0xFFFFFFFD, flags=0x10))
    assert tcp.process(parsed(packet_id=3, payload=b'EF', sequence=1, flags=0x11)) == []
    chunks += tcp.process(parsed(packet_id=4, payload=b'CD', sequence=0xFFFFFFFF, flags=0x10))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDEF'
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0


def test_fin_only_first_observation_rebases_when_payload_wraps():
    tcp = TCPReassembler()
    assert tcp.process(parsed(packet_id=1, payload=b'', sequence=3, flags=0x11)) == []
    chunks = tcp.process(parsed(packet_id=2, payload=b'ABCDE', sequence=0xFFFFFFFE, flags=0x10))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDE'
    assert all(chunk.completeness == 'midstream' for chunk in chunks)
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0


def test_two_fin_only_observations_keep_epoch_for_late_payload():
    tcp = TCPReassembler()
    tcp.process(parsed(packet_id=1, payload=b'', sequence=1004, flags=0x11))
    state = next(iter(tcp._flows.values()))
    epoch = state.connection_epoch
    tcp.process(parsed(packet_id=2, payload=b'', sequence=2001, flags=0x11,
                       src='192.0.2.2', dst='192.0.2.1', sport=80, dport=1234))
    assert tcp.active_flows == 1
    chunks = tcp.process(parsed(packet_id=3, payload=b'ABC', sequence=1001, flags=0x10))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABC'
    assert all(chunk.connection_epoch == epoch for chunk in chunks)
    assert all(chunk.completeness == 'midstream' for chunk in chunks)
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0
    assert tcp.active_flows == tcp.buffered_bytes == 0


def test_identical_fin_retransmission_does_not_force_or_duplicate_data():
    tcp, chunks = begin()
    fin = parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11)
    assert tcp.process(fin) == []
    assert tcp.process(parsed(packet_id=4, payload=b'GHI', sequence=1007, flags=0x11)) == []
    assert tcp.buffered_bytes == 3
    chunks += tcp.process(parsed(packet_id=5, payload=b'DEF', sequence=1004, flags=0x10))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDEFGHI'
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0


def test_fin_extent_uses_original_partly_retransmitted_payload():
    tcp, chunks = begin()
    chunks += tcp.process(parsed(packet_id=3, payload=b'ABCDEFGHI', sequence=1001, flags=0x11))
    state = next(iter(tcp._flows.values()))
    assert state.directions[0].fin_payload_end == 1010
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDEFGHI'
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0


def test_both_fins_do_not_discard_a_late_missing_segment():
    tcp, chunks = begin()
    assert tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11)) == []
    tcp.process(parsed(packet_id=4, payload=b'', sequence=2000, flags=0x12,
                       src='192.0.2.2', dst='192.0.2.1', sport=80, dport=1234))
    assert tcp.process(parsed(packet_id=5, payload=b'', sequence=2001, flags=0x11,
                              src='192.0.2.2', dst='192.0.2.1', sport=80, dport=1234)) == []
    assert tcp.active_flows == 1
    chunks += tcp.process(parsed(packet_id=6, payload=b'DEF', sequence=1004, flags=0x10))
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDEFGHI'
    assert tcp.gap_bytes == tcp.overlap_conflicts == 0
    assert tcp.active_flows == tcp.buffered_bytes == 0


def test_new_same_isn_syn_flushes_prior_pending_fin_epoch():
    tcp, chunks = begin()
    old_epoch = chunks[0].connection_epoch
    assert tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11)) == []
    old_tail = tcp.process(parsed(packet_id=4, payload=b'', sequence=1000, flags=0x02))
    new = tcp.process(parsed(packet_id=5, payload=b'XYZ', sequence=1001, flags=0x10))
    assert b''.join(chunk.data for chunk in old_tail) == b'GHI'
    assert old_tail[0].completeness == 'gapped'
    assert new[0].connection_epoch > old_epoch
    assert new[0].stream_offset == 0
    assert tcp.gap_bytes == 3


def test_pending_fin_respects_idle_expiry_and_does_not_double_count_tail():
    tcp, chunks = begin(idle_seconds=1)
    assert tcp.process(parsed(packet_id=3, payload=b'', sequence=1010, flags=0x11)) == []
    chunks += tcp.expire(5_000_000_000)
    assert tcp.gap_bytes == 6
    assert tcp.active_flows == tcp.buffered_bytes == 0
    assert tcp.flush_all() == []
    assert tcp.gap_bytes == 6


def test_pending_fin_respects_flow_budget_eviction():
    tcp, chunks = begin(max_flows=1)
    assert tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11)) == []
    evicted = tcp.process(parsed(packet_id=4, payload=b'', sequence=5000, flags=0x02, sport=2345))
    assert b''.join(chunk.data for chunk in evicted) == b'GHI'
    assert tcp.evicted_flows == 1
    assert tcp.gap_bytes == 3
    assert tcp.active_flows == 1
    assert tcp.buffered_bytes == 0


def test_pending_fin_respects_direction_byte_budget():
    tcp, chunks = begin(max_out_of_order_bytes_per_direction=2)
    forced = tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11))
    assert b''.join(chunk.data for chunk in forced) == b'GHI'
    assert forced[0].completeness == 'gapped'
    assert tcp.gap_bytes == 3
    assert tcp.buffered_bytes == 0


def test_contradictory_fin_end_is_visible_and_first_marker_is_preserved():
    tcp, chunks = begin()
    assert tcp.process(parsed(packet_id=3, payload=b'GHI', sequence=1007, flags=0x11)) == []
    assert tcp.process(parsed(packet_id=4, payload=b'', sequence=1011, flags=0x11)) == []
    state = next(iter(tcp._flows.values()))
    assert state.directions[0].fin_payload_end == 1010
    chunks += tcp.process(parsed(packet_id=5, payload=b'DEF', sequence=1004, flags=0x10))
    chunks += tcp.flush_all()
    assert b''.join(chunk.data for chunk in chunks) == b'ABCDEFGHI'
    assert tcp.gap_bytes == 0
    assert tcp.overlap_conflicts == 1
