from __future__ import annotations

import base64
import itertools
import random
import re

import pytest

from packet_audit.detectors import SensitiveDetector, _complete_line_spans
from packet_audit.models import ParsedPacket


_LEGACY = re.compile(rb"(?m)([^\r\n]{1,8192})\r?\n")


def _assert_same(data: bytes | bytearray) -> None:
    expected = [(m.start(1), m.end(1), m.group(1)) for m in _LEGACY.finditer(data)]
    actual = [(start, end, bytes(data[start:end])) for start, end in _complete_line_spans(data)]
    assert actual == expected


def test_exhaustive_short_binary_inputs_preserve_legacy_spans() -> None:
    # All 21,845 strings through length seven over ordinary/binary/CR/LF bytes.
    for length in range(8):
        for values in itertools.product((0, 65, 13, 10), repeat=length):
            data = bytes(values)
            _assert_same(data)
            _assert_same(bytearray(data))


def test_deterministic_random_binary_inputs_preserve_legacy_spans() -> None:
    rng = random.Random(0xC013)
    for index in range(2000):
        # Alternate unrestricted binary and delimiter-heavy inputs.
        alphabet = range(256) if index % 2 else (0, 65, 90, 13, 10, 255)
        data = bytes(rng.choice(alphabet) for _ in range(rng.randrange(513)))
        _assert_same(data)
        _assert_same(bytearray(data))


@pytest.mark.parametrize("data", [
    b"", b"\n", b"\r", b"\r\n", b"\r\r\n", b"\n\r\n\n",
    b"A\rB\nC\r\nD", b"A\r\r\nB\n", b"A\rB\rC\n",
    b"\x00\xff\rUSER fixture\nPASS fixture-value\r\n",
    "USER Łódź\r\nPASS 日本語\n".encode("utf-8"),
    "USER Łódź\r\nPASS 日本語\n".encode("utf-16-le"),
    b"x" * 8191 + b"\n", b"x" * 8192 + b"\n",
    b"x" * 8193 + b"\n", b"x" * 16384 + b"\n",
    b"x" * 8193 + b"\r\n", b"x" * 8193 + b"\rZ\n",
    b"x" * 8193, b"x" * 8192 + b"\r\n\r\n",
])
def test_delimiters_unicode_and_bounded_suffix_regressions(data: bytes) -> None:
    _assert_same(data)
    _assert_same(bytearray(data))


def test_overlong_line_retains_exact_last_8192_bytes_and_offsets() -> None:
    data = b"prefix\r" + b"X" * 8193 + b"\r\n"
    assert list(_complete_line_spans(data)) == [(8, 8200)]
    assert data[8:8200] == b"X" * 8192


def _datagram(data: bytes, dport: int, packet_id: int) -> ParsedPacket:
    return ParsedPacket(
        session_id="synthetic-lines", packet_id=packet_id,
        timestamp_ns=packet_id * 1000, interface="eth0",
        captured_length=len(data) + 42, wire_length=len(data) + 42,
        ip_version=4, src="192.0.2.10", dst="192.0.2.20", protocol=17,
        vlan_ids=(), network_payload=b"", transport_parsed=True,
        sport=40000, dport=dport, transport_payload=data,
    )


@pytest.mark.parametrize("port,initial,material_type", [
    (587, b"AUTH LOGIN", "smtp_auth_login_credentials"),
    (143, b"A1 AUTHENTICATE LOGIN", "imap_auth_login_credentials"),
])
def test_datagram_boundary_and_pending_auth_continuations_unchanged(
    port: int, initial: bytes, material_type: str,
) -> None:
    detector = SensitiveDetector("synthetic-lines")
    findings = []
    # Deliberately omit newline delimiters: the datagram boundary supplies them.
    values = (initial, base64.b64encode(b"fixture-user"), base64.b64encode(b"fixture-value"))
    for packet_id, value in enumerate(values, 1):
        findings.extend(detector.process_datagram(_datagram(value, port, packet_id)))
    credentials = [f for f in findings if f.material_type == material_type]
    assert len(credentials) == 1
    assert credentials[0].material["username"] == "fixture-user"
    assert credentials[0].material["password"] == "fixture-value"
    assert credentials[0].packet_ids == (1, 2, 3)
    assert credentials[0].packet_ids_complete is True
    assert detector.stats()["pending_auth_bytes"] == 0


def test_bare_cr_preserves_existing_following_line_detection() -> None:
    detector = SensitiveDetector("synthetic-lines")
    payload = b"\xff\x00unrelated\rUSER fixture-user\nPASS fixture-value"
    findings = detector.process_datagram(_datagram(payload, 15201, 1))
    credentials = [f for f in findings if f.material_type == "ftp_or_pop3_credentials"]
    assert len(credentials) == 1
    assert credentials[0].material == {"username": "fixture-user", "password": "fixture-value"}
    assert credentials[0].packet_ids == (1,)
