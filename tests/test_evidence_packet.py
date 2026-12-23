"""Behavioral tests for the offline evidence packet pilot."""

import base64
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pilot"))

from evidence_packet import (  # noqa: E402
    EvidencePacketError,
    MAX_PACKET_BYTES,
    MAX_PAYLOAD_BYTES,
    create_packet,
    canonical_json,
    main,
    parse_json_document,
    verify_packet,
)


@pytest.fixture
def signing_key():
    return Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


@pytest.fixture
def payload():
    return {
        "reporting_year": 2025,
        "entity": "Example Company",
        "scope1_tco2e": "66.42",
        "activities": [{"source": "boiler", "amount": "10.0"}],
    }


def _public_key_pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def test_packet_is_deterministic_and_verifies(signing_key, payload):
    packet_a = create_packet(payload, signing_key)
    packet_b = create_packet(dict(reversed(list(payload.items()))), signing_key)

    assert packet_a == packet_b
    verified = verify_packet(packet_a, signing_key.public_key())
    assert verified["payload"] == payload
    assert len(verified["payload_sha256"]) == 64
    assert len(verified["signer_key_sha256"]) == 64


def test_maximum_payload_produces_verifiable_packet(signing_key):
    prefix_and_suffix_bytes = len(b'{"data":""}')
    payload = {"data": "x" * (MAX_PAYLOAD_BYTES - prefix_and_suffix_bytes)}

    packet = create_packet(payload, signing_key)

    assert len(canonical_json(payload)) == MAX_PAYLOAD_BYTES
    assert len(packet) <= MAX_PACKET_BYTES
    assert verify_packet(packet, signing_key.public_key())["payload"] == payload


def test_payload_over_envelope_budget_is_rejected(signing_key):
    prefix_and_suffix_bytes = len(b'{"data":""}')
    payload = {"data": "x" * (MAX_PAYLOAD_BYTES - prefix_and_suffix_bytes + 1)}

    with pytest.raises(EvidencePacketError, match="packet envelope size limit"):
        create_packet(payload, signing_key)


def test_python_api_enforces_integer_and_nesting_limits(signing_key):
    oversized_integer = 10**5000
    with pytest.raises(EvidencePacketError, match="256-digit pilot limit"):
        canonical_json({"amount": oversized_integer})
    with pytest.raises(EvidencePacketError, match="256-digit pilot limit"):
        create_packet({"amount": oversized_integer}, signing_key)

    deeply_nested = {}
    current = deeply_nested
    for _ in range(101):
        child = {}
        current["child"] = child
        current = child
    with pytest.raises(EvidencePacketError, match="nesting exceeds"):
        canonical_json(deeply_nested)
    with pytest.raises(EvidencePacketError, match="nesting exceeds"):
        create_packet(deeply_nested, signing_key)

    cyclic = {}
    cyclic["self"] = cyclic
    with pytest.raises(EvidencePacketError, match="cyclic"):
        canonical_json(cyclic)


def test_payload_tampering_fails_digest(signing_key, payload):
    packet = json.loads(create_packet(payload, signing_key))
    packet["payload"]["scope1_tco2e"] = "999.99"

    with pytest.raises(EvidencePacketError, match="digest mismatch"):
        verify_packet(json.dumps(packet).encode(), signing_key.public_key())


def test_signature_tampering_and_wrong_trusted_key_fail(signing_key, payload):
    packet = json.loads(create_packet(payload, signing_key))
    signature = bytearray(base64.b64decode(packet["signature_ed25519"]))
    signature[0] ^= 1
    packet["signature_ed25519"] = base64.b64encode(signature).decode("ascii")
    with pytest.raises(EvidencePacketError, match="signature verification failed"):
        verify_packet(json.dumps(packet).encode(), signing_key.public_key())

    other_key = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    with pytest.raises(EvidencePacketError, match="signature verification failed"):
        verify_packet(create_packet(payload, signing_key), other_key.public_key())


@pytest.mark.parametrize(
    ("signature", "message"),
    [
        ("not base64!", "valid base64"),
        (base64.b64encode(b"short").decode("ascii"), "64 bytes"),
    ],
)
def test_malformed_signature_is_rejected(signing_key, payload, signature, message):
    packet = json.loads(create_packet(payload, signing_key))
    packet["signature_ed25519"] = signature
    with pytest.raises(EvidencePacketError, match=message):
        verify_packet(json.dumps(packet).encode(), signing_key.public_key())


@pytest.mark.parametrize(
    "document",
    [
        b'{"a":1,"a":2}',
        b'{"amount":1.0}',
        b'{"amount":NaN}',
        b"\xff",
        b"[" * 5000 + b"0" + b"]" * 5000,
    ],
)
def test_ambiguous_or_invalid_json_is_rejected(document):
    with pytest.raises(EvidencePacketError):
        parse_json_document(document)


def test_json_integer_digit_limit_is_reported(tmp_path, signing_key):
    payload = b'{"amount":' + b"9" * 5000 + b"}"
    with pytest.raises(EvidencePacketError, match="256-digit pilot limit"):
        parse_json_document(payload)

    packet_path = tmp_path / "oversized-integer-packet.json"
    public_path = tmp_path / "trusted-public-key.pem"
    script = Path(__file__).resolve().parents[1] / "pilot" / "evidence_packet.py"
    try:
        packet_path.write_bytes(payload)
        public_path.write_bytes(_public_key_pem(signing_key))
        result = subprocess.run(
            [
                sys.executable,
                str(script),
                "verify",
                "--packet",
                str(packet_path),
                "--public-key",
                str(public_path),
            ],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
    finally:
        packet_path.unlink(missing_ok=True)
        public_path.unlink(missing_ok=True)

    assert result.returncode == 2
    assert "256-digit pilot limit" in result.stderr
    assert "Traceback" not in result.stderr


def test_deeply_nested_json_fails_cli_without_traceback(tmp_path, signing_key):
    packet_path = tmp_path / "deeply-nested-packet.json"
    public_path = tmp_path / "trusted-public-key.pem"
    script = Path(__file__).resolve().parents[1] / "pilot" / "evidence_packet.py"
    packet_path.write_bytes(b"[" * 5000 + b"0" + b"]" * 5000)
    public_path.write_bytes(_public_key_pem(signing_key))

    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "verify",
            "--packet",
            str(packet_path),
            "--public-key",
            str(public_path),
        ],
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )

    assert result.returncode == 2
    assert "Traceback" not in result.stderr


def test_packet_schema_is_fail_closed(signing_key, payload):
    packet = json.loads(create_packet(payload, signing_key))
    packet["unexpected"] = True
    with pytest.raises(EvidencePacketError, match="fields"):
        verify_packet(json.dumps(packet).encode(), signing_key.public_key())


def test_encrypted_keygen_cli_create_and_offline_verify(tmp_path, signing_key, payload):
    script = Path(__file__).resolve().parents[1] / "pilot" / "evidence_packet.py"
    private_path = tmp_path / "signing.pem"
    public_path = tmp_path / "trusted.pem"
    input_path = tmp_path / "input.json"
    packet_path = tmp_path / "evidence.packet.json"
    input_path.write_text(json.dumps(payload), encoding="utf-8")

    with patch("evidence_packet.getpass.getpass", side_effect=["correct horse", "correct horse"]):
        assert main(
            [
                "keygen",
                "--private-key",
                str(private_path),
                "--public-key",
                str(public_path),
            ]
        ) == 0

    create_runner = (
        "import getpass, runpy, sys; "
        "getpass.getpass = lambda prompt: 'correct horse'; "
        "script = sys.argv[1]; sys.argv = sys.argv[:1] + sys.argv[2:]; "
        "runpy.run_path(script, run_name='__main__')"
    )
    create = subprocess.run(
        [
            sys.executable,
            "-c",
            create_runner,
            str(script),
            "create",
            "--input",
            str(input_path),
            "--private-key",
            str(private_path),
            "--output",
            str(packet_path),
        ],
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert create.returncode == 0, create.stderr

    assert b"correct horse" not in private_path.read_bytes()
    verify = subprocess.run(
        [
            sys.executable,
            str(script),
            "verify",
            "--packet",
            str(packet_path),
            "--public-key",
            str(public_path),
        ],
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert verify.returncode == 0, verify.stderr
    assert "VERIFIED" in verify.stdout
    assert verify_packet(packet_path.read_bytes(), serialization.load_pem_public_key(
        public_path.read_bytes()
    ))["payload"] == payload


def test_output_refuses_overwrite_without_force(tmp_path, signing_key, payload):
    output = tmp_path / "packet.json"
    output.write_bytes(create_packet(payload, signing_key))
    with pytest.raises(FileExistsError):
        from evidence_packet import _write_atomically

        _write_atomically(output, b"replacement", overwrite=False, mode=0o644)
