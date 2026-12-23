#!/usr/bin/env python3
"""Create and verify deterministic, offline-verifiable evidence packets."""

from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PACKET_FORMAT = "vera-evidence-packet/v1"
SIGNING_CONTEXT = b"VERA-EVIDENCE-PACKET\x00v1\x00"
MAX_PACKET_BYTES = 1_048_576
MAX_DOCUMENT_BYTES = MAX_PACKET_BYTES
MAX_PAYLOAD_BYTES = MAX_PACKET_BYTES - 256
MAX_INTEGER_DIGITS = 256
MAX_NESTING_DEPTH = 100
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


class EvidencePacketError(ValueError):
    """Invalid packet, key, or user-provided document."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidencePacketError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_number(value: str) -> None:
    raise EvidencePacketError(f"non-integer JSON number is not supported: {value}")


def _parse_integer(value: str) -> int:
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > MAX_INTEGER_DIGITS:
        raise EvidencePacketError(
            f"JSON integer exceeds the {MAX_INTEGER_DIGITS}-digit pilot limit"
        )
    try:
        return int(value)
    except ValueError as exc:
        raise EvidencePacketError(f"invalid JSON integer: {exc}") from exc


def parse_json_document(data: bytes) -> Any:
    if len(data) > MAX_DOCUMENT_BYTES:
        raise EvidencePacketError("JSON document exceeds the 1 MiB pilot limit")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EvidencePacketError(f"document is not valid UTF-8: {exc}") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_int=_parse_integer,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except EvidencePacketError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise EvidencePacketError(f"invalid JSON document: {exc}") from exc


def canonical_json(value: Any) -> bytes:
    active_containers: set[int] = set()

    def validate(item: Any, depth: int = 0) -> None:
        if depth > MAX_NESTING_DEPTH:
            raise EvidencePacketError(
                f"JSON nesting exceeds the {MAX_NESTING_DEPTH}-level pilot limit"
            )
        if item is None or isinstance(item, (str, bool)):
            return
        if isinstance(item, int):
            if item.bit_length() > 854:
                raise EvidencePacketError(
                    f"JSON integer exceeds the {MAX_INTEGER_DIGITS}-digit pilot limit"
                )
            digits = len(str(abs(item)))
            if digits > MAX_INTEGER_DIGITS:
                raise EvidencePacketError(
                    f"JSON integer exceeds the {MAX_INTEGER_DIGITS}-digit pilot limit"
                )
            return
        if isinstance(item, list):
            identity = id(item)
            if identity in active_containers:
                raise EvidencePacketError("cyclic values cannot be encoded as JSON")
            active_containers.add(identity)
            try:
                for child in item:
                    validate(child, depth + 1)
            finally:
                active_containers.remove(identity)
            return
        if isinstance(item, dict):
            if not all(isinstance(key, str) for key in item):
                raise EvidencePacketError("JSON object keys must be strings")
            identity = id(item)
            if identity in active_containers:
                raise EvidencePacketError("cyclic values cannot be encoded as JSON")
            active_containers.add(identity)
            try:
                for child in item.values():
                    validate(child, depth + 1)
            finally:
                active_containers.remove(identity)
            return
        raise EvidencePacketError(
            f"unsupported JSON value type: {type(item).__name__}; use integers, not floats"
        )

    try:
        validate(value)
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise EvidencePacketError(f"value cannot be canonicalized: {exc}") from exc


def _read_limited(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(MAX_DOCUMENT_BYTES + 1)
    if len(data) > MAX_DOCUMENT_BYTES:
        raise EvidencePacketError(f"{path} exceeds the 1 MiB pilot limit")
    return data


def _signature_message(core: dict[str, Any]) -> bytes:
    return SIGNING_CONTEXT + canonical_json(core)


def create_packet(payload: dict[str, Any], private_key: Ed25519PrivateKey) -> bytes:
    if not isinstance(payload, dict):
        raise EvidencePacketError("payload must be a JSON object")
    payload_bytes = canonical_json(payload)
    if len(payload_bytes) > MAX_PAYLOAD_BYTES:
        raise EvidencePacketError("payload exceeds the 1 MiB packet envelope size limit")
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()
    core = {
        "format": PACKET_FORMAT,
        "payload": payload,
        "payload_sha256": payload_hash,
    }
    signature = private_key.sign(_signature_message(core))
    packet = {
        **core,
        "signature_ed25519": base64.b64encode(signature).decode("ascii"),
    }
    return canonical_json(packet) + b"\n"


def verify_packet(packet_data: bytes, trusted_public_key: Ed25519PublicKey) -> dict[str, Any]:
    if len(packet_data) > MAX_PACKET_BYTES:
        raise EvidencePacketError("packet exceeds the 1 MiB pilot limit")
    packet = parse_json_document(packet_data)
    if not isinstance(packet, dict):
        raise EvidencePacketError("packet must be a JSON object")
    expected_fields = {"format", "payload", "payload_sha256", "signature_ed25519"}
    if set(packet) != expected_fields:
        raise EvidencePacketError("packet fields do not match the v1 format")
    if packet["format"] != PACKET_FORMAT:
        raise EvidencePacketError("unsupported packet format")
    payload = packet["payload"]
    if not isinstance(payload, dict):
        raise EvidencePacketError("packet payload must be a JSON object")

    payload_hash = packet["payload_sha256"]
    if not isinstance(payload_hash, str) or not SHA256_HEX.fullmatch(payload_hash):
        raise EvidencePacketError("payload_sha256 must be a lowercase SHA-256 hex digest")
    expected_hash = hashlib.sha256(canonical_json(payload)).hexdigest()
    if not hmac.compare_digest(payload_hash, expected_hash):
        raise EvidencePacketError("payload digest mismatch")

    encoded_signature = packet["signature_ed25519"]
    if not isinstance(encoded_signature, str):
        raise EvidencePacketError("signature_ed25519 must be a base64 string")
    try:
        signature = base64.b64decode(encoded_signature, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise EvidencePacketError("signature_ed25519 is not valid base64") from exc
    if len(signature) != 64:
        raise EvidencePacketError("signature_ed25519 must decode to 64 bytes")
    core = {
        "format": PACKET_FORMAT,
        "payload": payload,
        "payload_sha256": payload_hash,
    }
    try:
        trusted_public_key.verify(signature, _signature_message(core))
    except InvalidSignature as exc:
        raise EvidencePacketError("signature verification failed for trusted key") from exc

    public_der = trusted_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "payload": payload,
        "payload_sha256": payload_hash,
        "signer_key_sha256": hashlib.sha256(public_der).hexdigest(),
    }


def load_private_key(path: Path, passphrase: str) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(
            _read_limited(path),
            password=passphrase.encode("utf-8"),
        )
    except (TypeError, ValueError) as exc:
        raise EvidencePacketError("cannot load private key; check the file and passphrase") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise EvidencePacketError("private key must be Ed25519")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(_read_limited(path))
    except (TypeError, ValueError) as exc:
        raise EvidencePacketError("cannot load public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise EvidencePacketError("trusted public key must be Ed25519")
    return key


def _write_atomically(path: Path, data: bytes, *, overwrite: bool, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        if os.name != "nt":
            os.chmod(temporary, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def generate_keypair(private_path: Path, public_path: Path, passphrase: str) -> None:
    if not passphrase:
        raise EvidencePacketError("a non-empty private-key passphrase is required")
    if private_path.resolve() == public_path.resolve():
        raise EvidencePacketError("private and public key paths must differ")
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            passphrase.encode("utf-8")
        ),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _write_atomically(private_path, private_pem, overwrite=False, mode=0o600)
    try:
        _write_atomically(public_path, public_pem, overwrite=False, mode=0o644)
    except OSError:
        try:
            private_path.unlink()
        except OSError:
            pass
        raise


def _prompt_passphrase(*, confirm: bool) -> str:
    passphrase = getpass.getpass("Private-key passphrase: ")
    if confirm and passphrase != getpass.getpass("Confirm passphrase: "):
        raise EvidencePacketError("passphrases do not match")
    if not passphrase:
        raise EvidencePacketError("a non-empty private-key passphrase is required")
    return passphrase


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Create and independently verify signed offline evidence packets."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="create an encrypted Ed25519 signing key")
    keygen.add_argument("--private-key", required=True, type=Path)
    keygen.add_argument("--public-key", required=True, type=Path)

    create = commands.add_parser("create", help="sign a JSON payload into a packet")
    create.add_argument("--input", required=True, type=Path)
    create.add_argument("--private-key", required=True, type=Path)
    create.add_argument("--output", required=True, type=Path)
    create.add_argument("--force", action="store_true", help="replace an existing output file")

    verify = commands.add_parser("verify", help="verify a packet using a trusted public key")
    verify.add_argument("--packet", required=True, type=Path)
    verify.add_argument("--public-key", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            generate_keypair(
                args.private_key,
                args.public_key,
                _prompt_passphrase(confirm=True),
            )
            print(f"Created encrypted Ed25519 private key: {args.private_key}")
            print(f"Created trusted public key: {args.public_key}")
            return 0

        if args.command == "create":
            payload = parse_json_document(_read_limited(args.input))
            if not isinstance(payload, dict):
                raise EvidencePacketError("input payload must be a JSON object")
            private_key = load_private_key(args.private_key, _prompt_passphrase(confirm=False))
            packet = create_packet(payload, private_key)
            _write_atomically(args.output, packet, overwrite=args.force, mode=0o644)
            print(f"Created signed evidence packet: {args.output}")
            return 0

        public_key = load_public_key(args.public_key)
        result = verify_packet(_read_limited(args.packet), public_key)
        print("VERIFIED: signature and payload digest are valid for the supplied trusted key")
        print(f"Payload SHA-256: {result['payload_sha256']}")
        print(f"Signer key SHA-256: {result['signer_key_sha256']}")
        return 0
    except (EvidencePacketError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
