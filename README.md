# VERA Packet prototype

This repository contains a Python/Flask packet-validation prototype and a
small offline signed-evidence-packet pilot. It is not a certified emissions
calculator or a complete SB 253 compliance product. The example Z3 predicates
in `vera_packet_v0_3.py` are demo bounds, not regulatory rules.

## Offline evidence packet pilot

The pilot packages a JSON object with its SHA-256 digest and Ed25519 signature.
The packet is deterministic for the same payload and signing key; it contains
no generated ID or timestamp. Verification runs offline and requires the
verifier to supply a separately trusted public key. A valid signature proves
only that the matching private key signed those exact bytes; it does not prove
who controls that key, whether the source records are true, or whether a
regulatory requirement is satisfied.

Install the existing Python dependencies and test tools:

```powershell
python -m pip install -r requirements.txt pytest
```

Create an encrypted Ed25519 keypair. The CLI prompts for a passphrase; do not
commit or share the private key:

```powershell
python pilot\evidence_packet.py keygen `
  --private-key keys\pilot-signing-key.pem `
  --public-key keys\pilot-trusted-key.pem
```

Create a packet from the included sample JSON:

```powershell
python pilot\evidence_packet.py create `
  --input examples\evidence-payload.json `
  --private-key keys\pilot-signing-key.pem `
  --output out\example.evidence.json
```

Give the packet to the verifier along with the public key they obtained and
trusted independently:

```powershell
python pilot\evidence_packet.py verify `
  --packet out\example.evidence.json `
  --public-key keys\pilot-trusted-key.pem
```

The packet limit is 1 MiB; the canonical payload budget reserves room for its
digest, format metadata, and signature. Both the JSON parser and Python API
reject duplicate keys, floating-point numbers, integers over 256 decimal
digits, nesting deeper than 100 levels, malformed or oversized documents,
digest changes, invalid signatures, unknown packet fields, and signatures that
do not validate under the supplied key. Decimal measurements should be
represented as strings or scaled integers. Output files are not overwritten
unless `create --force` is specified.

The signed bytes use UTF-8 JSON with recursively sorted object keys, no
whitespace between JSON tokens, raw UTF-8 for non-ASCII text, and integer-only
numbers. This is the pilot's defined encoding, not a claim of RFC 8785
compatibility; other implementations must reproduce it exactly to verify
signatures.

Run behavioral tests with `python -m pytest tests -q`. This pilot is separate
from the existing HTTP endpoint and does not change that endpoint's semantics.
It has not been audited or tested as a production system.
Use and commercial terms are defined in [LICENSE](LICENSE). Independent
security assumptions and reporting boundaries are documented in
[SECURITY.md](SECURITY.md).

## Existing prototype

`vera_packet_v0_3.py` exposes a local Flask `/v1/validate` endpoint using
Ed25519 signature verification, simple demo bounds through Z3, and a
timestamp-dependent SHA-256 anchor. Run `python vera_packet_v0_3.py` to start
it after dependencies are installed. The endpoint's current rules and packet
format are illustrative only.
