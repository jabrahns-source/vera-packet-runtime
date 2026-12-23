# Security and release boundaries

## Report a vulnerability

Do not publish a private key or sensitive packet in an issue. Report suspected
vulnerabilities through a private GitHub security report if enabled, or contact
the repository owner.

## Scope

The offline pilot is a small, local format and signature implementation. It
demonstrates payload integrity and offline signature verification under an
explicitly trusted public key.

The pilot does not establish:

- the identity or authority of the signer;
- that source records are accurate or complete;
- that an emissions calculation is correct;
- that a submission satisfies a legal or regulatory requirement;
- non-repudiation;
- production key custody or rotation;
- compliance certification;
- resistance to a compromised signing machine or trusted public-key distribution.

## Key and trust assumptions

- The private key must remain outside source control.
- The passphrase must be selected and managed independently.
- The public key must be distributed through a channel the verifier trusts.
- A signature proves possession of the matching private key at signing time.
- Key compromise, key substitution, and endpoint compromise are outside the
  format's ability to detect.

## Independent review requested

The pilot has not been professionally audited. Review requests should cover
canonicalization, parser boundaries, key serialization, passphrase handling,
file replacement behavior, Ed25519 verification, CLI error handling, and
dependency supply chain.
