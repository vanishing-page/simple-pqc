# One fixed suite: X-Wing, HKDF-SHA256, AES-256-GCM, conforming to a draft

HPKE in this package uses a single, non-configurable suite in base mode:
the X-Wing PQ/T hybrid KEM (ML-KEM-768 with X25519, KEM id `0x647A`),
HKDF-SHA256 (`0x0001`), and AES-256-GCM (`0x0002`). It follows
`draft-ietf-hpke-pq` exactly, so a wrapped key is a standard single-shot
seal that other HPKE implementations can open, and the wire formats carry
no version byte.

X-Wing was chosen over pure ML-KEM because lattice KEMs are young and the
userland implementation has not been independently audited; the X25519
half keeps messages safe if the post-quantum half fails, for 32 extra
bytes. HKDF-SHA256 was chosen over the draft's new one-stage SHAKE KDFs
so that the key schedule is byte-for-byte RFC 9180, leaving the KEM as
the only part that rests on a draft.

## Considered Options

- Pure ML-KEM-768 or ML-KEM-1024. Simpler, and the only form Firefox's
  preview WebCrypto supports, but with no fallback if ML-KEM or its
  implementation is broken.
- A bespoke construction with a version byte. Easier to evolve, but no
  other implementation could open its output or check it.

## Consequences

- If the draft changes X-Wing before it becomes an RFC, following it is a
  breaking release: old and new output cannot be told apart on the wire.
- Conformance is this repo's job. A wrong label or id would pass every
  round-trip test, so the tests must check against an independent
  implementation.
- There is no sender authentication. A recipient cannot tell who
  encrypted a message.
