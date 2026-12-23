# The recipient's secret key is seed bytes, with the KEM in userland JS

The sibling `simple-hpke` was built so the recipient's private key could
be a non-extractable WebCrypto key. That is not available here: as of
December 2026 only Chromium and Node ship ML-KEM in WebCrypto, with
Safari and release Firefox lacking it. So the KEM runs in
`@noble/post-quantum`, and the recipient's secret key is a seed held as
plain bytes that the caller stores.

## Considered Options

- Native WebCrypto only. Keeps the key non-extractable, but the package
  would not run in Safari or release Firefox.
- Seed bytes by default, plus a native `CryptoKey` where the runtime has
  one. Rejected for the first version as two code paths to test; it can
  be added later.

## Consequences

- An app that asserts its identity keys are non-extractable cannot make
  that assertion about a key from this package.
- The seed is the same format WebCrypto imports as `raw-seed`, so a
  later native path can use keys that are already stored.
