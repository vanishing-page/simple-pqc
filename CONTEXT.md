# Simple PQC

Easy-to-use post-quantum cryptography for browsers and Node. The first
capability is public key encryption; the package is also the home for
later post-quantum work.

## Language

**HPKE**:
Public key encryption that pairs a KEM with a symmetric cipher, so a
message of any size can be encrypted to a public key.
_Avoid_: Hybrid encryption, hybrid (unqualified)

**PQ/T hybrid**:
A KEM built from a post-quantum KEM and a traditional curve together,
which stays secure as long as either one is unbroken.
_Avoid_: Hybrid (unqualified), composite

**Suite**:
The one fixed combination of KEM, KDF, and symmetric cipher that every
install of this package uses.
_Avoid_: Cipher, algorithm, mode

**Recipient**:
The party a message is encrypted to, identified by a public key.
_Avoid_: Receiver, decryptor

**Keypair**:
A recipient's public key and secret key together.
_Avoid_: Identity, key (unqualified)

**Secret key**:
The half of a keypair that only the recipient holds, and that opens what
was encrypted to the public key. It is always a seed.
_Avoid_: Private key

**Seed**:
The short random value a recipient's whole keypair is derived from, and
the only form in which a secret key exists.
_Avoid_: Expanded key, raw private key

**Message key**:
The symmetric key that encrypts the content of a message.
_Avoid_: AES key, content key, data key

**Wrapping key**:
The symmetric key that encrypts a message key. The sender and the
recipient each derive it, so it is never sent, and it is used for one
message key only.
_Avoid_: Key-encryption key, KEK, AEAD key, shared secret

**Wrapped key**:
A message key encrypted to a recipient, which only that recipient's
secret key can recover.
_Avoid_: Encrypted key, enc

**Encrypted message**:
A message encrypted to a recipient, carrying the wrapped key needed to
read it, as one value.
_Avoid_: Envelope, ciphertext, payload

**Key id**:
A stable fingerprint of a symmetric key that can be computed without
access to the key's bytes, and that is the same in `simple-hpke`.
_Avoid_: Key hash, fingerprint
