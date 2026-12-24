# simple-pqc

[![tests](https://img.shields.io/github/actions/workflow/status/vanishing-page/simple-pqc/nodejs.yml?style=flat-square)](https://github.com/vanishing-page/simple-pqc/actions/workflows/nodejs.yml)
[![types](https://img.shields.io/npm/types/@vanishing.page/simple-pqc?style=flat-square)](README.md)
[![module](https://img.shields.io/badge/module-ESM%2FCJS-blue?style=flat-square)](README.md)
[![semantic versioning](https://img.shields.io/badge/semver-2.0.0-blue?logo=semver&style=flat-square)](https://semver.org/)
[![Common Changelog](https://nichoth.github.io/badge/common-changelog.svg)](./CHANGELOG.md)
[![install size](https://flat.badgen.net/packagephobia/install/@vanishing.page/simple-pqc)](https://packagephobia.com/result?p=@vanishing.page/simple-pqc)
[![gzip size](https://flat.badgen.net/bundlephobia/minzip/@vanishing.page/simple-pqc)](https://bundlephobia.com/package/@vanishing.page/simple-pqc)
[![license](https://img.shields.io/badge/license-Big_Time-blue?style=flat-square)](LICENSE)


Simple post-quantum cryptography for browsers and Node. Encrypt content to
a recipient's public key.

This is [HPKE](https://www.rfc-editor.org/rfc/rfc9180) with a PQ / traditional
hybrid KEM. This uses [X-Wing](#x-wing) (also called MLKEM768-X25519, `0x647A`),
`HKDF-SHA256`, and `AES-256-GCM` in base mode. It follows
[draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/).

Read [the notes](#note) and [prerequisites](#prerequisites) before you use it.

<details><summary><h2>Contents</h2></summary>

<!-- toc -->

- [Install](#install)
- [Examples](#examples)
  * [Wrap a key](#wrap-a-key)
  * [Encrypt a Message](#encrypt-a-message)
- [Prerequisites](#prerequisites)
- [X-Wing](#x-wing)
- [Note](#note)
- [API](#api)
  * [create](#create)
  * [encrypt](#encrypt)
  * [decrypt](#decrypt)
  * [createAES](#createaes)
  * [open](#open)
  * [info](#info)
  * [keyId](#keyid)
  * [verifyKeyId](#verifykeyid)
- [Types](#types)
  * [Key types](#key-types)
  * [Option types](#option-types)
  * [Error types](#error-types)
- [Key forms](#key-forms)
- [Wire formats](#wire-formats)
- [Errors](#errors)
- [Modules](#modules)
  * [ESM](#esm)
  * [Common JS](#common-js)
  * [pre-built JS](#pre-built-js)
- [Links](#links)

<!-- tocstop -->

</details>

## Install

```sh
npm i -S @vanishing.page/simple-pqc
```

## Examples

The recipient has a persistent keypair.

```js
import {
    create,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

// the recipient
const keypair = create()

// The sender only needs their public key
const encrypted = await encrypt.asString(keypair.publicKey, 'hello')

const text = await decrypt.fromString(keypair, encrypted)
// => 'hello'
```

### Wrap a key

Use `createAES` to create a new encrypted AES (symmetrical) key,
and use function `open` to decrypt the key. Function `createAES` creates the
key and wraps it to the given recipient.

```js
import {
    create,
    createAES,
    open
} from '@vanishing.page/simple-pqc/hpke'

const keypair = create()

// `wrapped` key is decryptable by `keypair`
// and `key` is the unencrypted key
const { wrapped, key } = await createAES(keypair.publicKey)

// decrypt the same key
const sameKey = await open(keypair, wrapped);

(await keyId(key)) === (await keyId(sameKey))
// => true
```

### Encrypt a Message

```ts
import {
    create,
    createAES,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const alice = create()
const bob = create()

const toAlice = await encrypt(alice, 'hello Alice')
const toBob = await encrypt(bob, 'hello Bob')

await decrypt.asString(bob, toBob)
// => 'hello Bob'

await decrypt.asString(alice, toAlice)
// => 'hello Alice'
```

---

## Prerequisites

Each recipient needs a keypair, which can be created with the [create](#create)
function. It is one X-Wing keypair, which includes an `ML-KEM-768` keypair and
an `X25519` keypair. Both are derived from the same 32-byte seed.

A sender does not need a keypair, only the recipient's 1216-byte public key.
This package does not store a secret key, and it does not have any provisions
for transferring keys/ciphertexts.


## X-Wing

The `x-wing` keypairs are 1 `ML-KEM-768` keypair and 1 `X25519` keypair.
Both are derived from the same 32-byte seed value.

---

## Note

- **The secret key is extractable bytes.** It is **not** a non-extractable
  `CryptoKey`, meaning it is readable. Any code that can read it can copy it.
  You decide how to store it.
- **There is no sender authentication.** A recipient cannot tell who
  encrypted a message. If that matters, sign the message.
- **There is no forward secrecy.** A leaked secret key opens everything
  ever encrypted to its public key.
- **The KEM is JavaScript that has not been independently audited.** It
  is from [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum),
  and it does not claim to run in constant time.
- **There is no compliance claim.** The suite is not CNSA 2.0, which
  requires ML-KEM-1024, and nothing here is FIPS validated.

The suite rests on a draft standard, and the output has no version byte.
If the draft changes the KEM, following it will be a breaking release.

## API

### create

```ts
interface Keypair {
    /** 1216 bytes */
    publicKey:Uint8Array<ArrayBuffer>;
    /** 32 bytes */
    secretKey:Uint8Array<ArrayBuffer>;
}

function create (seed?:Uint8Array):Keypair
```

Returns `{ publicKey, secretKey }`, both `Uint8Array`. The public key is
1216 bytes. The secret key is a 32-byte seed that the whole keypair is
derived from, so it is the only part you have to store.

The keypair is
[X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/):
an ML-KEM-768 keypair and an X25519 keypair. `SHAKE256` expands the seed
into both secret keys. The public key is the ML-KEM-768 key (1184 bytes)
followed by the X25519 key (32 bytes).

```js
import { create } from '@vanishing.page/simple-pqc/hpke'

const keypair = create()

// The same seed always gives the same keypair
const restored = create(keypair.secretKey)
```

A seed **must be 32 bytes**, random or from a KDF.


### encrypt

```ts
function encrypt (
    recipient:Recipient,
    message:string|Uint8Array,
    aesKey?:CryptoKey|Uint8Array,
    opts?:{ size?:128|256; info?:Uint8Array }
):Promise<Uint8Array>
```

Returns an encrypted message, concatenated with its wrapped key. A string
is encrypted as UTF-8. `size` is the AES key size in bits. It defaults to
`256`.

The message is a `Uint8Array`, created from these parts, concatenated in this
order, with nothing between them:

| Part | Bytes | Contents |
| --- | --- | --- |
| Length | 2 | The length of the wrapped key, as a big-endian unsigned integer: 1168 for a 256-bit AES key, 1152 for a 128-bit key. |
| Encapsulation | 1120 | The X-Wing [encapsulation](#encapsulation): an ML-KEM-768 ciphertext (1088 bytes), then an ephemeral X25519 public key (32 bytes). |
| Sealed AES key | 48 or 32 | The AES key (32 or 16 bytes), encrypted with AES-256-GCM under the wrapping key, then its 16-byte tag. |
| IV | 12 | The random IV for the message. |
| Ciphertext | Same as the plaintext | The plaintext, encrypted with the AES key in AES-GCM. |
| Tag | 16 | The AES-GCM tag of the ciphertext. |

The encapsulation and the sealed AES key together are the wrapped key. It
has the same format as the `wrapped` value that [`createAES`](#createaes)
returns. If you slice those bytes out of a message and pass them to
[open](#open), you get the AES key that encrypted the message.

There are two keys -- both AES-GCM (symmetrical) -- one for encrypting the message,
and one for wrapping the message key. The wrapping key is always 256 bits,
regardless of what the `size` parameter is, and it is used once, to seal
the AES message key. The wrapping key is never sent with the message;
it is derived by the sender and the recipient.
The sender derives it like this:

1. [Encapsulate](#encapsulation) to the recipient's ML-KEM-768 public key.
   This gives the ML-KEM-768 ciphertext, and a first secret.
2. Make a new X25519 keypair for this message only. Its public key is the
   ephemeral X25519 public key. Diffie-Hellman between its secret key and
   the recipient's X25519 public key gives a second secret. The ephemeral
   secret key is not kept.
3. Hash both secrets, the ephemeral public key, the recipient's X25519
   public key and a fixed label with SHA3-256. This gives the 32-byte
   X-Wing shared secret.
4. Run the HPKE key schedule, which is HKDF-SHA256, on the shared secret
   and [info](#info). This gives the 32-byte wrapping key and a 12-byte
   nonce, which seal the AES key.

The recipient gets the same two secrets from the other side. Their
ML-KEM-768 secret key decapsulates the ML-KEM-768 ciphertext. Their X25519
secret key does Diffie-Hellman with the ephemeral public key. Steps 3 and
4 then give the same wrapping key and nonce, which open the AES key.

The nonce that seals the AES key is derived, so it is not in the message.
Neither AES-GCM step has additional data.

The whole message is 1198 bytes longer than the plaintext for a 256-bit
AES key, and 1182 bytes longer for a 128-bit key.

#### `encapsulation`

The `encapsulation` has two parts, one for each half of X-Wing.

**The ML-KEM-768 ciphertext** is 1088 bytes. `ML-KEM` is a key encapsulation
mechanism (KEM), standardized in
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

A KEM does not encrypt data. The sender picks 32 random bytes,
and encrypts them to the recipient's ML-KEM-768 public key.

A hash of those random bytes and of the public key is the first secret.
The recipient's ML-KEM-768 secret key decrypts the ciphertext,
which gives them the same random bytes, and so the same secret.
The random bytes are new for every message, used for nothing else.

**The ephemeral X25519 public key** is 32 bytes. It does the same job for
the X25519 half. The sender makes a new X25519 keypair for this message,
and sends its public key.

`ML-KEM-768` is the post-quantum half. A large enough quantum computer
could break X25519, and someone can record a message today to decrypt
when such a computer exists. ML-KEM is built on a lattice problem that no
known quantum algorithm solves. `768` is the middle of its three sizes,
with security comparable to AES-192, and it is the size that X-Wing is
defined with.

X25519 is still there because ML-KEM is much newer, and has had less
study. The wrapping key stays secret as long as either one is unbroken,
so **a break of X25519 alone does not expose a message**.

Do not count on X25519 as the fallback, though. One
[reading of an NSA advisory](https://words.filippo.io/nsa-advisory/)
from December 2026 is that 256-bit elliptic curves, X25519 among them,
may be weaker against ordinary computers than was thought. If that is
right, a message is only as safe as ML-KEM-768.


#### encrypt.asString

Takes the same arguments, and returns a string. It has one more option,
`encoding`, which defaults to `base64url`.

```js
import { create, encrypt } from '@vanishing.page/simple-pqc/hpke'

const { publicKey } = create()
const hex = await encrypt.asString(publicKey, 'hello', undefined, {
    encoding: 'hex'
})
```

#### Supply an AES key

A new AES key is made for each message. To use one you already have, pass
it as the third argument. It can be 16 or 32 raw bytes, or an AES-GCM
`CryptoKey` that is extractable and has the `encrypt` usage. `size` is
then ignored.

```js
import {
    create,
    createAES,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const alice = create()
const bob = create()

const { key } = await createAES(alice, { extractable: true })
const toAlice = await encrypt(alice, 'hello Alice', key)
const toBob = await encrypt(bob, 'hello Bob', key)

await decrypt.asString(bob, toBob)
// => 'hello Bob'
```

Every recipient of a message can read the AES key in it, and so can read
anything else that is encrypted with that key.

Each message gets a random 96-bit IV. Do not use one supplied key for a
very large number of messages. NIST's limit for random IVs is 2^32
messages per key.

### decrypt

```ts
function decrypt (
    keypair:Opener,
    message:Uint8Array,
    opts?:{ info?:Uint8Array }
):Promise<Uint8Array>
```

Returns the plaintext as bytes.

#### decrypt.asString

Takes the same arguments, and returns the plaintext as a UTF-8 string.

#### decrypt.fromString

Takes the encrypted message as a `base64url` string, and returns a
string. Set the `buffer` option to get bytes.

```js
import {
    create,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const keypair = create()
const message = new Uint8Array([1, 2, 3])
const encrypted = await encrypt.asString(keypair, message)

const bytes = await decrypt.fromString(keypair, encrypted, {
    buffer: true
})
```

### createAES

```ts
function createAES (
    recipient:Recipient,
    opts?:{ size?:128|256; info?:Uint8Array; extractable?:boolean }
):Promise<{ wrapped:Uint8Array; key:CryptoKey }>
```

Makes an AES-GCM key and wraps it to the recipient. `size` defaults to
256, and `extractable` to `false`.

### open

```ts
function open (
    keypair:Opener,
    wrapped:Uint8Array,
    opts?:{ info?:Uint8Array; extractable?:boolean }
):Promise<CryptoKey>
```

Recovers the AES-GCM key from a wrapped key. `extractable` defaults to
`false`.

#### open.raw

Returns the bytes of the key. It takes the `info` option only.

```js
import {
    create,
    createAES,
    open
} from '@vanishing.page/simple-pqc/hpke'

const keypair = create()
const { wrapped } = await createAES(keypair, { size: 128 })
const keyBytes = await open.raw(keypair, wrapped)
// => 16 bytes
```

### info

The `info` parameter binds a wrapped key or an encrypted message to a context,
such as the name of your app and what the message is for. It is not secret,
and it is not sent. Opening fails unless it is given the same bytes.
It must be a `Uint8Array`.

```js
import {
    create,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const keypair = create()
const info = new TextEncoder().encode('my-app/direct-message')

const encrypted = await encrypt(keypair, 'hello', undefined, { info })
const text = await decrypt.asString(keypair, encrypted, { info })
```

### keyId

```ts
function keyId (key:CryptoKey):Promise<string>
```

Returns a stable id for an AES-GCM key, to store or to look a key up by.
The key can be non-extractable, but it needs the `encrypt` usage. The id
is the same one that `simple-hpke` gives the key.

### verifyKeyId

```ts
function verifyKeyId (key:CryptoKey, expected:string):Promise<boolean>
```

Checks a key against an id, in constant time. It rejects, and does not
resolve `false`, for a key that cannot have an id.

```js
import {
    create,
    createAES,
    open,
    keyId,
    verifyKeyId
} from '@vanishing.page/simple-pqc/hpke'

const keypair = create()
const { wrapped, key } = await createAES(keypair)
const id = await keyId(key)

const opened = await open(keypair, wrapped)
await verifyKeyId(opened, id)
// => true
```

## Types

```ts
import type {
    Keypair,
    Recipient,
    EncryptOptions
} from '@vanishing.page/simple-pqc/hpke'
```

### Key types

```ts
interface Keypair {
    publicKey:Uint8Array<ArrayBuffer>;
    secretKey:Uint8Array<ArrayBuffer>;
}

interface EncodedPublicKey {
    publicKey:string;
    encoding?:SupportedEncodings;
}

type Recipient =
    |Uint8Array
    |{ publicKey:Uint8Array }
    |EncodedPublicKey

type Opener = Uint8Array|{ secretKey:Uint8Array }
```

| Type | What it is |
| --- | --- |
| `Keypair` | Returned by [create](#create). The public key is 1216 bytes, and the secret key is 32 bytes. |
| `EncodedPublicKey` | A public key as a string. `encoding` defaults to `base64url`. |
| `Recipient` | Who to encrypt to. It is the first argument of [encrypt](#encrypt) and [createAES](#createaes). |
| `Opener` | Opens a message or a wrapped key. It is the first argument of [decrypt](#decrypt) and [open](#open). |

[Key forms](#key-forms) describes each form of a `Recipient` and of an
`Opener`.

`SupportedEncodings` is from
[uint8arrays](https://github.com/achingbrain/uint8arrays), and this
package does not export it. It is the names of the encodings that
`uint8arrays` knows, such as `base64url`, `base64` and `hex`.

### Option types

Each options argument has a named type. Every field is optional.

| Type | Options for |
| --- | --- |
| `EncryptOptions` | [encrypt](#encrypt) |
| `EncryptStringOptions` | [encrypt.asString](#encryptasstring) |
| `DecryptOptions` | [decrypt](#decrypt) and [decrypt.asString](#decryptasstring) |
| `FromStringOptions` | [decrypt.fromString](#decryptfromstring) |
| `CreateAESOptions` | [createAES](#createaes) |
| `OpenOptions` | [open](#open) |
| `OpenRawOptions` | [open.raw](#openraw) |

```ts
interface EncryptOptions {
    size?:128|256;  // the AES key size in bits, default 256
    info?:Uint8Array;
}

interface EncryptStringOptions extends EncryptOptions {
    encoding?:SupportedEncodings;  // default 'base64url'
}

interface DecryptOptions {
    info?:Uint8Array;
}

interface FromStringOptions extends DecryptOptions {
    buffer?:boolean;  // return bytes, not a string, default false
}

interface CreateAESOptions {
    size?:128|256;  // the AES key size in bits, default 256
    info?:Uint8Array;
    extractable?:boolean;  // default false
}

interface OpenRawOptions {
    info?:Uint8Array;
}

interface OpenOptions extends OpenRawOptions {
    extractable?:boolean;  // default false
}
```

See [info](#info) for what `info` does. `decrypt.fromString` reads
`base64url` only, so keep the default `encoding` for a message that it
will open.

### Error types

```ts
type HpkeErrorCode =
    |'ERR_INVALID_RECIPIENT_KEY'
    |'ERR_INVALID_KEYPAIR'
    |'ERR_MALFORMED_WRAPPED_KEY'
    |'ERR_MALFORMED_MESSAGE'
    |'ERR_INVALID_KEYSIZE'
    |'ERR_INVALID_AES_KEY'
    |'ERR_INVALID_ARGUMENT'
    |'ERR_DECRYPT_FAILED'

class HpkeError extends Error {
    readonly name:'HpkeError';
    readonly code:HpkeErrorCode;
    constructor (code:HpkeErrorCode, message:string, options?:ErrorOptions)
}
```

`HpkeError` is a class, so import it without `type` to use it with
`instanceof`. [Errors](#errors) says what each code means.

## Key forms

A `Recipient` is any of these:

- The 1216 bytes of a public key
- An object with those bytes as `publicKey`, such as a keypair
- An object with a string `publicKey`, and an optional `encoding` that
  defaults to `base64url`

An `Opener` is either of these:

- The 32 bytes of a secret key
- An object with those bytes as `secretKey`, such as a keypair

No other field is read. [Key types](#key-types) has the definitions of
`Recipient`, `Opener` and `Keypair`.

```js
import {
    create,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const { publicKey, secretKey } = create()
const hex = Array.from(publicKey, byte => {
    return byte.toString(16).padStart(2, '0')
}).join('')

const encrypted = await encrypt(
    { publicKey: hex, encoding: 'hex' },
    'hello'
)
const text = await decrypt.asString(secretKey, encrypted)
```

## Wire formats

A wrapped key is a standard single-shot HPKE seal, so other
implementations of the suite can open it. It is a 1120-byte encapsulation,
then the encrypted AES key and a 16-byte tag. That is 1168 bytes for a
256-bit key, and 1152 for a 128-bit key.

An encrypted message is the length of the wrapped key as 2 big-endian
bytes, the wrapped key, a 12-byte IV, then the AES-GCM ciphertext and its
16-byte tag. See [encrypt](#encrypt) for the size and contents of each
part.

## Errors

Failures reject with an `HpkeError`, except in `create`, which is not
async and throws it. Check its `code`, not its message. If another error
was the reason, it is on `cause`.

```js
import {
    create,
    encrypt,
    decrypt,
    HpkeError
} from '@vanishing.page/simple-pqc/hpke'

const encrypted = await encrypt(create(), 'hello')

try {
    await decrypt(create(), encrypted)
} catch (err) {
    if (!(err instanceof HpkeError)) throw err
    console.log(err.code)
    // => 'ERR_DECRYPT_FAILED'
}
```

| Code | Meaning |
| --- | --- |
| `ERR_INVALID_RECIPIENT_KEY` | The recipient is not a usable public key. |
| `ERR_INVALID_KEYPAIR` | The secret key, or the seed given to `create`, is not 32 bytes. |
| `ERR_MALFORMED_WRAPPED_KEY` | The wrapped key is too short to be one. |
| `ERR_MALFORMED_MESSAGE` | The encrypted message is too short for its parts, or the string is not valid `base64url`. |
| `ERR_INVALID_KEYSIZE` | `size` is neither 128 nor 256. |
| `ERR_INVALID_AES_KEY` | The supplied AES key cannot be used, or the key cannot have a key id. |
| `ERR_INVALID_ARGUMENT` | `info` is not a `Uint8Array`, the message to encrypt is neither a string nor a `Uint8Array`, or the `encoding` to return is unknown. |
| `ERR_DECRYPT_FAILED` | It did not open: the secret key or `info` is wrong, or the data was altered. |

## Modules

This exposes ESM and common JS via the
[package.json `exports` field](https://nodejs.org/api/packages.html#exports).

### ESM

```js
import { create } from '@vanishing.page/simple-pqc/hpke'
```

### Common JS

This needs a version of Node that can `require` an ES module, because the
dependencies are ESM only. In the Node 22 line that is 22.12 or later.

```js
const { create } = require('@vanishing.page/simple-pqc/hpke')
```

### pre-built JS

This package exposes a minified JS file too, with its dependencies
included. Copy it to a location that is accessible to your web server,
then import it in HTML.

#### copy

```sh
cp ./node_modules/@vanishing.page/simple-pqc/dist/hpke.min.js ./public
```

#### HTML

```html
<script type="module">
    import { create, encrypt, decrypt } from './hpke.min.js'

    const keypair = create()
    const encrypted = await encrypt(keypair, 'hello')
    console.log(await decrypt.asString(keypair, encrypted))
</script>
```

## Links

* [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)
* [RFC 9180 -- Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180)
* [Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) --
  includes `MLKEM768-X25519`
* [X-Wing: general-purpose hybrid post-quantum KEM](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
  -- X-Wing, the hybrid of `ML-KEM-768` and `X25519`
* [FIPS 203 -- Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final) -- `ML-KEM`
* [RFC 7748 (Elliptic Curves for Security)](https://www.rfc-editor.org/rfc/rfc7748) -- `X25519`
* [RFC 5869 (HMAC-based Extract-and-Expand Key Derivation Function (HKDF))](https://www.rfc-editor.org/rfc/rfc5869) -- `HKDF`
* [FIPS 180-4 (Secure Hash Standard (SHS))](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) -- `SHA-256`
* [FIPS 202 -- SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions](https://csrc.nist.gov/pubs/fips/202/final)
  -- `SHA3-256` and `SHAKE256`
* [FIPS 197 -- Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final)
* [NIST SP 800-38D -- Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
  -- GCM, and the limit on messages per key with random IVs
