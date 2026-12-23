# simple-pqc
[![tests](https://img.shields.io/github/actions/workflow/status/substrate-system/simple-pqc/nodejs.yml?style=flat-square)](https://github.com/substrate-system/simple-pqc/actions/workflows/nodejs.yml)
[![types](https://img.shields.io/npm/types/@vanishing.page/simple-pqc?style=flat-square)](README.md)
[![module](https://img.shields.io/badge/module-ESM%2FCJS-blue?style=flat-square)](README.md)
[![semantic versioning](https://img.shields.io/badge/semver-2.0.0-blue?logo=semver&style=flat-square)](https://semver.org/)
[![Common Changelog](https://nichoth.github.io/badge/common-changelog.svg)](./CHANGELOG.md)
[![install size](https://flat.badgen.net/packagephobia/install/@vanishing.page/simple-pqc)](https://packagephobia.com/result?p=@vanishing.page/simple-pqc)
[![gzip size](https://flat.badgen.net/bundlephobia/minzip/@vanishing.page/simple-pqc)](https://bundlephobia.com/package/@vanishing.page/simple-pqc)
[![license](https://img.shields.io/badge/license-Big_Time-blue?style=flat-square)](LICENSE)


Simple post-quantum cryptography for browsers and Node. Encrypt a
message, or a symmetric key, to someone's public key.

This is [HPKE](https://www.rfc-editor.org/rfc/rfc9180) with a PQ/T hybrid
KEM. It stays secure as long as either ML-KEM-768 or X25519 is unbroken.
There is one fixed suite, so any two installs can read each other's
output: X-Wing (also called MLKEM768-X25519, `0x647A`), HKDF-SHA256, and
AES-256-GCM, in base mode. It follows
[draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/).

Read [the limits](#limits) before you use it.

<details><summary><h2>Contents</h2></summary>

<!-- toc -->

- [Install](#install)
- [Example](#example)
  * [Wrap a key](#wrap-a-key)
- [Limits](#limits)
- [API](#api)
  * [keygen](#keygen)
  * [encrypt](#encrypt)
  * [decrypt](#decrypt)
  * [create](#create)
  * [open](#open)
  * [info](#info)
  * [keyId](#keyid)
  * [verifyKeyId](#verifykeyid)
- [Key forms](#key-forms)
- [Wire formats](#wire-formats)
- [Errors](#errors)
- [Modules](#modules)
  * [ESM](#esm)
  * [Common JS](#common-js)
  * [pre-built JS](#pre-built-js)

<!-- tocstop -->

</details>

## Install

```sh
npm i -S @vanishing.page/simple-pqc
```

## Example

The recipient makes a keypair once, and stores it. Anyone who has the
public key can encrypt to it. Only the secret key can decrypt the result.

```js
import {
    keygen,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const keypair = await keygen()

// The sender only needs the public key
const encrypted = await encrypt.asString(keypair.publicKey, 'hello')

const text = await decrypt.fromString(keypair, encrypted)
// => 'hello'
```

Everything is exported from the `hpke` subpath. The root of the package
exports nothing.

### Wrap a key

Use `create` and `open` when you want an AES key to encrypt with
yourself. `create` makes the key, and wraps it to the recipient.

```js
import {
    keygen,
    create,
    open
} from '@vanishing.page/simple-pqc/hpke'

const keypair = await keygen()

// The sender encrypts with `key`, and sends `wrapped`
const { wrapped, key } = await create(keypair.publicKey)

// The recipient gets the same key back
const sameKey = await open(keypair, wrapped)
```

## Limits

- **The secret key is extractable bytes.** It is not a non-extractable
  `CryptoKey`, so any code that can read it can copy it. You decide how
  to store it.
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

Every function is async.

### keygen

```ts
function keygen (seed?:Uint8Array):Promise<Keypair>
```

Returns `{ publicKey, secretKey }`, both `Uint8Array`. The public key is
1216 bytes. The secret key is a 32-byte seed that the whole keypair is
derived from, so it is the only part you have to store.

```js
import { keygen } from '@vanishing.page/simple-pqc/hpke'

const keypair = await keygen()

// The same seed always gives the same keypair
const restored = await keygen(keypair.secretKey)
```

A seed must be 32 bytes that are random or that come out of a KDF.
`keygen` does not stretch a password, so never pass one in. The seed is
used as the secret key as it stands. It is not the `ikm` of HPKE
`DeriveKeyPair`, so another library's `deriveKeyPair` gives a different
keypair for the same bytes.

### encrypt

```ts
function encrypt (
    recipient:Recipient,
    message:string|Uint8Array,
    aesKey?:CryptoKey|Uint8Array,
    opts?:{ size?:128|256; info?:Uint8Array }
):Promise<Uint8Array>
```

Returns an encrypted message, which carries its own wrapped key. A string
is encrypted as UTF-8. `size` is the AES key size in bits, and defaults to
256.

#### encrypt.asString

Takes the same arguments, and returns a string. It has one more option,
`encoding`, which defaults to `base64url`.

```js
import { keygen, encrypt } from '@vanishing.page/simple-pqc/hpke'

const { publicKey } = await keygen()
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
    keygen,
    create,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const alice = await keygen()
const bob = await keygen()

const { key } = await create(alice, { extractable: true })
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
    keygen,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const keypair = await keygen()
const message = new Uint8Array([1, 2, 3])
const encrypted = await encrypt.asString(keypair, message)

const bytes = await decrypt.fromString(keypair, encrypted, {
    buffer: true
})
```

### create

```ts
function create (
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
    keygen,
    create,
    open
} from '@vanishing.page/simple-pqc/hpke'

const keypair = await keygen()
const { wrapped } = await create(keypair, { size: 128 })
const keyBytes = await open.raw(keypair, wrapped)
// => 16 bytes
```

### info

`info` binds a wrapped key or an encrypted message to a context, such as
the name of your app and what the message is for. It is not secret, and it
is not sent. Opening fails unless it is given the same bytes. It must be a
`Uint8Array`.

```js
import {
    keygen,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const keypair = await keygen()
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
    keygen,
    create,
    open,
    keyId,
    verifyKeyId
} from '@vanishing.page/simple-pqc/hpke'

const keypair = await keygen()
const { wrapped, key } = await create(keypair)
const id = await keyId(key)

const opened = await open(keypair, wrapped)
await verifyKeyId(opened, id)
// => true
```

## Key forms

A `Recipient` is any of these:

- The 1216 bytes of a public key
- An object with those bytes as `publicKey`, such as a keypair
- An object with a string `publicKey`, and an optional `encoding` that
  defaults to `base64url`

An `Opener` is either of these:

- The 32 bytes of a secret key
- An object with those bytes as `secretKey`, such as a keypair

No other field is read. The `Recipient`, `Opener` and `Keypair` types are
exported.

```js
import {
    keygen,
    encrypt,
    decrypt
} from '@vanishing.page/simple-pqc/hpke'

const { publicKey, secretKey } = await keygen()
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
16-byte tag.

## Errors

Failures reject with an `HpkeError`. Check its `code`, not its message. If
another error was the reason, it is on `cause`.

```js
import {
    keygen,
    encrypt,
    decrypt,
    HpkeError
} from '@vanishing.page/simple-pqc/hpke'

const encrypted = await encrypt(await keygen(), 'hello')

try {
    await decrypt(await keygen(), encrypted)
} catch (err) {
    if (!(err instanceof HpkeError)) throw err
    console.log(err.code)
    // => 'ERR_DECRYPT_FAILED'
}
```

| Code | Meaning |
| --- | --- |
| `ERR_INVALID_RECIPIENT_KEY` | The recipient is not a usable public key. |
| `ERR_INVALID_KEYPAIR` | The secret key, or the seed given to `keygen`, is not 32 bytes. |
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
import { keygen } from '@vanishing.page/simple-pqc/hpke'
```

### Common JS

This needs a version of Node that can `require` an ES module, because the
dependencies are ESM only. In the Node 22 line that is 22.12 or later.

```js
const { keygen } = require('@vanishing.page/simple-pqc/hpke')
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
    import { keygen, encrypt, decrypt } from './hpke.min.js'

    const keypair = await keygen()
    const encrypted = await encrypt(keypair, 'hello')
    console.log(await decrypt.asString(keypair, encrypted))
</script>
```
