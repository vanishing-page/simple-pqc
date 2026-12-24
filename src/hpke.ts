import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { fromString } from 'uint8arrays/from-string'
import { type SupportedEncodings, toString } from 'uint8arrays/to-string'
import { NONCE_LENGTH, SEED_LENGTH, TAG_LENGTH } from './constants.js'
import { HpkeError } from './errors.js'
import {
    aeadOpen,
    aeadSeal,
    concat,
    constantTimeEqual,
    encoder,
    fingerprint,
    importAesKey,
    uint16
} from './util.js'
import { unwrapKey, wrapKey } from './wrap.js'

export { HpkeError, type HpkeErrorCode } from './errors.js'

const KEY_USAGES:KeyUsage[] = ['encrypt', 'decrypt']
/** The wrapped key's length, at the start of an encrypted message */
const PREFIX_LENGTH = 2
// Keep a leading byte order mark, so that a string comes back unchanged
const decoder = new TextDecoder('utf-8', { ignoreBOM: true })

/**
 * A recipient's public key and secret key. The secret key is the seed
 * the whole keypair is derived from.
 */
export interface Keypair {
    /** 1216 bytes, safe to publish. */
    publicKey:Uint8Array<ArrayBuffer>;
    /** 32 bytes. Anyone who has this can open everything. */
    secretKey:Uint8Array<ArrayBuffer>;
}

/** A public key as a string, in the form it was received. */
export interface EncodedPublicKey {
    publicKey:string;
    /** How the string is encoded. Default `base64url`. */
    encoding?:SupportedEncodings;
}

/**
 * Who to encrypt to: the 1216 public key bytes, or any object that has
 * them as `publicKey`, such as a keypair. The public key can also be a
 * string, in the `encoding` given, or in `base64url` if there is none.
 * No other field is read.
 */
export type Recipient =
    |Uint8Array
    |{ publicKey:Uint8Array }
    |EncodedPublicKey

/**
 * What opens a wrapped key: the 32-byte seed, or any object that has it
 * as `secretKey`, such as a keypair. No other field is read.
 */
export type Opener = Uint8Array|{ secretKey:Uint8Array }

export interface CreateAESOptions {
    /** The AES key size in bits. Default 256. */
    size?:128|256;
    /** Context to bind in. Opening takes the same bytes. */
    info?:Uint8Array;
    /** Whether the key's bytes can be exported. Default false. */
    extractable?:boolean;
}

export interface OpenRawOptions {
    /** The same bytes that were given to `createAES`. */
    info?:Uint8Array;
}

export interface OpenOptions extends OpenRawOptions {
    /** Whether the key's bytes can be exported. Default false. */
    extractable?:boolean;
}

export interface EncryptOptions {
    /** The AES key size in bits. Default 256. */
    size?:128|256;
    /** Context to bind in. Decrypting takes the same bytes. */
    info?:Uint8Array;
}

export interface EncryptStringOptions extends EncryptOptions {
    /**
     * How to encode the encrypted message. Default `base64url`, which is
     * the only one that `decrypt.fromString` reads. Do not use `utf8`:
     * an encrypted message is not text, so it could not be decoded.
     */
    encoding?:SupportedEncodings;
}

export interface DecryptOptions {
    /** The same bytes that were given to `encrypt`. */
    info?:Uint8Array;
}

export interface FromStringOptions extends DecryptOptions {
    /** Return the plaintext as bytes, not a string. Default false. */
    buffer?:boolean;
}

/**
 * Create a keypair for a recipient.
 *
 * @param seed 32 bytes that are random or came out of a KDF. It is used
 * as the secret key as it stands, and is not stretched, so it must not
 * be a password. Random by default.
 * @throws {HpkeError} `ERR_INVALID_KEYPAIR` if the seed is not 32 bytes.
 */
export async function create (seed?:Uint8Array):Promise<Keypair> {
    if (seed !== undefined && !isSeed(seed)) {
        throw new HpkeError(
            'ERR_INVALID_KEYPAIR',
            `The seed must be a Uint8Array of ${SEED_LENGTH} bytes`
        )
    }

    const { publicKey, secretKey } = xwing.keygen(seed)
    return { publicKey, secretKey }
}

/**
 * Create an AES-GCM key, and wrap it to a recipient.
 *
 * @throws {HpkeError} `ERR_INVALID_RECIPIENT_KEY` if the recipient is
 * not a usable public key, `ERR_INVALID_KEYSIZE` if `size` is neither
 * 128 nor 256, `ERR_INVALID_ARGUMENT` if `info` is not a `Uint8Array`.
 */
export async function createAES (
    recipient:Recipient,
    opts:CreateAESOptions = {}
):Promise<{ wrapped:Uint8Array<ArrayBuffer>; key:CryptoKey }> {
    const { size = 256, info, extractable = false } = opts
    if (size !== 128 && size !== 256) {
        throw new HpkeError(
            'ERR_INVALID_KEYSIZE',
            'The key size must be 128 or 256'
        )
    }

    const keyBytes = crypto.getRandomValues(new Uint8Array(size / 8))
    const wrapped = await wrapKey(publicKeyOf(recipient), keyBytes, info)
    const key = await importAesKey(keyBytes, KEY_USAGES, extractable)

    return { wrapped, key }
}

/**
 * Recover the AES-GCM key from a wrapped key.
 *
 * @throws {HpkeError} `ERR_DECRYPT_FAILED` if the secret key or `info`
 * is wrong or the wrapped key was altered, `ERR_MALFORMED_WRAPPED_KEY`
 * if it is too short, `ERR_INVALID_KEYPAIR` if there is no usable secret
 * key, `ERR_INVALID_ARGUMENT` if `info` is not a `Uint8Array`.
 */
export async function open (
    keypair:Opener,
    wrapped:Uint8Array,
    opts:OpenOptions = {}
):Promise<CryptoKey> {
    const { info, extractable = false } = opts
    const keyBytes = await openRaw(keypair, wrapped, { info })
    return importAesKey(keyBytes, KEY_USAGES, extractable)
}

/** Like `open`, but returns the bytes of the key. */
open.raw = openRaw

async function openRaw (
    keypair:Opener,
    wrapped:Uint8Array,
    opts:OpenRawOptions = {}
):Promise<Uint8Array<ArrayBuffer>> {
    return unwrapKey(secretKeyOf(keypair), wrapped, opts.info)
}

/**
 * Encrypt a message to a recipient, with a new AES-GCM key each time,
 * unless one is supplied. The result carries the wrapped key: a 2-byte
 * big-endian length, the wrapped key, a 12-byte IV, then the ciphertext
 * and its tag.
 *
 * @param message A string is encrypted as UTF-8.
 * @param aesKey An AES-GCM key to use instead of a new one: 16 or 32
 * raw bytes, or a `CryptoKey` that is extractable and has the `encrypt`
 * usage. `size` is then ignored. Do not use one key for a very large
 * number of messages, because each IV is random.
 * @throws {HpkeError} `ERR_INVALID_RECIPIENT_KEY` if the recipient is
 * not a usable public key, `ERR_INVALID_KEYSIZE` if `size` is neither
 * 128 nor 256, `ERR_INVALID_AES_KEY` if the supplied AES key is not
 * usable, `ERR_INVALID_ARGUMENT` if `info` is not a `Uint8Array` or
 * the message is neither a string nor a `Uint8Array`.
 */
export async function encrypt (
    recipient:Recipient,
    message:string|Uint8Array,
    aesKey?:CryptoKey|Uint8Array,
    opts:EncryptOptions = {}
):Promise<Uint8Array<ArrayBuffer>> {
    const plaintext = plaintextOf(message)
    const { size, info } = opts
    const { wrapped, key } = aesKey === undefined ?
        await createAES(recipient, { size, info }) :
        await wrapSupplied(recipient, aesKey, info)
    const iv = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH))
    let sealed:Uint8Array

    try {
        sealed = await aeadSeal(key, iv, plaintext)
    } catch (cause) {
        // WebCrypto checks a supplied key's algorithm and usages
        throw invalidAesKey(cause)
    }

    return concat(uint16(wrapped.length), wrapped, iv, sealed)
}

/**
 * Like `encrypt`, but returns the encrypted message as a string.
 *
 * @throws {HpkeError} As `encrypt` does, and `ERR_INVALID_ARGUMENT` if
 * the encoding is unknown.
 */
encrypt.asString = async function (
    recipient:Recipient,
    message:string|Uint8Array,
    aesKey?:CryptoKey|Uint8Array,
    opts:EncryptStringOptions = {}
):Promise<string> {
    const { encoding = 'base64url', ...rest } = opts
    const encrypted = await encrypt(recipient, message, aesKey, rest)

    try {
        return toString(encrypted, encoding)
    } catch (cause) {
        throw new HpkeError(
            'ERR_INVALID_ARGUMENT',
            'The encoding is not a known one',
            { cause }
        )
    }
}

/**
 * Decrypt an encrypted message to the bytes of the plaintext.
 *
 * @throws {HpkeError} `ERR_DECRYPT_FAILED` if the secret key or `info`
 * is wrong or the message was altered, `ERR_MALFORMED_MESSAGE` if it is
 * too short for its parts, `ERR_MALFORMED_WRAPPED_KEY` if the wrapped
 * key it declares is too short to be one, `ERR_INVALID_KEYPAIR` if there
 * is no usable secret key, `ERR_INVALID_ARGUMENT` if `info` is not a
 * `Uint8Array`.
 */
export async function decrypt (
    keypair:Opener,
    message:Uint8Array,
    opts:DecryptOptions = {}
):Promise<Uint8Array<ArrayBuffer>> {
    if (
        !(message instanceof Uint8Array) ||
        message.length < PREFIX_LENGTH
    ) {
        throw malformedMessage()
    }

    const ivStart = PREFIX_LENGTH + (message[0] << 8 | message[1])
    const sealedStart = ivStart + NONCE_LENGTH
    if (message.length < sealedStart + TAG_LENGTH) throw malformedMessage()

    const iv = message.slice(ivStart, sealedStart)
    const sealed = message.slice(sealedStart)
    const wrapped = message.subarray(PREFIX_LENGTH, ivStart)
    const key = await open(keypair, wrapped, { info: opts.info })

    try {
        return await aeadOpen(key, iv, sealed)
    } catch (cause) {
        throw new HpkeError(
            'ERR_DECRYPT_FAILED',
            'The encrypted message did not decrypt',
            { cause }
        )
    }
}

/** Like `decrypt`, but returns the plaintext as a UTF-8 string. */
decrypt.asString = async function (
    ...args:Parameters<typeof decrypt>
):Promise<string> {
    return decoder.decode(await decrypt(...args))
}

/**
 * Like `decrypt`, but takes the encrypted message as a `base64url`
 * string. Returns a UTF-8 string, or bytes if `buffer` is true.
 *
 * @throws {HpkeError} As `decrypt` does, and `ERR_MALFORMED_MESSAGE` if
 * the string is not valid `base64url`.
 */
decrypt.fromString = decryptFromString

async function decryptFromString (
    keypair:Opener,
    message:string,
    opts:FromStringOptions&{ buffer:true }
):Promise<Uint8Array<ArrayBuffer>>
async function decryptFromString (
    keypair:Opener,
    message:string,
    opts?:FromStringOptions&{ buffer?:false }
):Promise<string>
async function decryptFromString (
    keypair:Opener,
    message:string,
    opts?:FromStringOptions
):Promise<string|Uint8Array<ArrayBuffer>>
async function decryptFromString (
    keypair:Opener,
    message:string,
    opts:FromStringOptions = {}
):Promise<string|Uint8Array<ArrayBuffer>> {
    const { buffer = false, info } = opts
    let bytes:Uint8Array
    try {
        bytes = fromString(message, 'base64url')
    } catch (cause) {
        throw new HpkeError(
            'ERR_MALFORMED_MESSAGE',
            'The encrypted message is not valid base64url',
            { cause }
        )
    }

    const plaintext = await decrypt(keypair, bytes, { info })

    return buffer ? plaintext : decoder.decode(plaintext)
}

/**
 * Get a stable id for an AES-GCM key. It is the same id that
 * `simple-hpke` gives the key. The key can be non-extractable, but it
 * needs the `encrypt` usage.
 *
 * @throws {HpkeError} `ERR_INVALID_AES_KEY` if it is not an AES-GCM key
 * with the `encrypt` usage.
 */
export async function keyId (key:CryptoKey):Promise<string> {
    try {
        return await fingerprint(key)
    } catch (cause) {
        // WebCrypto checks the key's algorithm and usages
        throw new HpkeError(
            'ERR_INVALID_AES_KEY',
            'The key must be an AES-GCM CryptoKey that can encrypt',
            { cause }
        )
    }
}

/**
 * Check a key against a stored key id, in constant time. A key that has
 * no key id rejects, and does not resolve false.
 *
 * @throws {HpkeError} `ERR_INVALID_AES_KEY` if it is not an AES-GCM key
 * with the `encrypt` usage.
 */
export async function verifyKeyId (
    key:CryptoKey,
    expected:string
):Promise<boolean> {
    return constantTimeEqual(await keyId(key), expected)
}

function plaintextOf (message:string|Uint8Array):Uint8Array<ArrayBuffer> {
    if (typeof message === 'string') return encoder.encode(message)
    // Copying any other value can give different bytes with no error
    if (message instanceof Uint8Array) return new Uint8Array(message)

    throw new HpkeError(
        'ERR_INVALID_ARGUMENT',
        'The message must be a string or a Uint8Array'
    )
}

/** Wrap an AES key that the caller already has. */
async function wrapSupplied (
    recipient:Recipient,
    aesKey:CryptoKey|Uint8Array,
    info?:Uint8Array
):Promise<{ wrapped:Uint8Array<ArrayBuffer>; key:CryptoKey }> {
    const keyBytes = await bytesOf(aesKey)
    // Nothing could open a wrapped key of any other size
    if (keyBytes.length !== 16 && keyBytes.length !== 32) {
        throw invalidAesKey()
    }

    const wrapped = await wrapKey(publicKeyOf(recipient), keyBytes, info)
    const key = aesKey instanceof Uint8Array ?
        await importAesKey(keyBytes, ['encrypt']) :
        aesKey

    return { wrapped, key }
}

async function bytesOf (
    aesKey:CryptoKey|Uint8Array
):Promise<Uint8Array<ArrayBuffer>> {
    if (aesKey instanceof Uint8Array) return new Uint8Array(aesKey)

    try {
        // This rejects a key that is not extractable
        return new Uint8Array(await crypto.subtle.exportKey('raw', aesKey))
    } catch (cause) {
        throw invalidAesKey(cause)
    }
}

function invalidAesKey (cause?:unknown):HpkeError {
    return new HpkeError(
        'ERR_INVALID_AES_KEY',
        'The AES key must be 16 or 32 bytes, or an extractable AES-GCM ' +
            'CryptoKey of that size that can encrypt',
        cause === undefined ? undefined : { cause }
    )
}

function malformedMessage ():HpkeError {
    return new HpkeError(
        'ERR_MALFORMED_MESSAGE',
        'The encrypted message is too short, or is not a Uint8Array'
    )
}

function secretKeyOf (keypair:Opener):Uint8Array {
    const secretKey = keypair instanceof Uint8Array ?
        keypair :
        keypair?.secretKey

    if (!isSeed(secretKey)) {
        throw new HpkeError(
            'ERR_INVALID_KEYPAIR',
            `The secret key must be a Uint8Array of ${SEED_LENGTH} bytes`
        )
    }

    return secretKey
}

function publicKeyOf (recipient:Recipient):Uint8Array {
    if (recipient instanceof Uint8Array) return recipient
    if (!isEncoded(recipient)) return recipient?.publicKey

    const { publicKey, encoding = 'base64url' } = recipient
    try {
        return fromString(publicKey, encoding)
    } catch (cause) {
        throw new HpkeError(
            'ERR_INVALID_RECIPIENT_KEY',
            'The public key string does not decode',
            { cause }
        )
    }
}

function isEncoded (
    recipient:Exclude<Recipient, Uint8Array>
):recipient is EncodedPublicKey {
    return typeof recipient?.publicKey === 'string'
}

function isSeed (value:unknown):value is Uint8Array {
    return value instanceof Uint8Array && value.length === SEED_LENGTH
}
