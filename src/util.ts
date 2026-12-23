import { toString } from 'uint8arrays/to-string'
import {
    AEAD_ID,
    HASH_LENGTH,
    KDF_ID,
    KEM_ID,
    KEY_ID_LABEL,
    NONCE_LENGTH,
    TAG_LENGTH
} from './constants.js'

export type Bytes = Uint8Array<ArrayBuffer>

export const encoder = new TextEncoder()
const VERSION_LABEL = encoder.encode('HPKE-v1')
const SUITE_ID = concat(
    encoder.encode('HPKE'),
    uint16(KEM_ID),
    uint16(KDF_ID),
    uint16(AEAD_ID)
)

export function concat (...parts:Uint8Array[]):Bytes {
    const length = parts.reduce((sum, part) => sum + part.length, 0)
    const joined = new Uint8Array(length)
    let offset = 0
    for (const part of parts) {
        joined.set(part, offset)
        offset += part.length
    }

    return joined
}

/** A 2-byte big-endian integer. */
export function uint16 (n:number):Bytes {
    return new Uint8Array([n >> 8, n & 0xff])
}

/** RFC 9180 section 4, `LabeledExtract` */
export function labeledExtract (
    salt:Uint8Array,
    label:string,
    ikm:Uint8Array
):Promise<Bytes> {
    // HMAC pads a short key with zeros, so this is the same as an empty
    // salt. Not every WebCrypto will import an empty key.
    const key = salt.length ? salt : new Uint8Array(HASH_LENGTH)

    return hmac(
        key,
        concat(VERSION_LABEL, SUITE_ID, encoder.encode(label), ikm)
    )
}

/**
 * RFC 9180 section 4, `LabeledExpand`. This makes one HKDF block, so
 * `length` can be 32 at most, which is all this suite needs.
 */
export async function labeledExpand (
    prk:Uint8Array,
    label:string,
    info:Uint8Array,
    length:number
):Promise<Bytes> {
    const block = await hmac(prk, concat(
        uint16(length),
        VERSION_LABEL,
        SUITE_ID,
        encoder.encode(label),
        info,
        new Uint8Array([1])  // the HKDF block counter
    ))

    return block.slice(0, length)
}

/** AES-GCM with no additional data. The tag is the last 16 bytes. */
export async function aeadSeal (
    key:CryptoKey,
    nonce:Bytes,
    plaintext:Bytes
):Promise<Bytes> {
    return new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, tagLength: TAG_LENGTH * 8 },
        key,
        plaintext
    ))
}

/** Rejects with a WebCrypto error if the tag does not match. */
export async function aeadOpen (
    key:CryptoKey,
    nonce:Bytes,
    sealed:Bytes
):Promise<Bytes> {
    return new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, tagLength: TAG_LENGTH * 8 },
        key,
        sealed
    ))
}

export function importAesKey (
    bytes:Bytes,
    usages:KeyUsage[],
    extractable = false
):Promise<CryptoKey> {
    return crypto.subtle.importKey(
        'raw',
        bytes,
        'AES-GCM',
        extractable,
        usages
    )
}

/**
 * A fingerprint of an AES-GCM key, made by encrypting a fixed label with
 * it, so the key's bytes are not needed. The nonce is fixed too. That is
 * safe because it only ever encrypts this one label.
 */
export async function fingerprint (key:CryptoKey):Promise<string> {
    const label = encoder.encode(KEY_ID_LABEL)
    const nonce = (await sha256(label)).slice(0, NONCE_LENGTH)
    const sealed = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, tagLength: TAG_LENGTH * 8 },
        key,
        label
    )

    return toString(
        await sha256(concat(label, new Uint8Array(sealed))),
        'base64url'
    )
}

/**
 * Compare two strings without stopping at the first difference. Only
 * their lengths can show in the timing.
 */
export function constantTimeEqual (a:string, b:string):boolean {
    const left = encoder.encode(a)
    const right = encoder.encode(b)
    if (left.length !== right.length) return false

    let difference = 0
    for (let i = 0; i < left.length; i++) {
        difference |= left[i] ^ right[i]
    }

    return difference === 0
}

async function sha256 (data:Bytes):Promise<Bytes> {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', data))
}

async function hmac (key:Uint8Array, data:Bytes):Promise<Bytes> {
    const hmacKey = await crypto.subtle.importKey(
        'raw',
        new Uint8Array(key),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    )

    return new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, data))
}
