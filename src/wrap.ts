import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import {
    AEAD_KEY_LENGTH,
    ENC_LENGTH,
    MODE_BASE,
    NONCE_LENGTH,
    TAG_LENGTH
} from './constants.js'
import { HpkeError } from './errors.js'
import {
    type Bytes,
    aeadOpen,
    aeadSeal,
    concat,
    importAesKey,
    labeledExpand,
    labeledExtract
} from './util.js'

const EMPTY = new Uint8Array(0)

/**
 * Wrap key bytes to a public key. The result is a standard single-shot
 * HPKE seal: the encapsulation, then the AEAD output.
 */
export async function wrapKey (
    publicKey:Uint8Array,
    keyBytes:Bytes,
    info:Uint8Array = EMPTY
):Promise<Bytes> {
    checkInfo(info)
    const { cipherText: enc, sharedSecret } = encapsulate(publicKey)
    const { key, nonce } = await keySchedule(sharedSecret, info)

    const aeadKey = await importAesKey(key, ['encrypt'])

    return concat(enc, await aeadSeal(aeadKey, nonce, keyBytes))
}

/**
 * Recover the key bytes from a wrapped key. Every way that one of a
 * valid length can fail to open has the same code.
 */
export async function unwrapKey (
    secretKey:Uint8Array,
    wrapped:Uint8Array,
    info:Uint8Array = EMPTY
):Promise<Bytes> {
    checkInfo(info)
    if (
        !(wrapped instanceof Uint8Array) ||
        wrapped.length < ENC_LENGTH + TAG_LENGTH
    ) {
        throw new HpkeError(
            'ERR_MALFORMED_WRAPPED_KEY',
            'The wrapped key is too short, or is not a Uint8Array'
        )
    }

    const enc = wrapped.subarray(0, ENC_LENGTH)
    const sealed = new Uint8Array(wrapped.subarray(ENC_LENGTH))
    let keyBytes:Bytes

    try {
        // noble throws here if the X25519 part is a low-order point. A
        // wrong secret key does not throw until the AEAD step.
        const sharedSecret = xwing.decapsulate(enc, secretKey)
        const { key, nonce } = await keySchedule(sharedSecret, info)
        const aeadKey = await importAesKey(key, ['decrypt'])
        keyBytes = await aeadOpen(aeadKey, nonce, sealed)
    } catch (cause) {
        throw new HpkeError(
            'ERR_DECRYPT_FAILED',
            'The wrapped key did not open',
            { cause }
        )
    }

    // Another implementation can seal anything. Only an AES key is one.
    if (keyBytes.length !== 16 && keyBytes.length !== 32) {
        throw new HpkeError(
            'ERR_DECRYPT_FAILED',
            'The wrapped key does not hold a 128-bit or 256-bit key'
        )
    }

    return keyBytes
}

/**
 * Copying anything else into the key schedule can give zero bytes with
 * no error, and then the key is not bound to the caller's `info`.
 */
function checkInfo (info:unknown):void {
    if (!(info instanceof Uint8Array)) {
        throw new HpkeError(
            'ERR_INVALID_ARGUMENT',
            'The info must be a Uint8Array'
        )
    }
}

function encapsulate (publicKey:Uint8Array) {
    try {
        return xwing.encapsulate(publicKey)
    } catch (cause) {
        throw new HpkeError(
            'ERR_INVALID_RECIPIENT_KEY',
            'The recipient is not a usable public key',
            { cause }
        )
    }
}

/**
 * The RFC 9180 key schedule in base mode. X-Wing is not a DHKEM, so its
 * shared secret goes in as it is. A single-shot seal is at sequence 0,
 * where the nonce is the base nonce.
 */
async function keySchedule (
    sharedSecret:Uint8Array,
    info:Uint8Array
):Promise<{ key:Bytes; nonce:Bytes }> {
    const [pskIdHash, infoHash, secret] = await Promise.all([
        labeledExtract(EMPTY, 'psk_id_hash', EMPTY),
        labeledExtract(EMPTY, 'info_hash', info),
        labeledExtract(sharedSecret, 'secret', EMPTY)
    ])
    const context = concat(
        new Uint8Array([MODE_BASE]),
        pskIdHash,
        infoHash
    )
    const [key, nonce] = await Promise.all([
        labeledExpand(secret, 'key', context, AEAD_KEY_LENGTH),
        labeledExpand(secret, 'base_nonce', context, NONCE_LENGTH)
    ])

    return { key, nonce }
}
