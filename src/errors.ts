/**
 * Stable codes for every failure. Branch on these, not on the message.
 */
export type HpkeErrorCode =
    // The recipient is not a usable public key
    |'ERR_INVALID_RECIPIENT_KEY'
    // The secret key, or a seed given to `keygen`, is not 32 bytes, or
    // the keypair is an unknown form
    |'ERR_INVALID_KEYPAIR'
    // A wrapped key is too short to hold an encapsulation and a tag
    |'ERR_MALFORMED_WRAPPED_KEY'
    // An encrypted message is too short for its own declared parts, or
    // a string input is not valid `base64url`
    |'ERR_MALFORMED_MESSAGE'
    // `size` is neither 128 nor 256
    |'ERR_INVALID_KEYSIZE'
    // A supplied AES key cannot be used
    |'ERR_INVALID_AES_KEY'
    // Another argument has the wrong type: `info` is not a `Uint8Array`,
    // the message to encrypt is neither a string nor a `Uint8Array`, or
    // the encoding to return is unknown
    |'ERR_INVALID_ARGUMENT'
    // The input has a valid length but did not open: the wrong secret
    // key, the wrong `info`, or tampering
    |'ERR_DECRYPT_FAILED'

/**
 * The only error this package throws. The original failure, if there
 * is one, is on `cause`.
 */
export class HpkeError extends Error {
    override readonly name = 'HpkeError'
    readonly code:HpkeErrorCode

    constructor (
        code:HpkeErrorCode,
        message:string,
        options?:ErrorOptions
    ) {
        super(message, options)
        this.code = code
    }
}
