// The one suite this package uses. The ids are from the HPKE registry.
export const KEM_ID = 0x647a  // X-Wing, also called MLKEM768-X25519
export const KDF_ID = 0x0001  // HKDF-SHA256
export const AEAD_ID = 0x0002  // AES-256-GCM

// RFC 9180 base mode
export const MODE_BASE = 0x00

/** X-Wing encapsulation */
export const ENC_LENGTH = 1120
/** The secret key is a seed */
export const SEED_LENGTH = 32

/** HMAC-SHA256 output */
export const HASH_LENGTH = 32
/** The AEAD key, for AES-256-GCM */
export const AEAD_KEY_LENGTH = 32
export const NONCE_LENGTH = 12
export const TAG_LENGTH = 16

/**
 * This is the label from `simple-hpke`, on purpose. Changing it changes
 * every key id, including those that an app has already stored.
 */
export const KEY_ID_LABEL = 'simple-hpke/keyId/v1'
