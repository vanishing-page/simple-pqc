import { test, type Test } from '@substrate-system/tapzero'
import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core'
import { XWing } from '@hpke/hybridkem-x-wing'
import { fromString, toString } from 'uint8arrays'
import {
    create,
    createAES,
    decrypt,
    encrypt,
    keyId,
    open,
    HpkeError,
    verifyKeyId,
    type HpkeErrorCode,
    type Keypair
} from '../src/hpke.js'

// A second HPKE implementation. It does not use noble for ML-KEM.
const suite = new CipherSuite({
    kem: new XWing(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm()
})

// Sealed once by @hpke/core 1.10.1 with @hpke/hybridkem-x-wing 0.7.1, to
// the keypair of the seed 00 01 02 ... 1f. Do not regenerate it to make a
// test pass: it is here to catch a change in either library.
const KNOWN_ANSWER = {
    seed: new Uint8Array(32).map((_, i) => i),
    info: new TextEncoder().encode('simple-pqc known answer'),
    keyBytes: new Uint8Array(32).map((_, i) => 0xa0 + i),
    wrapped: fromString([
        '_siKUeUDR5KQoefBhNynMowsTGTrwvAEEy_C93hZ-r7GlaLU621AaVpQNcrfOzrO6kFt',
        'nhb2pKrjbhqmRGb0A2mhRvwzafI_Vs77her5NU4UUThnTGcLkZYwWCbKHMVooNSj3_OA',
        '7BQ1xZP1lMHn_H0TNlAaj2miPWZD0_xG2uOKxNhm3TOK2W3RI5ccg8x0vqWkaCfXVggy',
        'Bp2JeMxDJgr2aZX1i3TSvKVvj741HPhFPgeku1AJb6AdVJ73bScbkTVMq2Ak_p8Aeo0D',
        'BfarPYiQkvh9ZJOhft2h0tgO0PQOyJ78C_zfJi21t0nYl_65WEB5ZkZFKaDQ_ymevy5K',
        '81J5KH97W2Rrzmq0UuXXp_Zt5FQPkFnMtAKVY4tSMknqFr5yXFtwV4V1RQ7G4yQS-xed',
        'ZdycOeYg95Z6tmY4Z7AhOhqTjxoCOIzUEAFTFc4nEbubIYE_ZMszRfrhwzcf1BmK4zjL',
        'sKlkD3uRAaJywqQZ4j1ZPKXxLF1_LiDe0mnrO6tZg52Ruj8hcXkWitbRpahPf0k71TZK',
        '4wI85AwTmvoC0HhNp5wV28EjZ1tsrLy-LSJ5zMHAe_CTCM1filHeavgzF8k0057P7iUo',
        'lM8rq4B0xQc-dU2G50qoreH256o5VvOnLGvb_cIZCyuVePyIhXJB1YwD51I-zClHbyc3',
        'z2xNN9-brpc1T0NO7B9ktfwS53zS2zLZDzqWKPVJqt_nHSh_YSx-KG1G6QO3TH0dhMct',
        'n9sQ1G9jh_Llmq0bTIonxi2TAoqymBhuUNFbAHp6J9YZb1KxkPKpZIAQyEnsvutbP3lZ',
        'dnagBmegRECxCpXv4g7c3armFwtp-TczYYujBYm3k0xcuFMt8s-cQZlMEcL8UJb6rs2J',
        '2LAUneH5M0EpAbNYFzAzJ-bPRQe2WbLRMhZx6PL9MC-DCaApL7_SZTLCvqNBILwyav_w',
        'Iba98xAqY1leK85Hc7IGqzhIolx45lwvbapi1b3tS4YS6KDrL9tbkgTT8PSsAoxmedf-',
        'cIbiq2u5W5QQtlnJg5qZpSxdDrWYFEEI-ugF5-FzQr8oEjkAk9ZNT9HpeZqWsjOR7vDd',
        'F1bS_-6P7PD1V6oxmqkfSpFp4uNc9zds59UMQWXGykiP0s84sJj57m2BvL9sxDkQnuq1',
        'YNvxkiscWpNGLiR3r41wtWMS70OI16a5sPjYLw2GYePevutThomdqFDw3VTsh2E7YwM0',
        'FcCcUvK4kyv8utjNXSswHXHpvXYTDuSOlx555bjugq6KichYsOIeO9FrljN1Kr-ucTdR',
        'KGKk-zrhfpqeDq3RXfmAUFj1Vi2g_dp2jWe_3X2iB5HUFek9weKtr2yFh87RFoLcjr_y',
        'CV9I59tiSbVUCKyR8RuA-scWbI8GbkiRsthg9IfMb80omCzTt-upwpHOQ3welwDVY7UK',
        'mcc6fJQGqiLEOpYbFbGTk_8bkhhcF_GDxYL-xJSptAbgs958jFrhjSe9LoA0FRlUZ72j',
        'IwCckfIen1_YLQqv52hTNeqslEHwYntbDsPzqbM0x-Fzb_8_xf2UzRvIS1rMQg'
    ].join(''), 'base64url')
}

// Made by `keyId` from simple-hpke 0.3.3 on 2026-12-22, for AES-GCM keys
// imported from these bytes. An app has ids like these in storage, so do
// not regenerate them to make a test pass.
const SIMPLE_HPKE_KEY_IDS = [
    {
        keyBytes: new Uint8Array(32).map((_, i) => i),
        id: 'sxyAbwIZ8iV-TobW8f6KAhyvuxT4go8Ei4zOj91D264'
    },
    {
        keyBytes: new Uint8Array(16).map((_, i) => i),
        id: 'TNWC257g_XMs-hhwg1vQ4c1CGuoh3UwEUwstxqYyudw'
    }
]

test('create returns a public key and a secret key', async t => {
    const keypair = await create()

    t.ok(keypair.publicKey instanceof Uint8Array,
        'the public key is a Uint8Array')
    t.equal(keypair.publicKey.length, 1216, 'the public key is 1216 bytes')
    t.ok(keypair.secretKey instanceof Uint8Array,
        'the secret key is a Uint8Array')
    t.equal(keypair.secretKey.length, 32, 'the secret key is 32 bytes')
})

test('create gives a different secret key each time', async t => {
    const first = await create()
    const second = await create()

    t.notDeepEqual(first.secretKey, second.secretKey,
        'the secret keys are different')
})

test('create rebuilds the same keypair from a seed', async t => {
    const seed = new Uint8Array(32).map((_, i) => i)
    const first = await create(seed)
    const second = await create(seed)

    t.deepEqual(first.secretKey, seed, 'the secret key is the seed')
    t.deepEqual(first.publicKey, second.publicKey,
        'the same seed gives the same public key')
})

test('create rejects a seed that is not 32 bytes', async t => {
    for (const length of [0, 31, 33, 64]) {
        const err = await rejection(create(new Uint8Array(length)))
        t.ok(err instanceof HpkeError,
            `a ${length} byte seed rejects with an HpkeError`)
        t.equal((err as HpkeError).code, 'ERR_INVALID_KEYPAIR',
            `a ${length} byte seed has the right code`)
    }

    // A caller without types can pass anything
    const notBytes = '0'.repeat(32) as unknown as Uint8Array
    const err = await rejection(create(notBytes))
    t.ok(err instanceof HpkeError, 'a string rejects with an HpkeError')
    t.equal((err as HpkeError).code, 'ERR_INVALID_KEYPAIR',
        'a string has the right code')
})

test('an HpkeError is an Error with a name and a code', async t => {
    const err = await rejection(create(new Uint8Array(1)))

    t.ok(err instanceof Error, 'is an Error')
    t.equal((err as HpkeError).name, 'HpkeError', 'has its own name')
    t.equal((err as HpkeError).code, 'ERR_INVALID_KEYPAIR', 'has a code')
})

test('createAES makes a 256-bit key and its wrapped key', async t => {
    const { publicKey } = await create()
    const { wrapped, key } = await createAES(publicKey)

    t.ok(wrapped instanceof Uint8Array, 'the wrapped key is a Uint8Array')
    t.equal(wrapped.length, 1168, 'the wrapped key is 1168 bytes')
    t.deepEqual(key.algorithm as AesKeyAlgorithm,
        { name: 'AES-GCM', length: 256 },
        'the key is a 256-bit AES-GCM key')
})

test('createAES makes a 128-bit key when asked', async t => {
    const { publicKey } = await create()
    const { wrapped, key } = await createAES(publicKey, { size: 128 })

    t.equal(wrapped.length, 1152, 'the wrapped key is 1152 bytes')
    t.deepEqual(key.algorithm as AesKeyAlgorithm,
        { name: 'AES-GCM', length: 128 },
        'the key is a 128-bit AES-GCM key')
})

test('createAES gives a different wrapped key each time', async t => {
    const { publicKey } = await create()
    const first = await createAES(publicKey)
    const second = await createAES(publicKey)

    t.notDeepEqual(first.wrapped, second.wrapped,
        'the wrapped keys are different')
})

test('open returns the key that createAES made', async t => {
    const keypair = await create()
    const { wrapped, key } = await createAES(keypair)
    const opened = await open(keypair, wrapped)

    t.equal(opened.algorithm.name, 'AES-GCM', 'it is an AES-GCM key')
    t.deepEqual([...opened.usages].sort(), ['decrypt', 'encrypt'],
        'it can encrypt and decrypt')
    t.ok(await areSameKey(key, opened),
        'each key decrypts what the other encrypted')
})

test('open.raw returns the key bytes', async t => {
    const keypair = await create()

    for (const size of [128, 256] as const) {
        const { wrapped, key } = await createAES(keypair, { size })
        const bytes = await open.raw(keypair, wrapped)
        t.ok(bytes instanceof Uint8Array, 'it is a Uint8Array')
        t.equal(bytes.length, size / 8, `a ${size}-bit key has that length`)

        const imported = await crypto.subtle.importKey(
            'raw',
            bytes,
            'AES-GCM',
            false,
            ['encrypt', 'decrypt']
        )
        t.ok(await areSameKey(key, imported),
            `they are the bytes of the ${size}-bit key`)
    }
})

test('every recipient form opens with every keypair form', async t => {
    const keypair = await create()
    const recipients = {
        'public key bytes': keypair.publicKey,
        'a keypair': keypair,
        'an object with only a public key': { publicKey: keypair.publicKey }
    }
    const openers = {
        'a seed': keypair.secretKey,
        'a keypair': keypair,
        'an object with only a secret key': { secretKey: keypair.secretKey }
    }

    for (const [to, recipient] of Object.entries(recipients)) {
        const { wrapped, key } = await createAES(recipient)
        for (const [by, opener] of Object.entries(openers)) {
            t.ok(await areSameKey(key, await open(opener, wrapped)),
                `created for ${to}, opened by ${by}`)
        }
    }
})

test('a wrapped key opens only with the info it was made with', async t => {
    const keypair = await create()
    const info = new TextEncoder().encode('one purpose')
    const other = new TextEncoder().encode('another purpose')
    const { wrapped, key } = await createAES(keypair, { info })

    t.ok(await areSameKey(key, await open(keypair, wrapped, { info })),
        'the same info opens it')

    for (const opts of [{ info: other }, {}, undefined]) {
        const label = opts?.info ? 'a different info' : 'no info'
        await failsToOpen(t, label, 'ERR_DECRYPT_FAILED',
            keypair, wrapped, opts)
    }

    const plain = await createAES(keypair)
    await failsToOpen(t, 'an info it was not made with',
        'ERR_DECRYPT_FAILED', keypair, plain.wrapped, { info })
})

test('an info that is not a Uint8Array is rejected', async t => {
    const keypair = await create()
    const { wrapped } = await createAES(keypair)
    const encrypted = await encrypt(keypair, 'hello')
    const encoded = await encrypt.asString(keypair, 'hello')
    const aesKey = new Uint8Array(32)
    const infos = {
        'a string': 'abc',
        'an empty string': '',
        null: null,
        'an ArrayBuffer': new ArrayBuffer(4),
        'an array of bytes': [1, 2, 3],
        'a wider typed array': new Uint16Array([1, 300])
    }

    for (const [label, value] of Object.entries(infos)) {
        const opts = { info: value as unknown as Uint8Array }
        const calls = {
            createAES: () => createAES(keypair, opts),
            open: () => open(keypair, wrapped, opts),
            'open.raw': () => open.raw(keypair, wrapped, opts),
            encrypt: () => encrypt(keypair, 'hello', undefined, opts),
            'encrypt with a key': () => {
                return encrypt(keypair, 'hello', aesKey, opts)
            },
            'encrypt.asString': () => {
                return encrypt.asString(keypair, 'hello', undefined, opts)
            },
            decrypt: () => decrypt(keypair, encrypted, opts),
            'decrypt.asString': () => {
                return decrypt.asString(keypair, encrypted, opts)
            },
            'decrypt.fromString': () => {
                return decrypt.fromString(keypair, encoded, opts)
            }
        }

        for (const [name, call] of Object.entries(calls)) {
            t.equal(codeOf(await rejection(call())), 'ERR_INVALID_ARGUMENT',
                `${label} has the right code from ${name}`)
        }
    }
})

test('a different keypair does not open a wrapped key', async t => {
    const { wrapped } = await createAES(await create())
    await failsToOpen(t, 'a different keypair', 'ERR_DECRYPT_FAILED',
        await create(), wrapped)
})

test('a wrapped key with a flipped byte does not open', async t => {
    const keypair = await create()
    const { wrapped } = await createAES(keypair)
    const positions = {
        'the ML-KEM part': 0,
        'the X25519 part': 1100,
        'the last byte of the encapsulation': 1119,
        'the encrypted key': 1120,
        'the tag': wrapped.length - 1
    }

    for (const [part, position] of Object.entries(positions)) {
        const tampered = wrapped.slice()
        tampered[position] ^= 0xff
        await failsToOpen(t, `a flipped byte in ${part}`,
            'ERR_DECRYPT_FAILED', keypair, tampered)
    }
})

test('a wrapped key that is too short is malformed', async t => {
    const keypair = await create()
    const { wrapped } = await createAES(keypair)

    // An encapsulation and a tag are 1136 bytes
    for (const length of [0, 1, 1120, 1135]) {
        await failsToOpen(t, `${length} bytes`, 'ERR_MALFORMED_WRAPPED_KEY',
            keypair, wrapped.slice(0, length))
    }

    await failsToOpen(t, '1136 bytes, which is long enough,',
        'ERR_DECRYPT_FAILED', keypair, wrapped.slice(0, 1136))
    await failsToOpen(t, 'a string', 'ERR_MALFORMED_WRAPPED_KEY',
        keypair, 'a'.repeat(1168) as unknown as Uint8Array)
})

test('createAES rejects any other key size', async t => {
    const { publicKey } = await create()

    for (const size of [0, 64, 192, 512, '256', null]) {
        const err = await rejection(
            createAES(publicKey, { size: size as unknown as 256 })
        )
        t.equal(codeOf(err), 'ERR_INVALID_KEYSIZE',
            `${JSON.stringify(size)} has the right code`)
    }
})

test('keys are extractable only when asked', async t => {
    const keypair = await create()
    const { wrapped, key } = await createAES(keypair)
    const extractable = await createAES(keypair, { extractable: true })

    t.equal(key.extractable, false, 'not by default from createAES')
    t.equal((await open(keypair, wrapped)).extractable, false,
        'not by default from open')
    t.equal(extractable.key.extractable, true, 'when asked of createAES')
    t.equal(
        (await open(keypair, wrapped, { extractable: true })).extractable,
        true,
        'when asked of open'
    )

    const exported = await crypto.subtle.exportKey('raw', extractable.key)
    t.deepEqual(new Uint8Array(exported),
        await open.raw(keypair, extractable.wrapped),
        'the exported bytes are the wrapped ones')
})

test('createAES rejects public key bytes of the wrong length', async t => {
    const { publicKey } = await create()
    const lengths = {
        'no bytes': new Uint8Array(0),
        'a secret key': new Uint8Array(32),
        'one byte too few': publicKey.slice(1),
        'one byte too many': new Uint8Array(1217)
    }

    for (const [label, bytes] of Object.entries(lengths)) {
        await failsToCreate(t, label, bytes)
        await failsToCreate(t, `${label}, in an object,`,
            { publicKey: bytes })
    }
})

test('createAES rejects a recipient of an unknown form', async t => {
    const { publicKey, secretKey } = await create()
    const recipients = {
        'a number': 1216,
        null: null,
        undefined,
        'an array of bytes': Array.from(publicKey),
        'an ArrayBuffer': publicKey.buffer,
        'an empty object': {},
        'an object with only a secret key': { secretKey },
        'an object with a null public key': { publicKey: null },
        'an object with a number as public key': { publicKey: 1216 }
    }

    for (const [label, recipient] of Object.entries(recipients)) {
        await failsToCreate(t, label, recipient)
    }
})

test('createAES rejects a low-order X25519 public key', async t => {
    const { publicKey } = await create()
    // The X25519 half is the last 32 bytes
    const err = await failsToCreate(t, 'an all zero X25519 half',
        publicKey.slice().fill(0, 1184))
    t.ok((err as Error).cause, 'the original error is the cause')
})

test('createAES rejects an invalid ML-KEM public key', async t => {
    const { publicKey } = await create()
    // Every coefficient is over the modulus, which FIPS 203 forbids
    const err = await failsToCreate(t, 'an all 0xff ML-KEM half',
        publicKey.slice().fill(0xff, 0, 1184))
    t.ok((err as Error).cause, 'the original error is the cause')
})

test('open rejects a secret key that is not 32 bytes', async t => {
    const { publicKey } = await create()
    const { wrapped } = await createAES(publicKey)

    for (const length of [0, 31, 33, 64]) {
        const secretKey = new Uint8Array(length)
        const keypair = { publicKey, secretKey }
        await failsToOpen(t, `a bare ${length} byte secret key`,
            'ERR_INVALID_KEYPAIR', secretKey, wrapped)
        await failsToOpen(t, `a keypair with a ${length} byte secret key`,
            'ERR_INVALID_KEYPAIR', keypair, wrapped)
    }
})

test('open rejects a keypair of an unknown form', async t => {
    const { publicKey, secretKey } = await create()
    const { wrapped } = await createAES(publicKey)
    const keypairs = {
        'a string': 'a'.repeat(32),
        'a number': 32,
        null: null,
        undefined,
        'an array of bytes': Array.from(secretKey),
        'an empty object': {},
        'an object with only a public key': { publicKey },
        'an object with a null secret key': { secretKey: null },
        'an object with a string secret key': { secretKey: 'a'.repeat(32) }
    }

    for (const [label, keypair] of Object.entries(keypairs)) {
        await failsToOpen(t, label, 'ERR_INVALID_KEYPAIR',
            keypair as unknown as Keypair, wrapped)
    }
})

test('a wrapped key with a low-order X25519 part does not open', async t => {
    const keypair = await create()

    for (const size of [128, 256] as const) {
        const { wrapped } = await createAES(keypair, { size })
        // The X25519 part is the last 32 bytes of the encapsulation
        wrapped.fill(0, 1088, 1120)
        await failsToOpen(t, `an all zero X25519 part, ${size}-bit key,`,
            'ERR_DECRYPT_FAILED', keypair, wrapped)
        const err = await rejection(open.raw(keypair, wrapped))
        t.ok((err as Error).cause, 'the original error is the cause')
    }
})

test('another HPKE implementation opens a wrapped key', async t => {
    const keypair = await create()
    const recipientKey = await suite.kem.importKey(
        'raw',
        keypair.secretKey.buffer,
        false
    )

    for (const info of [undefined, new TextEncoder().encode('a purpose')]) {
        for (const size of [128, 256] as const) {
            const { wrapped } = await createAES(keypair, { info, size })
            const opened = await suite.open(
                { recipientKey, enc: wrapped.slice(0, 1120).buffer, info },
                wrapped.slice(1120).buffer
            )
            t.deepEqual(
                new Uint8Array(opened),
                await open.raw(keypair, wrapped, { info }),
                `it gets the ${size}-bit key, ${info ? 'with' : 'without'} info`
            )
        }
    }
})

test('a wrapped key from another HPKE implementation opens', async t => {
    const keypair = await create()
    const keyBytes = crypto.getRandomValues(new Uint8Array(32))

    for (const info of [undefined, new TextEncoder().encode('a purpose')]) {
        const wrapped = await sealElsewhere(keypair, keyBytes, info)
        t.deepEqual(await open.raw(keypair, wrapped, { info }), keyBytes,
            `open.raw gets the key, ${info ? 'with' : 'without'} info`)
        t.equal((await open(keypair, wrapped, { info })).type, 'secret',
            `open gets a key, ${info ? 'with' : 'without'} info`)
    }
})

test('a seal that does not hold an AES key does not open', async t => {
    const keypair = await create()

    for (const length of [0, 20, 24, 33]) {
        const wrapped = await sealElsewhere(keypair, new Uint8Array(length))
        await failsToOpen(t, `a seal of ${length} bytes`,
            'ERR_DECRYPT_FAILED', keypair, wrapped)
    }
})

test('the known-answer wrapped key opens', async t => {
    const { seed, wrapped, info, keyBytes } = KNOWN_ANSWER
    t.deepEqual(await open.raw(seed, wrapped, { info }), keyBytes,
        'it opens to the known key bytes')
})

test('decrypt.asString returns the string that was encrypted', async t => {
    const keypair = await create()
    const messages = {
        'plain text': 'hello',
        'non-ASCII text': 'na\u00efve \u65e5\u672c\u8a9e \u{1f511}',
        'text that starts with a byte order mark': '\ufeffhello',
        'an empty string': ''
    }

    for (const [label, message] of Object.entries(messages)) {
        const encrypted = await encrypt(keypair, message)
        t.ok(encrypted instanceof Uint8Array,
            `${label} encrypts to a Uint8Array`)
        t.equal(await decrypt.asString(keypair, encrypted), message,
            `${label} comes back the same`)
    }
})

test('decrypt returns the bytes that were encrypted', async t => {
    const keypair = await create()
    const messages = {
        'every byte value': new Uint8Array(256).map((_, i) => i),
        'an empty message': new Uint8Array(0),
        'a view into a larger buffer':
            new Uint8Array(64).map((_, i) => i).subarray(10, 20)
    }

    for (const [label, message] of Object.entries(messages)) {
        const encrypted = await encrypt(keypair, message)
        const decrypted = await decrypt(keypair, encrypted)
        t.ok(decrypted instanceof Uint8Array,
            `${label} decrypts to a Uint8Array`)
        t.deepEqual(decrypted, new Uint8Array(message),
            `${label} comes back the same`)
    }
})

test('a message to any recipient form decrypts with any keypair form',
    async t => {
        const keypair = await create()
        const recipients = {
            'public key bytes': keypair.publicKey,
            'a keypair': keypair
        }
        const openers = {
            'a seed': keypair.secretKey,
            'a keypair': keypair
        }

        for (const [to, recipient] of Object.entries(recipients)) {
            const encrypted = await encrypt(recipient, 'hello')
            for (const [by, opener] of Object.entries(openers)) {
                t.equal(await decrypt.asString(opener, encrypted), 'hello',
                    `encrypted to ${to}, decrypted by ${by}`)
            }
        }
    })

test('encrypting a message twice gives different results', async t => {
    const { publicKey } = await create()
    const first = await encrypt(publicKey, 'hello')
    const second = await encrypt(publicKey, 'hello')

    t.notDeepEqual(first, second, 'the encrypted messages are different')
    t.notDeepEqual(first.slice(2, 1170), second.slice(2, 1170),
        'the wrapped keys are different')
    t.notDeepEqual(first.slice(1170, 1182), second.slice(1170, 1182),
        'the IVs are different')
})

test('an encrypted message has the documented length and prefix', async t => {
    const keypair = await create()

    for (const length of [0, 1, 1000]) {
        const message = new Uint8Array(length)
        const standard = await encrypt(keypair, message)
        const small = await encrypt(keypair, message, undefined, {
            size: 128
        })

        t.equal(standard.length, length + 1198,
            `${length} bytes with a 256-bit key`)
        t.deepEqual(standard.slice(0, 2), new Uint8Array([0x04, 0x90]),
            'the prefix is 1168')
        t.equal(small.length, length + 1182,
            `${length} bytes with a 128-bit key`)
        t.deepEqual(small.slice(0, 2), new Uint8Array([0x04, 0x80]),
            'the prefix is 1152')
        t.deepEqual(await decrypt(keypair, small), message,
            'the message with a 128-bit key decrypts')
    }
})

test('encrypt rejects any other key size', async t => {
    const { publicKey } = await create()

    for (const size of [0, 64, 192, 512, '256', null]) {
        const err = await rejection(encrypt(publicKey, 'hello', undefined, {
            size: size as unknown as 256
        }))
        t.equal(codeOf(err), 'ERR_INVALID_KEYSIZE',
            `${JSON.stringify(size)} has the right code`)
    }
})

test('a message decrypts only with the info it was made with', async t => {
    const keypair = await create()
    const info = new TextEncoder().encode('one purpose')
    const other = new TextEncoder().encode('another purpose')
    const encrypted = await encrypt(keypair, 'hello', undefined, { info })

    t.equal(await decrypt.asString(keypair, encrypted, { info }), 'hello',
        'the same info decrypts it')
    await failsToDecrypt(t, 'a different info', 'ERR_DECRYPT_FAILED',
        keypair, encrypted, { info: other })
    await failsToDecrypt(t, 'no info', 'ERR_DECRYPT_FAILED',
        keypair, encrypted)

    const plain = await encrypt(keypair, 'hello')
    await failsToDecrypt(t, 'an info it was not made with',
        'ERR_DECRYPT_FAILED', keypair, plain, { info })
})

test('a different keypair does not decrypt a message', async t => {
    const encrypted = await encrypt(await create(), 'hello')
    await failsToDecrypt(t, 'a different keypair', 'ERR_DECRYPT_FAILED',
        await create(), encrypted)
})

test('an encrypted message with a flipped byte does not decrypt', async t => {
    const keypair = await create()
    const encrypted = await encrypt(keypair, 'hello')
    const positions = {
        'the ML-KEM part of the wrapped key': 2,
        'the end of the wrapped key': 1169,
        'the start of the IV': 1170,
        'the end of the IV': 1181,
        'the ciphertext': 1182,
        'the tag': encrypted.length - 1
    }

    for (const [part, position] of Object.entries(positions)) {
        const tampered = encrypted.slice()
        tampered[position] ^= 0xff
        await failsToDecrypt(t, `a flipped byte in ${part}`,
            'ERR_DECRYPT_FAILED', keypair, tampered)
    }
})

test('an encrypted message too short for its parts is malformed', async t => {
    const keypair = await create()
    const encrypted = await encrypt(keypair, '')
    const lengths = {
        'an empty input': 0,
        'half of the length prefix': 1,
        'only the length prefix': 2,
        'part of the wrapped key': 1000,
        'only the wrapped key': 1170,
        'no room for a tag': 1182,
        'one byte short of a tag': 1197
    }

    for (const [label, length] of Object.entries(lengths)) {
        await failsToDecrypt(t, label, 'ERR_MALFORMED_MESSAGE',
            keypair, encrypted.slice(0, length))
    }

    const overrun = encrypted.slice()
    overrun.set([0xff, 0xff])
    await failsToDecrypt(t, 'a declared length past the end',
        'ERR_MALFORMED_MESSAGE', keypair, overrun)

    await failsToDecrypt(t, 'a string', 'ERR_MALFORMED_MESSAGE',
        keypair, 'a'.repeat(1300) as unknown as Uint8Array)
})

test('encrypt rejects a message that is not text or bytes', async t => {
    const keypair = await create()
    const messages = {
        undefined,
        null: null,
        'a number': 5,
        'an object': {},
        'an array of bytes': [1, 2, 3],
        'an ArrayBuffer': new ArrayBuffer(4),
        'a wider typed array': new Uint16Array([1, 300])
    }

    for (const [label, value] of Object.entries(messages)) {
        const message = value as unknown as string
        for (const seal of [encrypt, encrypt.asString]) {
            t.equal(codeOf(await rejection(seal(keypair, message))),
                'ERR_INVALID_ARGUMENT', `${label} has the right code`)
        }
    }
})

test('encrypt uses a supplied CryptoKey', async t => {
    const keypair = await create()

    for (const length of [16, 32]) {
        const keyBytes = new Uint8Array(length).map((_, i) => 0x40 + i)
        const aesKey = await importKey(keyBytes, 'AES-GCM', true, ['encrypt'])
        const encrypted = await encrypt(keypair, 'hello', aesKey)

        t.equal(await decrypt.asString(keypair, encrypted), 'hello',
            `a message under a ${length} byte key decrypts`)
        t.deepEqual(await open.raw(keypair, wrappedKeyIn(encrypted)),
            keyBytes, 'the wrapped key inside is the supplied key')
    }
})

test('encrypt uses supplied raw key bytes', async t => {
    const keypair = await create()

    for (const length of [16, 32]) {
        const keyBytes = new Uint8Array(length).map((_, i) => 0x40 + i)
        const encrypted = await encrypt(keypair, 'hello', keyBytes)

        t.equal(await decrypt.asString(keypair, encrypted), 'hello',
            `a message under ${length} raw bytes decrypts`)
        t.deepEqual(await open.raw(keypair, wrappedKeyIn(encrypted)),
            keyBytes, 'the wrapped key inside is the supplied bytes')
    }
})

test('a message under a supplied key keeps its info', async t => {
    const keypair = await create()
    const info = new TextEncoder().encode('one purpose')
    const encrypted = await encrypt(keypair, 'hello', new Uint8Array(32), {
        info
    })

    t.equal(await decrypt.asString(keypair, encrypted, { info }), 'hello',
        'the same info decrypts it')
    await failsToDecrypt(t, 'no info', 'ERR_DECRYPT_FAILED',
        keypair, encrypted)
})

test('encrypt.asString uses a supplied AES key', async t => {
    const keypair = await create()
    const keyBytes = new Uint8Array(32).map((_, i) => 0x40 + i)
    const aesKey = await importKey(keyBytes, 'AES-GCM', true, ['encrypt'])

    for (const supplied of [aesKey, keyBytes]) {
        const encrypted = await encrypt.asString(keypair, 'hello', supplied)
        const bytes = fromString(encrypted, 'base64url')

        t.equal(await decrypt.fromString(keypair, encrypted), 'hello',
            'the message decrypts')
        t.deepEqual(await open.raw(keypair, wrappedKeyIn(bytes)), keyBytes,
            'the wrapped key inside is the supplied key')
    }
})

test('encrypt ignores the size when an AES key is supplied', async t => {
    const keypair = await create()
    const keyBytes = new Uint8Array(16)
    const aesKey = await importKey(keyBytes, 'AES-GCM', true, ['encrypt'])

    for (const supplied of [aesKey, keyBytes]) {
        for (const size of [256, 512 as 256] as const) {
            const encrypted = await encrypt(keypair, 'hello', supplied, {
                size
            })
            t.equal(wrappedKeyIn(encrypted).length, 1152,
                `the wrapped key holds 128 bits with size ${size}`)
        }
    }
})

test('a supplied CryptoKey still works for the sender', async t => {
    const keypair = await create()
    const { key } = await createAES(keypair, { extractable: true })
    const usages = [...key.usages]
    const encrypted = await encrypt(keypair, 'hello', key)
    const opened = await open(keypair, wrappedKeyIn(encrypted))

    t.equal(key.extractable, true, 'it is still extractable')
    t.deepEqual([...key.usages], usages, 'it has the same usages')
    t.ok(await areSameKey(key, opened),
        'it encrypts and decrypts other data')
})

test('encrypt rejects an AES key it cannot use', async t => {
    const keypair = await create()
    const bytes = new Uint8Array(32)
    const hmac = { name: 'HMAC', hash: 'SHA-256' }
    const unusable:Record<string, unknown> = {
        'a non-extractable key': await importKey(
            bytes, 'AES-GCM', false, ['encrypt', 'decrypt']
        ),
        'a key that can only decrypt': await importKey(
            bytes, 'AES-GCM', true, ['decrypt']
        ),
        'an AES-CBC key': await importKey(
            bytes, 'AES-CBC', true, ['encrypt', 'decrypt']
        ),
        'an HMAC key': await importKey(bytes, hmac, true, ['sign']),
        'no bytes': new Uint8Array(0),
        '15 bytes': new Uint8Array(15),
        '24 bytes': new Uint8Array(24),
        '33 bytes': new Uint8Array(33),
        null: null,
        'a string': 'a'.repeat(32),
        'an array of bytes': Array.from(bytes)
    }

    // Chrome has no 192-bit AES keys. Where they do exist, a message
    // under one could never be opened.
    try {
        unusable['a 192-bit key'] = await importKey(
            new Uint8Array(24), 'AES-GCM', true, ['encrypt']
        )
    } catch {}

    for (const [label, aesKey] of Object.entries(unusable)) {
        const supplied = aesKey as Uint8Array
        for (const seal of [encrypt, encrypt.asString]) {
            const err = await rejection(seal(keypair, 'hello', supplied))
            t.equal(codeOf(err), 'ERR_INVALID_AES_KEY',
                `${label} has the right code`)
        }
    }
})

test('a message goes to a base64url string and back', async t => {
    const keypair = await create()
    const messages = {
        'plain text': 'hello',
        'non-ASCII text': 'na\u00efve \u65e5\u672c\u8a9e \u{1f511}',
        'text that starts with a byte order mark': '\ufeffhello',
        'an empty string': ''
    }

    for (const [label, message] of Object.entries(messages)) {
        const encrypted = await encrypt.asString(keypair, message)
        t.ok(/^[\w-]+$/.test(encrypted), `${label} encrypts to base64url`)
        t.equal(await decrypt.fromString(keypair, encrypted), message,
            `${label} comes back the same`)
    }
})

test('decrypt.fromString returns bytes when asked', async t => {
    const keypair = await create()
    // Not valid UTF-8, so going through a string would change them
    const message = new Uint8Array(256).map((_, i) => i)
    const encrypted = await encrypt.asString(keypair, message)
    const decrypted = await decrypt.fromString(keypair, encrypted, {
        buffer: true
    })

    t.ok(decrypted instanceof Uint8Array, 'it is a Uint8Array')
    t.deepEqual(decrypted, message, 'the bytes come back the same')

    const text = await encrypt.asString(keypair, 'hello')
    t.equal(await decrypt.fromString(keypair, text, { buffer: false }),
        'hello', 'it is a string when buffer is false')
})

test('encrypt.asString uses the encoding it is given', async t => {
    const keypair = await create()
    const formats = {
        hex: /^[0-9a-f]+$/,
        base64pad: /^[A-Za-z0-9+/]+=*$/,
        base58btc: /^[1-9A-HJ-NP-Za-km-z]+$/
    }

    for (const [name, format] of Object.entries(formats)) {
        const encoding = name as keyof typeof formats
        const encrypted = await encrypt.asString(
            keypair,
            'hello',
            undefined,
            { encoding }
        )
        const bytes = fromString(encrypted, encoding)

        t.ok(format.test(encrypted), `the string is ${name}`)
        t.equal(await decrypt.asString(keypair, bytes), 'hello',
            `the message decrypts once decoded from ${name}`)
    }
})

test('encrypt.asString rejects an unknown encoding', async t => {
    const keypair = await create()

    for (const encoding of ['nope', '', null, 5, '__proto__']) {
        const err = await rejection(encrypt.asString(
            keypair,
            'hello',
            undefined,
            { encoding: encoding as 'hex' }
        ))
        t.equal(codeOf(err), 'ERR_INVALID_ARGUMENT',
            `${JSON.stringify(encoding)} has the right code`)
        t.ok(err instanceof Error && err.cause instanceof Error,
            'it keeps the encoder\'s error as the cause')
    }
})

test('a string decrypts only with the info it was made with', async t => {
    const keypair = await create()
    const info = new TextEncoder().encode('one purpose')
    const other = new TextEncoder().encode('another purpose')
    const encrypted = await encrypt.asString(
        keypair,
        'hello',
        undefined,
        { info }
    )

    t.equal(await decrypt.fromString(keypair, encrypted, { info }), 'hello',
        'the same info decrypts it')
    for (const opts of [{ info: other }, {}, undefined]) {
        const err = await rejection(
            decrypt.fromString(keypair, encrypted, opts)
        )
        t.equal(codeOf(err), 'ERR_DECRYPT_FAILED',
            `${opts?.info ? 'a different' : 'no'} info fails`)
    }
})

test('a recipient can be a base64url string', async t => {
    const keypair = await create()
    const recipient = { publicKey: toString(keypair.publicKey, 'base64url') }

    const { wrapped, key } = await createAES(recipient)
    t.ok(await areSameKey(key, await open(keypair, wrapped)),
        'the keypair opens a wrapped key')
    t.equal(
        await decrypt.asString(keypair, await encrypt(recipient, 'hello')),
        'hello',
        'the keypair decrypts a message'
    )
    t.equal(
        await decrypt.fromString(
            keypair,
            await encrypt.asString(recipient, 'hello')
        ),
        'hello',
        'the keypair decrypts a message in a string'
    )
})

test('a recipient can be a string in a named encoding', async t => {
    const keypair = await create()

    for (const encoding of ['hex', 'base64pad', 'base64url'] as const) {
        const recipient = {
            publicKey: toString(keypair.publicKey, encoding),
            encoding
        }

        const { wrapped, key } = await createAES(recipient)
        t.ok(await areSameKey(key, await open(keypair, wrapped)),
            `the keypair opens a wrapped key, from ${encoding}`)
        t.equal(
            await decrypt.asString(
                keypair,
                await encrypt(recipient, 'hello')
            ),
            'hello',
            `the keypair decrypts a message, from ${encoding}`
        )
    }
})

test('a recipient string that is not a public key is rejected', async t => {
    const { publicKey } = await create()
    const encoded = toString(publicKey, 'base64url')
    const hex = toString(publicKey, 'hex')
    const undecodable = {
        'a string that is not base64url': { publicKey: '!' + encoded },
        'base64url with a missing character': {
            publicKey: encoded.slice(1)
        },
        'a string that is not hex': { publicKey: encoded, encoding: 'hex' },
        'an unknown encoding': { publicKey: encoded, encoding: 'nope' }
    }
    const wrongLength = {
        'an empty string': { publicKey: '' },
        'one byte too few': { publicKey: hex.slice(2), encoding: 'hex' },
        'one byte too many': { publicKey: hex + '00', encoding: 'hex' },
        'hex read as base64url': { publicKey: hex }
    }

    for (const [label, recipient] of Object.entries(undecodable)) {
        const err = await failsToCreate(t, label, recipient)
        t.ok(err instanceof Error && err.cause instanceof Error,
            `${label} keeps the decoder's error as the cause`)
    }
    for (const [label, recipient] of Object.entries(wrongLength)) {
        await failsToCreate(t, label, recipient)
    }

    const recipient = { publicKey: '!' }
    for (const promise of [
        encrypt(recipient, 'hello'),
        encrypt.asString(recipient, 'hello')
    ]) {
        t.equal(codeOf(await rejection(promise)),
            'ERR_INVALID_RECIPIENT_KEY', 'a message is not encrypted to it')
    }
})

test('decrypt.fromString rejects a malformed string', async t => {
    const keypair = await create()
    const encrypted = await encrypt.asString(keypair, 'hello')
    const undecodable = {
        'a character outside the alphabet': '!' + encrypted,
        'a base64 character that base64url does not have': '+' + encrypted,
        'a string that ends early': encrypted.slice(0, 1601)
    }

    for (const [label, message] of Object.entries(undecodable)) {
        const err = await rejection(decrypt.fromString(keypair, message))
        t.equal(codeOf(err), 'ERR_MALFORMED_MESSAGE',
            `${label} is malformed`)
        t.ok(err instanceof Error && err.cause instanceof Error,
            `${label} keeps the decoder's error as the cause`)
    }

    for (const message of ['', encrypted.slice(0, 1200)]) {
        const err = await rejection(decrypt.fromString(keypair, message))
        t.equal(codeOf(err), 'ERR_MALFORMED_MESSAGE',
            `${message.length} valid characters are too short`)
    }
})

test('keyId gives the same id as simple-hpke', async t => {
    for (const { keyBytes, id } of SIMPLE_HPKE_KEY_IDS) {
        const key = await crypto.subtle.importKey(
            'raw',
            keyBytes,
            'AES-GCM',
            true,
            ['encrypt', 'decrypt']
        )
        t.equal(await keyId(key), id,
            `for a ${keyBytes.length * 8}-bit key`)
    }
})

test('keyId is stable for one key and differs between keys', async t => {
    const keypair = await create()
    const { key } = await createAES(keypair)
    const { key: other } = await createAES(keypair)
    const id = await keyId(key)

    t.equal(await keyId(key), id, 'a second call gives the same id')
    t.notEqual(await keyId(other), id, 'another key has another id')
})

test('keyId does not need an extractable key', async t => {
    const [{ keyBytes, id }] = SIMPLE_HPKE_KEY_IDS
    const key = await crypto.subtle.importKey(
        'raw',
        keyBytes,
        'AES-GCM',
        false,
        ['encrypt']
    )

    t.equal(await keyId(key), id, 'the id is the same')
})

test('the key from open has the key id of the key from createAES', async t => {
    const keypair = await create()

    for (const size of [128, 256] as const) {
        const { wrapped, key } = await createAES(keypair, { size })
        t.equal(await keyId(await open(keypair, wrapped)), await keyId(key),
            `for a ${size}-bit key`)
    }
})

test('keyId rejects a key it cannot fingerprint', async t => {
    for (const [label, key] of Object.entries(await unusableKeys())) {
        t.equal(codeOf(await rejection(keyId(key))), 'ERR_INVALID_AES_KEY',
            `${label} has the right code`)
    }
})

test('verifyKeyId resolves true for the id of the key', async t => {
    const keypair = await create()
    const { wrapped, key } = await createAES(keypair)
    const id = await keyId(key)

    t.equal(await verifyKeyId(key, id), true, 'the key from createAES')
    t.equal(await verifyKeyId(await open(keypair, wrapped), id), true,
        'the key from open')
})

test('verifyKeyId resolves false for any other string', async t => {
    const keypair = await create()
    const { key } = await createAES(keypair)
    const { key: other } = await createAES(keypair)
    const id = await keyId(key)
    const first = id[0] === 'A' ? 'B' : 'A'
    const last = id.endsWith('A') ? 'E' : 'A'
    const wrong = {
        'the id of another key': await keyId(other),
        'an id with a different first character': first + id.slice(1),
        'an id with a different last character': id.slice(0, -1) + last,
        'an empty string': '',
        'the start of the id': id.slice(0, -1),
        'the id with more after it': id + 'A'
    }

    for (const [label, expected] of Object.entries(wrong)) {
        t.equal(await verifyKeyId(key, expected), false, label)
    }
})

test('verifyKeyId rejects a key it cannot fingerprint', async t => {
    const [{ id }] = SIMPLE_HPKE_KEY_IDS

    for (const [label, key] of Object.entries(await unusableKeys())) {
        for (const expected of [id, '']) {
            t.equal(codeOf(await rejection(verifyKeyId(key, expected))),
                'ERR_INVALID_AES_KEY',
                `${label}, against ${expected ? 'an id' : 'no id'}`)
        }
    }
})

/**
 * Resolve to whatever the promise rejects with, or `undefined` if it
 * does not reject.
 */
async function rejection (promise:Promise<unknown>):Promise<unknown> {
    try {
        await promise
    } catch (err) {
        return err
    }
}

function importKey (
    bytes:Uint8Array<ArrayBuffer>,
    algorithm:string|HmacImportParams,
    extractable:boolean,
    usages:KeyUsage[]
):Promise<CryptoKey> {
    return crypto.subtle.importKey(
        'raw',
        bytes,
        algorithm,
        extractable,
        usages
    )
}

/** Cut the wrapped key out of an encrypted message. */
function wrappedKeyIn (encrypted:Uint8Array):Uint8Array {
    return encrypted.slice(2, 2 + (encrypted[0] << 8 | encrypted[1]))
}

/** Values that have no key id. The last ones need a caller without types. */
async function unusableKeys ():Promise<Record<string, CryptoKey>> {
    const bytes = new Uint8Array(32)
    const { subtle } = crypto

    return {
        'an AES-CBC key': await subtle.importKey(
            'raw', bytes, 'AES-CBC', false, ['encrypt', 'decrypt']
        ),
        'an HMAC key': await subtle.importKey(
            'raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
        ),
        'an AES-GCM key that can only decrypt': await subtle.importKey(
            'raw', bytes, 'AES-GCM', false, ['decrypt']
        ),
        'raw key bytes': bytes as unknown as CryptoKey,
        nothing: undefined as unknown as CryptoKey
    }
}

/** Seal with `@hpke/core`, and join the two parts as a wrapped key. */
async function sealElsewhere (
    { publicKey }:Keypair,
    plaintext:Uint8Array<ArrayBuffer>,
    info?:Uint8Array<ArrayBuffer>
):Promise<Uint8Array> {
    const recipientPublicKey = await suite.kem.importKey(
        'raw',
        publicKey.buffer
    )
    const { enc, ct } = await suite.seal(
        { recipientPublicKey, info },
        plaintext
    )
    const wrapped = new Uint8Array(enc.byteLength + ct.byteLength)
    wrapped.set(new Uint8Array(enc))
    wrapped.set(new Uint8Array(ct), enc.byteLength)

    return wrapped
}

/** The code of an `HpkeError`, or `undefined` for anything else. */
function codeOf (err:unknown):string|undefined {
    return err instanceof HpkeError ? err.code : undefined
}

/** Check that `createAES` rejects the recipient, and return the error. */
async function failsToCreate (
    t:Test,
    label:string,
    recipient:unknown
):Promise<unknown> {
    const err = await rejection(createAES(recipient as Uint8Array))
    t.equal(codeOf(err), 'ERR_INVALID_RECIPIENT_KEY',
        `${label} is not a usable recipient`)

    return err
}

/** Check that `open` and `open.raw` both reject with the code. */
async function failsToOpen (
    t:Test,
    label:string,
    code:HpkeErrorCode,
    ...args:Parameters<typeof open.raw>
):Promise<void> {
    t.equal(codeOf(await rejection(open(...args))), code,
        `${label} fails to open with ${code}`)
    t.equal(codeOf(await rejection(open.raw(...args))), code,
        `${label} fails in open.raw with ${code}`)
}

/**
 * Check that each key decrypts what the other one encrypted. This works
 * for keys that are not extractable.
 */
async function areSameKey (a:CryptoKey, b:CryptoKey):Promise<boolean> {
    return await canRead(a, b) && await canRead(b, a)
}

async function canRead (from:CryptoKey, to:CryptoKey):Promise<boolean> {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const text = new TextEncoder().encode('hello')
    const algorithm = { name: 'AES-GCM', iv }
    const encrypted = await crypto.subtle.encrypt(algorithm, from, text)

    try {
        const result = await crypto.subtle.decrypt(algorithm, to, encrypted)
        return new TextDecoder().decode(result) === 'hello'
    } catch {
        return false
    }
}

/** Check that `decrypt` and `decrypt.asString` reject with the code. */
async function failsToDecrypt (
    t:Test,
    label:string,
    code:HpkeErrorCode,
    ...args:Parameters<typeof decrypt>
):Promise<void> {
    t.equal(codeOf(await rejection(decrypt(...args))), code,
        `${label} fails to decrypt with ${code}`)
    t.equal(codeOf(await rejection(decrypt.asString(...args))), code,
        `${label} fails in decrypt.asString with ${code}`)
}
