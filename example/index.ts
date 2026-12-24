import { type FunctionComponent, render } from 'preact'
import { html } from 'htm/preact'
import { batch, computed, signal } from '@preact/signals'
import { toString } from 'uint8arrays/to-string'
import {
    create,
    decrypt,
    encrypt,
    HpkeError,
    type Keypair
} from '../src/hpke.js'

const keypair = signal<Keypair|null>(null)
const text = signal('')
const encrypted = signal<string|null>(null)
const decrypted = signal<string|null>(null)
const error = signal<string|null>(null)

const publicKey = computed(() => encode(keypair.value?.publicKey))
const secretKey = computed(() => encode(keypair.value?.secretKey))

function encode (bytes?:Uint8Array):string {
    return bytes ? toString(bytes, 'base64url') : ''
}

/** Show an `HpkeError` by its code, since that is what is stable. */
function fail (err:unknown):void {
    batch(() => {
        decrypted.value = null
        error.value = err instanceof HpkeError ? err.code : String(err)
    })
}

async function handleGenerate ():Promise<void> {
    try {
        const created = await create()
        // Keep the encrypted message. The new keypair cannot open it,
        // and trying to is part of the demo.
        batch(() => {
            keypair.value = created
            decrypted.value = null
            error.value = null
        })
    } catch (err) {
        fail(err)
    }
}

async function handleEncrypt (ev:Event):Promise<void> {
    ev.preventDefault()
    if (!keypair.value) return

    try {
        const message = await encrypt.asString(keypair.value, text.value)
        batch(() => {
            encrypted.value = message
            decrypted.value = null
            error.value = null
        })
    } catch (err) {
        fail(err)
    }
}

async function handleDecrypt ():Promise<void> {
    if (!keypair.value || encrypted.value === null) return

    try {
        const plaintext = await decrypt.fromString(
            keypair.value,
            encrypted.value
        )
        batch(() => {
            decrypted.value = plaintext
            error.value = null
        })
    } catch (err) {
        fail(err)
    }
}

function handleInput (ev:Event):void {
    text.value = (ev.currentTarget as HTMLTextAreaElement).value
}

const Example:FunctionComponent<unknown> = function () {
    return html`<main>
        <h1>simple-pqc</h1>
        <p>
            Encrypt text to a post-quantum public key, and decrypt it
            again. Everything happens in this browser.
        </p>

        <section>
            <h2>Keypair</h2>
            <button type="button" onClick=${handleGenerate}>
                Generate a keypair
            </button>
            ${keypair.value && html`<dl>
                <dt>Public key</dt>
                <dd>${publicKey.value}</dd>
                <dt>Secret key (shown only because this is a demo)</dt>
                <dd>${secretKey.value}</dd>
            </dl>`}
        </section>

        <section>
            <h2>Encrypt</h2>
            <form onSubmit=${handleEncrypt}>
                <label for="text">Text to encrypt</label>
                <textarea
                    id="text"
                    rows="4"
                    required
                    value=${text.value}
                    onInput=${handleInput}
                ></textarea>
                <button type="submit" disabled=${!keypair.value}>
                    Encrypt
                </button>
            </form>
            ${encrypted.value !== null && html`<dl>
                <dt>Encrypted message</dt>
                <dd>${encrypted.value}</dd>
            </dl>`}
        </section>

        <section>
            <h2>Decrypt</h2>
            <button
                type="button"
                disabled=${!keypair.value || encrypted.value === null}
                onClick=${handleDecrypt}
            >
                Decrypt
            </button>
            <div role="status">
                ${decrypted.value !== null && html`<dl>
                    <dt>Decrypted text</dt>
                    <dd>${decrypted.value}</dd>
                </dl>`}
            </div>
        </section>

        <div role="alert">
            ${error.value !== null && html`<p>
                Error: <code>${error.value}</code>
            </p>`}
        </div>
    </main>`
}

render(html`<${Example} />`, document.getElementById('root')!)
