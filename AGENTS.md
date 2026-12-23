

<!-- redeye:start -->
## Agent skills

### Issue tracker

Issues are tracked as local markdown files under `.scratch/`. See `docs/agents/issue-tracker.md`.

### Triage labels

Default label vocabulary. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout. See `docs/agents/domain.md`.
<!-- redeye:end -->

## Source layout

Each capability is its own subpath entry point at the top level of
`src/` (`src/hpke.ts` is imported as `hpke`). The root, `src/index.ts`,
exports nothing on purpose. The build only emits files at the top level
of `src/` and does not bundle them, so keep helper modules there and
import them with `.js` specifiers. The `.min.js` files are the exception:
they are bundled and must be self-contained.

## Tests

`test/index.ts` is the shared suite. `npm test` builds and runs it in a
browser; `npm run test:node` runs the same suite in Node through
`test/node.ts`. Add tests to the shared suite only, and keep them free of
Node or DOM APIs. `test:node` skips the build and does not type check, so
it is the fast loop. Run `npx tsc --noEmit --listFiles false` to check
the types of tests and the example, which the build leaves out.

`npm test` uses the Chrome installed on the machine, so it needs Chrome
but no `playwright install`. Playwright is not pinned here, and its own
Chromium goes missing each time a fresh install picks up a new version.

Generated bundles in `test/` must be named `*.js`, which git and eslint
already ignore.

A round trip cannot catch a wrong label or id in the key schedule. After
any change to `src/wrap.ts`, `src/util.ts` or `src/constants.ts`, rely on
the tests that use `@hpke/core` and the known-answer fixture, and never
regenerate the fixture to make them pass.

The key id label and its fixture ids in `test/index.ts` come from
`simple-hpke`, and apps have such ids in storage. Never rename the label
to match this package, and never regenerate those ids.

## Errors

`wrapKey` and `unwrapKey` in `src/wrap.ts` turn noble and WebCrypto
failures into an `HpkeError`. The helpers in `src/util.ts` do not, so a
new caller of those has to wrap the failure itself, as `decrypt` in
`src/hpke.ts` does.

To check a `CryptoKey`, let WebCrypto reject it and wrap the failure. It
already checks the algorithm and the usages. It does not check the size
the way we need: Node accepts a 192-bit AES key, and `unwrapKey` opens
only 16 or 32 bytes, so check the length of the bytes to be wrapped.

Check that an argument is a `Uint8Array` before it is copied. `new
Uint8Array(x)` and `TypedArray.set` turn a string, a number or an object
into zero bytes, or no bytes, with no error. A wrong type in an argument
that is not a key or an encrypted value is `ERR_INVALID_ARGUMENT`.

A new or changed code goes in `src/errors.ts`, the `@throws` comments in
`src/hpke.ts`, and the table in `README.md`.

noble is what checks a recipient public key (type, length, low-order
X25519 half, ML-KEM modulus), and `encapsulate` in `src/wrap.ts` maps its
throw to a code. Go through `wrapKey` instead of calling noble directly.

`fromString` and `toString` from `uint8arrays` throw plain errors. Wrap a
decoding failure where the argument is known, since the code depends on
which argument it was.

In tests, use `failsToCreate` and `failsToOpen` to check a rejection; they
fail for any error that is not an `HpkeError`.

## Text

Decode plaintext with `ignoreBOM: true`. A default `TextDecoder` drops a
leading byte order mark, so the string would not come back unchanged.

## Docs and module formats

`npm run build-docs` writes to `docs/` by default, and typedoc empties its
output directory first, which would delete the ADRs. Locally, run
`npm run build-docs -- --out <scratch dir>`. A new entry point has to be
added to that script, or it is missing from the API docs with no error.

The CommonJS build does not bundle its ESM-only dependencies, so it needs
a Node that can `require` an ES module (22.12 or later in the 22 line).

Keep each `js` sample in `README.md` complete, so that it can be copied to
a file and run against the build. A package can import itself by name.

## Example page

`example/` is the Vite root. It has no tests, so check a change by using
the page in a browser. `BROWSER=none npm start` serves it on port 8888
without opening a tab, and Playwright can drive it with
`chromium.launch({ channel: 'chrome' })`. The production build is served
under the `/simple-pqc` base path, so keep asset links in `index.html`
relative.
