# On-device mail translation

OpenAIGE-Mail translates opened mail locally in the user's browser. It prefers a supported browser's native Translator API. On compatible devices without that API, a bundled worker can perform English-to-Simplified-Chinese machine translation with a pinned Mozilla Bergamot language pack. The subject and readable text nodes are translated in place inside the sanitized mail layout; images, links, verification codes and original text stay intact, and the original toggle restores the original text without refetching the message. The browser uses the current device's UTC+8 offset for automatic translation; other time zones require manual translation. The first eligible opened English mail lazily downloads the fixed same-origin fallback pack (about 39 MB) when automatic translation is enabled in UTC+8. In other time zones, selecting Chinese initiates download and translation in one action; home and Chinese-only mail do not fetch the pack. An already available native translator is preferred; if native installation requires a gesture, the English-to-Chinese path can use the local WASM pack instead. A cached pack is not mail data.

No message text is sent to Openaige's translation server, a third-party translation API or model provider by these implementations. Do not enable or automatically fall back to the legacy server/external translation endpoints when deploying this client. Disable them independently on production. The browser-native API's genuine availability is detected at runtime; language availability, supported browser and actual device memory vary.

## Prepare the static language pack

From the repository root, run Python 3.9+ (standard library only):

```bash
python3 browser-translation/bootstrap_assets.py --output ./static/assets/oa-translation-v1
python3 browser-translation/bootstrap_assets.py --output ./static/assets/oa-translation-v1 --verify-only
```

The bootstrap fetches only the five fixed public upstream binary assets (about 40 MB), verifies each compressed/downloaded byte sequence against `STATIC-MANIFEST.json`, copies the four small checked-in files, then installs the complete nine-file directory. It stages and verifies before exposing the final directory, never overwrites existing output, and requires no cloud account, paid service, or server inference. To rebuild using a previously verified asset directory without any downloads, provide `--from-assets /path/to/oa-translation-v1`.

Model and runtime binaries are intentionally not committed to this repository. The browser implementation source is embedded in `webmail.html`. `assets/oa-translation-v1/worker.js` is the same-origin isolated inference worker. `assets/oa-translation-v1/engine.js` is the verbatim version-pinned upstream runtime glue. The bootstrap pins the actual WASM and four compressed model binaries from Mozilla's public sources.

## Static serving contract

Expose the prepared nine manifest files, at **exact** paths under `/assets/oa-translation-v1/` on the **same origin** as Webmail. Only GET/HEAD; do not expose directory listing or a general filesystem path. Serve no credentials, private mailbox data, or server-side inference through this path.

- JS: `text/javascript`; WASM: `application/wasm`; model `.gz` files: `application/octet-stream` with **no Content-Encoding: gzip** (the client hashes the original compressed bytes before decompressing).
- License/notice: `text/plain; charset=utf-8`. All resources are immutable, versioned, and served with `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- Serve **worker.js only** with `Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'`. Do not add broad JS eval, external script sources, blob workers, or relax the existing Webmail page CSP. The worker only imports the versioned same-origin engine glue, receives integrity-checked language-pack buffers and opened text through local messages, and has no network permission.
- A browser cache contains only the five static model/WASM binaries; it does not store message text, translations, credentials, or attachments. If the cache is missing or corrupt, fetch and verify the static pack only when translation of an opened mail is requested or enabled automatically. Automatic failures are cooled down for five minutes; a deliberate retry is available. Never send mail to a remote translator.

## Limitations and licensing

The fallback model is en→zh-Hans only. English as a target uses the browser's genuine native translation facility when supported; unavailable or uncertain mixed-language results are explicitly indicated, preserving the original. No server fallback is used. Machine translations can be inaccurate. Some older WebKit/Safari and low-memory devices may not support inference; feature detection, bounded workers and graceful original-text fallback are required. Actual Windows Edge real-worker tests validated the model and the restrictive CSP. This is not a claim of universal iPhone support. The WASM model uses a bounded virtual heap (768 MiB maximum) and was observed to allocate around 607 MiB virtual WASM heap during synthetic tests; a device may close a page under memory pressure. It uses a single worker which is destroyed after each bounded request; no translation sentence cache.

Third-party upstream engine and model materials are unmodified MPL-2.0 artifacts, separate from the OpenAIGE-Mail AGPL-3.0 source. Preserve and distribute the accompanying `LICENSE-MPL-2.0.txt` and `THIRD-PARTY-NOTICES.txt`. The notices include the exact pinned corresponding engine source and upstream model/training links. No Mozilla/Firefox/Google endorsement is implied.

To verify the deployed pack independently, run the bootstrap in `--verify-only` mode on the actual versioned static directory. It checks exact filenames, type, size, and SHA-256.
