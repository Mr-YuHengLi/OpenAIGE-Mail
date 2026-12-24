# Webmail release labels

Current release: `Openaige2026December241510`. Product version format:
`Openaige<YYYY><full English month><DD><HHmm>` (24-hour time in Beijing, UTC+8).
Example: `Openaige2026December241510` = 2026-12-24 15:10 Beijing time.
Fix the label in the HTML meta tag for the entire release; never regenerate it on page load.
For new releases use their actual release time and preserve the exact capitalization of
the Openaige brand and English month. The OPS naming convention belongs only to OpenAIGE OPS.

The separate oa-webmail-build content fingerprint and /api/ui-version build hash remain
unchanged for cache freshness and update detection. Do not compare release labels lexicographically.
