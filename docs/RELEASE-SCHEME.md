# Webmail release labels

Current release: `OPS2026YH12241397`. Product version format: `OPS<YYYY>YH<MMDD><four random digits>` (release date in UTC+8).
Fix the value in the HTML meta tag for the entire release; never regenerate on page load.
Choose a fresh suffix for each release on the same date; check existing release labels to avoid collision.
The separate oa-webmail-build content fingerprint and /api/ui-version build hash remain unchanged
for cache freshness and update detection. Do not compare random release labels chronologically.
