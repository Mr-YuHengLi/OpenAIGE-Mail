# Offline translation worker candidate (not deployed)

Uses only a systemd-owned AF_UNIX stream endpoint and exact Linux SO_PEERCRED UID
of the fixed webmail user; worker runs as a separate non-root account. The
application authorizes the open current message and supplies only its body.
This process is not a browser endpoint and can't authenticate mail users itself.
It does not accept URLs, credentials, model choices, or mailbox identifiers.

Wire protocol: four-byte network-endian length then one UTF-8 JSON object;
health {v:1,op:"health"} -> ready; translate {v:1,op:"translate",text:...}
-> translated text or unavailable/busy/not_needed. App must preserve source,
show machine-translation label and render as text, not HTML. No request or
response is logged or persisted by this worker. Model errors return fixed status.

Use fixed local model archive paths model/ct2 and model/source/{source,target}.spm
under /opt/openaige-mail-translate. Root trust and package/model hashes are
deployment prerequisites. Language prefix >>cmn_Hans<<, INT8 CPU, one inference
thread, single active inference. Model archive licensing/attribution (CC BY 4.0)
and changes must remain intact; this code-only candidate does not include model.
No external dependencies are installed here; only the previously tested pinned
CT2 4.6.0 and SentencePiece 0.2.0 should be used from approved offline wheels.
Reference: https://opennmt.net/CTranslate2/decoding.html and
https://github.com/google/sentencepiece/tree/master/python

One accepted inference at a time, kernel listen backlog 4 and at most 4 active
connection handlers. 8,192 input bytes, 24,000 frame bytes, 20,000 result bytes,
256 tokens per segment (source language prefix included), 1,024 total input
tokens, 12 segments, 64 text lines. No partial results or undisclosed truncation.
1-second deadline for entire frame, 0.35-second response deadline,
7-second process timeout hook. If inference fails to return, the watchdog thread
ends only the worker; systemd limits restart frequency. Native code that holds
the GIL indefinitely can delay the in-process watchdog; systemd CPU/memory/task
caps and app's separate 9-second deadline still limit impact on webmail.
The service starts only when its socket is activated; cold load may exceed the
app's health budget; later retry is appropriate, and app must remain usable.

Config is intentionally not installed. Before enabling, use a dedicated
openaige-mail-translate user/group, root-owned read-only code/models/venv, apply
the included tmpfiles directory before socket start, verify actual group and
systemd security settings, and run real local synthetic AArch64 inference/memory
and timeout integration tests. Do not use any mailbox data. Never grant worker
access to webmail DB, credentials, or other webmail state. Verify no external
network or logs. Do not claim high-quality or exact translations; original
content remains authoritative.

Eleven synthetic wire/peer/engine mock tests passed on Linux; no actual
translation model is bundled or installed here, and no production access.
