# Model notice / 模型说明

The source application and worker code are AGPL-3.0. The model is separate and not included in Git. It is based on the Helsinki-NLP / Tatoeba Challenge English-to-Chinese OPUS-MT model `opus-2020-07-17.zip` (CC BY 4.0; see MODEL-LICENSE.txt and MODEL-UPSTREAM.md).
Source: https://object.pouta.csc.fi/Tatoeba-MT-models/eng-zho/opus-2020-07-17.zip
Original archive SHA-256: ab90e5583fa3ec46d8c5c50f106cbd65221978cd052c7e2059981439325ae24b

Modification: converted to CTranslate2 4.6.0 INT8 CPU layout, with the source/target SentencePiece models unchanged and the Simplified Chinese target-language prefix selected at inference. Converted model.bin SHA-256: b4fedbc97c2006f6d8fc089e58a2eb7385cb66b16a5dbbf136e23e6490fcfb80. Not an official upstream release. The original model's license and attribution remain applicable.

For self-hosting, obtain the original model directly from the official source, verify the archive and use the documented CTranslate2 Marian conversion for INT8 CPU. Keep the resulting `ct2/` and `source/` SentencePiece paths under the worker's root-owned read-only model directory. Pinned reference wheels for Python 3.12 ARM64 are listed and hashed; do not install from an unknown mirror. The application is disabled by default until the independent worker is configured and healthy. See README.md and ../docs/local-translation.md. Never expose the local socket as a public network service.

Translation is machine-generated and can misinterpret dates, negation, times or financial text. Always show and preserve the original. The supplied source does not include customer data, mailbox credentials, model weights or private deployment configuration.

模型为独立 CC BY 4.0 资源，仓库不携带权重。英文邮件仅在用户实际打开且具备授权时触发本地机器翻译；UTC+8 默认自动，其他时区手动，原文保留。自托管默认关闭，需自行部署离线 worker。
