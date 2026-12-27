# har-file-sanitizer-cli

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js (ESM) CLI for redacting sensitive HTTP headers, cookies, query parameters, JSON body secrets, JWT strings, and email addresses from `.har` captures strictly offline, followed by a residual leak audit.

- **Interactive Browser Tool (`$0.00 USD`):** [Local .har File Sanitizer](https://tools.universomaoai.com/tools/har-sanitizer/)

## Quickstart

```bash
git clone https://github.com/maicolortz/har-file-sanitizer-cli.git
cd har-file-sanitizer-cli
node --test

# Run on bundled synthetic HAR sample
node bin/cli.mjs --demo

# JSON summary with residual audit findings
node bin/cli.mjs --demo --json

# Sanitize a capture file on disk
node bin/cli.mjs --in examples/sample-session.har --out clean.har
```

## Worked Output (`node bin/cli.mjs --demo`)

| Metric | Count | Details |
| :--- | ---: | :--- |
| Entries processed | `2` | `0` dropped by host allowlist |
| Sensitive headers redacted | `4` | `Authorization`, `Cookie`, `X-Api-Key`, `Set-Cookie` |
| Cookies redacted | `2` | Request and response cookie arrays |
| Query params redacted | `2` | URL and `queryString` `api_key` values |
| Body secret keys redacted | `2` | `password` and `access_token` |
| Emails redacted | `2` | Request and response JSON text |
| Total redactions | `12` | `0` residual leaks (`CLEAN`) |

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | Header/cookie/query/body redaction, `--drop-bodies`, `--keep-hosts`, residual leak check |
| **Local Browser Tool** | `$0.00 USD` | Drag-and-drop `.har` sanitization directly inside your browser |
| **HAR Sanitizer Offline Pack** | `$29.00 USD` | Standalone HTML sanitizer, custom redaction rule templates, and incident-handoff checklist |

- Open the browser tool or review the Offline Pack: [https://tools.universomaoai.com/tools/har-sanitizer/](https://tools.universomaoai.com/tools/har-sanitizer/)

## License

MIT License. See [LICENSE](./LICENSE).
