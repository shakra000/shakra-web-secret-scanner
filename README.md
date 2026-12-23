# secret-scanner — before you paste it into an AI chat

**بالعربي:** صفحة تفحص النص قبل ما تلصقه بشات الذكاء الاصطناعي: مفاتيح API، كلمات سر، أرقام بطاقات، IBAN، إيميلات، أرقام هواتف، ومسارات فيها اسمك — وبتعطيك نسخة محجوبة تقدر تلصقها بدل الأصل، مع سبب كل تنبيه.

Live page: **https://shakra000.github.io/shakra-web-secret-scanner/**

People paste a stack trace, a config file or a whole log into a chat bot to get help, and the keys, the card number and the client's email go with it. This shows what is in the text, why each thing was flagged, and gives you a copy with those values replaced.

## What it looks for

| Kind | Why it matches | Level |
| --- | --- | --- |
| private key block | a `BEGIN … PRIVATE KEY` header | high |
| AWS access key | starts with `AKIA` and 16 capitals | high |
| GitHub token | `ghp_`, `gho_`, `github_pat_` | high |
| AI service key | the `sk-…` shape | high |
| Slack token | `xoxb-`, `xoxp-` and friends | high |
| Google API key | `AIza` and 35 more characters | high |
| card number | 13–19 digits **that pass the Luhn checksum** | high |
| IBAN | **passes the mod-97 checksum** | high |
| JSON web token | three dot-separated blocks starting `eyJ` | medium |
| secret-looking assignment | `password = …`, `api_key: …` | medium |
| email address | personal data | low |
| phone number | written with a country code or brackets | low |
| path with a username | `/home/nour`, `C:\Users\nour` | low |
| internal address | `localhost`, `10.x`, `192.168.x`, `*.internal` | low |

## The two things it does

1. **Says why.** Every finding names the rule that matched, the line, and a preview with the middle hidden. Nothing is flagged without a reason you can read and disagree with.
2. **Gives you the copy.** The redacted text is the same text with only the matched values replaced by `[REDACTED:<rule>]`, and the page lists every change line by line so you can see nothing else was touched.

## What it does not do

- It is a **pattern check, not a guarantee**. It misses secrets written unusually, split across lines, or encoded.
- It can **flag innocent text**: a test card, an example key from a tutorial, a name in a folder path.
- It cannot unsend anything. If a key was already pasted, rotate it.

## Tests

```bash
node tests/secrets.test.cjs     # 17 checks
```

Positives for every key shape, the Luhn and mod-97 checksum boundaries, a 16-digit order number that must not be called a card, a clean paragraph that must produce nothing, the redacted copy keeping every other character, the higher severity winning when two rules overlap, and the rule that every finding carries a reason.

## Files

- `docs/index.html`, `docs/styles.css`, `docs/app.js` — the page
- `docs/secrets.js` — the rules, the checksums and the redaction (plain script, also loads in Node)
- `tests/secrets.test.cjs` — the tests
- `docs/logo.png` — the Shakra mark

## Licence

MIT. Copyright (c) 2026 Majida Shakra.
