# Password Sentinel

A compact educational password-strength and HIBP Pwned Passwords checker.

## Requirements
- Node.js 18 or newer
- Internet access for HIBP breach lookup

## Run
```bash
npm install
npm start
```
Open http://localhost:3000

## Features
- Local password strength estimate and recommendations
- Cryptographically random password generator
- HIBP range lookup: SHA-1 hash prefix only is sent to HIBP; the full password is not sent to HIBP
- Short-lived prefix cache, basic rate limiting, response security headers
- Downloadable text report with password redacted

## Notes
This is an educational project, not a password manager or an assurance that a password is safe. A password not found in HIBP may still be compromised elsewhere. Do not use real account passwords during public demonstrations.

## Presentation fallback
- **Check breach status** performs a live HIBP lookup (with one retry for network/timeout failures).
- If HIBP is unavailable, use **Demo: breached** or **Demo: no match** under “API backup” to demonstrate the result UI.
- Demo results are explicitly marked **SIMULATED DEMO** and are not live HIBP findings. Do not present them as real results.
- Keep a mobile hotspot available as a backup for live API access.
