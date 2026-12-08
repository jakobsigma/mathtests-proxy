# MathTests Browser proxy

The web proxy behind the MathTests Browser, built on
[Scramjet](https://github.com/MercuryWorkshop/scramjet), Epoxy and Wisp by Mercury Workshop.

It only accepts connections from approved sites that present a short-lived signed token, and it
blocks adult, gambling and proxy sites. It does not try to get around CAPTCHAs, paywalls, DRM or
sign-in checks.

- Start: `npm ci --omit=dev`, then `npm start` (Node.js 22+).
- Settings: see `.env.example`.
- Deploy on Render: `render.yaml` (New → Blueprint).
- Tests: `npm test`.

## Licence

AGPL-3.0-only (see `LICENSE`), because Scramjet and Epoxy are AGPL-3.0. Anyone who uses this
proxy over a network can get its full source code from this repository.
