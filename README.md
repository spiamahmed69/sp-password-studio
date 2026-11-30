# SP Password Studio

Free, fully offline password tools — part of the **SP Siam Ahmed Projects** collection (Project 11 of 30).

**Live site:** https://spiamahmed69.github.io/sp-password-studio/

## What it does

- **Password generator** — 8–64 characters from `crypto.getRandomValues`, with uppercase / lowercase / digits / symbols toggles, exclude-ambiguous option, and no-repeat mode. Shows honest entropy in bits and a crack-time estimate (assumption stated: offline attacker, 10 billion guesses/second).
- **Strength checker** — 0–100 score with every point explained (length, variety, common-password, repeated runs, keyboard sequences, dictionary words). No password is ever called "unhackable".
- **Passphrase generator** — 3–8 random words from a built-in list of 272 common words, with separator, capitalisation and optional number. Entropy shown per word.
- **Common-password check** — checks against a small built-in list of the most common passwords. This is **not** a full breach-database lookup; the UI says so plainly.
- **PIN generator** — random 4, 6 or 8-digit PINs.
- **Session-only history** — generated passwords are listed in the tab only. History is never saved to localStorage and disappears when the page closes (a deliberate security choice).

## Privacy

There is no account, no sign-up, no analytics and no server call. Everything runs in the browser. You can disconnect from the internet after the page loads and every tool keeps working.

## Tech

HTML5 + CSS3 + Vanilla JavaScript (ES6+) only. No build step, no libraries, no external requests.

## Pages

`index.html` (studio) · `features.html` · `how-to.html` · `faq.html` · `developer.html` · `404.html` — each with its own title, meta description, canonical URL, Open Graph / Twitter cards and JSON-LD.

## Developer

Developed by **SP Siam Ahmed** — Full Stack Web Developer, CEO Nlith Agency.
Project by Nlith Agency — https://nlith-agency.netlify.app/
