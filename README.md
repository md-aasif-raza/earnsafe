# EarnSafe — check a job or earning offer before you trust it

EarnSafe is a free, single-page web app for students. You paste any job offer, internship message, WhatsApp forward or "earn money online" pitch into a box, and it tells you in a few seconds how risky it looks, which red flags it found, and what to do next.

Live version: **https://earn-safe.embarko.app**

Built with AI assistance by **Md Aasif Raza**.

## The problem

Students in India get flooded with fake job and earning offers: "work from home, ₹5,000 a day", "pay a refundable registration fee", "share your OTP to activate your account". The wording is designed to look like a real HR message, and a first-time job seeker has no easy way to tell a real offer from a scam. Paid "verification" services and long articles don't help when the message is already open on your phone.

EarnSafe answers one question fast: **does this message look like the scams that people actually fall for?**

## What it does

- **Scam check.** Paste a message, press check, and get a risk score from 0 to 100, a risk level, the exact phrases that triggered each flag, and a short list of next steps (for example: do not pay, do not share the OTP, report it on cybercrime.gov.in).
- **Safe earning section.** A short list of genuine places students can earn on, with links to the real sites (Fiverr, Internshala, OpenTrain, Superprof, YouTube) instead of anything that asks for money first.
- **7 golden rules.** The habits that stop most scams, in one screen.
- **FAQ.** Plain answers to the questions students actually ask.
- **English and Hindi.** One tap switches the whole interface, and the checker understands both English and Hinglish/Hindi input.

## How the checker works

There is **no machine learning and no server**. It is a transparent rule engine that runs entirely in the browser:

1. The pasted text is matched against **17 weighted rules**: **11 red-flag signals** and **6 trust signals**.
2. **Red flags add risk.** Each has its own weight, from 12 to 35. Examples: OTP or UPI PIN request (35), task/like/telegram "job" (34), any upfront fee (32), a link that is not the company's own site (30), prize or gift bait (28), payment asked to a personal account (26), referral chain (24), unrealistic pay (22), no interview or selection process (14), contact only on WhatsApp/Telegram (16), artificial urgency (12).
3. **Trust signals lower the risk** by 9 points each, up to 6 of them: an official website, a written offer letter or contract, an interview or selection process, a stipend or payroll mention, internship/certificate/portfolio language, and "no fee" stated clearly.
4. The score is capped at 0–100. **70 and above is danger, 45–69 is high risk, 20–44 is a warning, below 20 is low risk.**
5. Small fairness details matter: phrases like "no registration fee" or "koi fee nahi" are scrubbed before the fee rule runs, so an honest ad is not punished for saying it has no fee.
6. When the message is only a link, the app refuses to call it safe, because there is nothing to judge. When it finds no flags and no trust signals, it says it does not have enough information instead of guessing.

## Honest limits

This is a first-pass filter, not a verdict. Read these before relying on it:

- **It reads words, not intentions.** A scam written with different spelling, spacing, emoji or a screenshot/voice note can slip past it. A genuine message that happens to use the word "fee" can score higher than it deserves.
- **It does not open or check the links.** It only judges the link's shape. A domain can look official and still be a copy.
- **No company database.** It does not verify whether a company exists, is registered, or has hired anyone before.
- **English and Hindi/Hinglish only.** Other languages are not covered.
- **A low score is not a guarantee.** If a message asks for money, an OTP, a UPI PIN, a card CVV, or asks you to move the chat to Telegram, treat it as a scam no matter what the score says.
- **Nothing is stored or sent anywhere.** All checking happens locally in the browser; the text never leaves the device.

## Run it locally

No build step, no dependencies, no backend. The whole app is three files.

**Option 1 — just open it**

Open `index.html` in any modern browser (double-click it).

**Option 2 — local server** (recommended if your browser restricts `file://`)

```bash
python3 -m http.server 8000
```

Then open http://localhost:8000

**Test the checker logic in Node** (optional)

`app.js` exports the analyzer, so you can run it from the command line:

```bash
node -e "const {analyze}=require('./app.js'); console.log(analyze('Work from home, earn 5000 daily. Pay refundable registration fee of 499 and share OTP to start.'))"
```

## Project structure

```
index.html   page markup (all sections: hero, scam check, safe earning, rules, FAQ)
styles.css   all styling, animations and responsive layout
app.js       the rule engine (17 rules), English/Hindi text, and UI wiring
LICENSE      MIT
```

## Tech

Plain HTML, CSS and JavaScript. No frameworks, no build tools, no analytics, no tracking, no network calls.

## Licence

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Md Aasif Raza.
