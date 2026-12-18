# JobShield India — Play Store Listing Pack

Copy-paste ready for Play Console. Character counts checked against Play limits.

## App name / title (max 30 chars)

```
JobShield India: Scam Checker
```
(29 chars)

## Short description (max 80 chars)

```
Check fake job offers before you reply or pay. 100% offline, English + Hindi.
```
(77 chars)

## Full description (max 4,000 chars)

```
Got a job offer that sounds too good to be true? It probably is.

JobShield India helps freshers and job seekers spot fake job offers and scam
recruiter messages before they reply — or worse, pay. Paste any job post,
WhatsApp/Telegram message, or recruiter email and get an instant, explainable
risk score from 0 to 100.

WHY JOBSHIELD?
Every year, thousands of Indian freshers lose money to fake "registration
fees", "security deposits", and "training charges" for jobs that don't exist.
JobShield checks your offer against 15 transparent risk and trust signals
designed for Indian fresher scams — and explains every single point. No black
box, no fake "AI" claims.

WHAT IT CHECKS
• Registration / training / security-deposit fee demands
• Requests for Aadhaar, PAN, bank details, or OTPs
• Unrealistic salary for the role and experience
• Free email addresses (Gmail/Yahoo) posing as company HR
• WhatsApp/Telegram-only "recruiters" and pressure tactics
• Vague company identity, missing website, and other red flags
• Trust signals too: company-domain email, realistic salary, proper process

WHAT YOU GET
• A clear verdict: Likely Safe, Verify Carefully, or Almost Certainly a Scam
• Every signal explained in plain English and Hindi — why it matters and how
  to verify it yourself
• A step-by-step verification checklist for that exact offer
• A copyable report you can share with friends or family before anyone pays
• Sample offers built in, so you can see how it works in seconds

PRIVATE BY DESIGN
• 100% offline — analysis happens entirely on your phone
• Nothing you paste ever leaves your device
• No account, no sign-up, no ads, no tracking
• Your past checks stay on your device and can be cleared anytime

ENGLISH + हिंदी
Full Hindi explanations, because safety information should reach everyone —
switch language with one tap.

ALREADY PAID A SCAMMER?
Call 1930 and report at cybercrime.gov.in immediately. JobShield shows you
this guidance whenever an offer looks dangerous.

JobShield uses transparent rule-based heuristics. It is a safety aid, not a
guarantee — always verify the company through its official website before
sharing documents or money.

Built by Sanyam Kaushik, a final-year B.Tech student from Delhi, to protect
freshers like himself. Web version: sanyamkaushiik-stack.github.io/jobshield-india
```

## Hindi keywords / localisation notes

Play Console → Store listing → add Hindi (hi-IN) translation. Suggested Hindi
short description:

```
नकली जॉब ऑफर पहचानें — जवाब देने या पैसे देने से पहले जांचें। 100% ऑफ़लाइन।
```

Keywords to weave into Hindi full description (Play has no keyword field —
keywords live in title/description text): नकली नौकरी, फेक जॉब, जॉब स्कैम,
फ्रेशर नौकरी, रजिस्ट्रेशन फीस फ्रॉड, नौकरी धोखाधड़ी, ऑनलाइन जॉब फ्रॉड,
वर्क फ्रॉम होम स्कैम, fake job check, job scam detector India, fresher job
safety, registration fee fraud, WhatsApp job scam.

## Category & tags

- **Category:** Tools (alternative: Education). Tools fits a checker utility.
- **Tags:** job search, safety, scam protection (pick from Play's tag list).
- **Contact email:** sanyamkaushiik@gmail.com
- **Website:** https://sanyamkaushiik-stack.github.io/jobshield-india/
- **Privacy policy URL:** host `www/privacy.html` publicly first (see README —
  recommended: add it to the GitHub Pages repo so the URL is
  `https://sanyamkaushiik-stack.github.io/jobshield-india/privacy.html`).

## Graphics (in `play-store-assets/`)

| Asset | File | Spec | Status |
|---|---|---|---|
| App icon | `play-icon-512.png` | 512×512 PNG | ✅ ready |
| Feature graphic | `feature-graphic-1024x500.png` | 1024×500 PNG | ✅ ready |
| Phone screenshots | see plan below | 1080×1920 (9:16) recommended, min 2, max 8 | ⚠️ capture on device |
| Existing web screenshots | `jobshield-home.png`, `jobshield-scam-result.png` | 2560×1800 desktop | reference only — wrong aspect for phone listing |

### Screenshots plan (capture on a real phone / emulator, 1080×1920)

1. **Home / paste screen** — hero + empty textarea. Caption idea: “Paste any job offer”.
2. **Scam result** — use the built-in “Obvious scam” sample → 100/100 gauge. Caption: “Instant risk score”.
3. **Signals explained** — scroll to signals list. Caption: “Every point explained”.
4. **Hindi mode** — same result after tapping हिंदी. Caption: “English + हिंदी”.
5. **Checklist** — verification checklist section. Caption: “Know exactly what to verify”.
6. **Legit result** — “Legit-looking” sample → 0/100. Caption: “Trust signals count too”.

Tip: capture with the debug APK installed (README step 4), status bar clean,
no personal notifications visible. Play allows adding caption text on the
image itself — keep it large and readable.

## Data safety form answers (Play Console → App content → Data safety)

Verified against the code: no `fetch`/XHR, no analytics, no cookies, no
third-party SDKs. Only on-device `localStorage` (language + past-check
history, max 20). The Android manifest deliberately has **no INTERNET
permission**.

- **Does your app collect or share any of the required user data types?** → **No**
- Data collected: none. Data shared: none.
- **Is all user data encrypted in transit?** → Not applicable (no data leaves the device); if forced to answer, data is never transmitted.
- **Can users request data deletion?** → Data is only on-device; users delete it via “Clear history”, clearing app storage, or uninstalling. (If the form asks for a deletion URL because of account creation — not applicable, no accounts.)
- Security practices: no data collected; privacy policy URL as above.

## Content rating questionnaire guidance (IARC)

- Category: **Utility / Productivity / Communication / Other** (not a game).
- Violence, sexual content, profanity, gambling, drugs, horror: **No** to all.
- User-generated content / sharing: users can copy a report to share outside
  the app; there is no in-app social feed, chat, or public posting → answer
  **No** to “users can interact / share content with other users in-app”.
  If asked whether the app shares user location/personal info: **No**.
- Digital purchases: **No**. Ads: **No**.
- Expected result: **Everyone / 3+** (IARC generic). The app mentions scams
  and fraud only to warn against them — that is educational content, answer
  honestly if a question covers “references to illegal behaviour”: it
  *discusses* fraud for prevention, does not depict or facilitate it.

## Other App content declarations

- **Ads:** No, app contains no ads.
- **App access:** All functionality available without login/restrictions.
- **Target audience:** 18+ is safest for a job-seeking utility (or 13+;
  do NOT select under-13 / Families programme — unnecessary policy burden).
- **News app:** No. **COVID/health/finance/government:** No to all.
- **Financial features:** None (the app never handles money).
