# Product Hunt / Show HN / Reddit — English launch kit

## Tagline (57 chars)

Break your app with AI before hackers do — 2-line IAST SDK

## Product Hunt

**Name:** DebugHunter AI

**Tagline:** Break your app with AI before hackers do

**Description:**
Traditional scanners mean heavy Docker setups or shallow header checks. DebugHunter AI gives solo devs and small teams an automated pentester inside their workflow: generate a one-time API key, drop a zero-dependency 2-line middleware into your Express or FastAPI app, and let the agent attack your real running API — brute-force, IDOR, SQLi, XSS, JWT cracking, SSRF, GraphQL — then deliver copy-paste patches (and a one-click GitHub Fix PR) before the key permanently burns itself.

Every new account gets 1 free trial audit. Feedback on false positives and patch quality is very welcome!

**First comment (maker):**
Hey Product Hunt! I built this after shipping a side project and discovering an unauthenticated admin endpoint *after* launch. The scanner runs 190+ live checks (not just headers), shows the exact exploit replay for every finding, and the key self-destructs when the report seals — nothing to rotate, no permanent access. Happy to answer anything about the probe engine or the Gemini patch synthesis.

## Show HN

**Title:** Show HN: DebugHunter AI – One-time IAST & Pentest SDK that breaks your API and opens a Fix PR

Hey everyone,

Traditional security scanners either require complex Docker setups or only do shallow passive header checks. I built DebugHunter AI to give solo devs and small teams an automated pentester right inside their workflow.

How it works:

1. Generate a One-Time API Key (`dh_once_…`).
2. Drop a zero-dependency 2-line middleware (`@debughunter-agent` for Node, `debughunter-agent` for Python) into your Express or FastAPI app (works in both local and staging modes).
3. It maps your routes and runs 14 active probes: credential brute-force/rate-limit checks, unauthenticated IDOR tests, Boolean/Error-based SQLi, reflected XSS, JWT `alg=none` & weak-secret cracking, GraphQL introspection, and SSRF.
4. Gemini AI synthesizes the raw exploit logs into copy-paste patches, lets you open a GitHub Fix PR in one click, and permanently burns the API key once the report is saved.

Every new account gets 1 Free Trial Audit Key out of the box. Would love your feedback on the scanner accuracy and false-positive handling!

Live link: https://de-bug-hunter.onrender.com

## Reddit (r/webdev / r/SideProject short version)

**Title:** I built an AI pentester you install with 2 lines of code

It brute-forces your own login, tries IDOR/SQLi/XSS/JWT-forgery against your real API, then an AI writes the fix (and can open a GitHub PR). The API key self-destructs after one scan. First audit is free: https://de-bug-hunter.onrender.com — roast my false positives, please.
