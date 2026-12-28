# Mistakes Log — lessons from the RevertX launch journey

*Every mistake made in this project's launch journey (Nov–Dec 2026), with the
rule that prevents it. Applies to any app/product launch, not just RevertX.
Read this before planning any launch, outreach batch, or automation.*

---

## A. Launch & strategy mistakes

### A1. Launched Product Hunt with no audience
- **What happened:** PH launch (Dec 22) → 2 upvotes, 0 comments, 1 follower.
- **Why:** audience was built after the launch, not before.
- **Rule:** never launch anywhere cold. Pre-build ≥50 reachable people
  (waitlist/followers/community) or launch only where an audience already
  exists (an engaged thread you participate in).

### A2. Spread across 7 shallow channels
- **What happened:** GitHub → dev.to → X → Reddit → PH → IG → Agensi, one shot
  each, no channel compounded.
- **Rule:** pick ONE channel, go deep for 30 days. A channel with 3 genuine
  engagements beats 6 channels with zero.

### A3. Announcement content instead of education content
- **What happened:** every post was "we launched X" — no one engages with
  someone else's milestone.
- **Rule:** teach the failure mode ("how an agent drops your table"), never
  announce. The product appears as the answer, not the subject.

### A4. Show HN without account warm-up
- **What happened:** submitted cold → `/showlim` block, retry still pending.
- **Rule:** before any HN submission: valid email on profile + ~1 week of
  genuine link-free comments. Check platform rules BEFORE submitting, not after.

### A5. Chased vanity metrics first (stars/likes)
- **What happened:** weeks spent on listings/badges while real users = 0.
- **Rule:** count conversations with people who had the problem, not impressions.
  1 person who felt the pain > 100 passive views.

### A6. Wrong positioning frame: "security layer"
- **What happened:** every Show HN with a "security gateway/layer" frame flopped
  (1–8 pts: FlowLink, AgentPort, Latch, Goodfault). The 860-pt thread was framed
  as an *incident story*.
- **Rule:** lead with the incident/story frame. "Security tool" is a category
  nobody searches for; "your agent dropped your table" is a story everyone
  recognizes.

### A7. Jargon-first README (product depth > message clarity)
- **What happened:** first line = "Deterministic Execution Safety, Policy
  Enforcement, and Recovery Layer" — 6 jargon words before any meaning; the good
  tagline sat on line 10.
- **Rule:** first screen = story line → 3-bullet promise → install → proof.
  Architecture/OCC/DAG belong below the fold or in docs. A skimmer exits in 3s.

---

## B. Outreach mistakes

### B1. Interest-asks instead of gifts
- **What happened:** issue #11 ("seek testers?") → 0 comments; email → 0 replies.
  Every ask was for *their* time/interest.
- **Rule:** lead with a gift: "I'll run shadow mode against your staging copy
  and send you the diff — no install." Interest asks fail; unsolicited value
  gets replies.

### B2. Replying on threads without checking reply availability
- **What happened:** drafted a reply for daxfohl's comment (July 2025) →
  "Sorry, you can't comment here." Old threads are locked (~1-month cutoff).
- **Rule:** before drafting ANY HN reply, verify the reply link exists on that
  thread. Fresh threads only.

### B3. Assuming a messaging channel exists
- **What happened:** planned HN DMs → platform removed private messaging
  (`/messages`, `/send` = 404). Wasted research time.
- **Rule:** verify the channel works end-to-end (open the compose page) BEFORE
  writing any message for it.

### B4. Not reading the target's profile first
- **What happened:** almost contacted dkersten — his profile says "I mark
  sales pitches as spam."
- **Rule:** read the profile/about of every target before outreach. One line
  can save you from a block or a reputation hit.

### B5. Hit HN rate limit by posting too fast
- **What happened:** 3rd comment within ~17 min → `comment-toofast`, 3 retries
  over 17+ min all failed, comment delayed a day.
- **Rule:** low-karma accounts: ≤2 comments/day, minutes apart. If rate-limited,
  STOP retrying — wait hours, don't hammer (hammering extends the limit).

### B6. Started Reddit outreach before diagnosing account health
- **What happened:** user's Reddit posts auto-deleted instantly (probable
  suspension) — all Reddit outreach paused mid-strategy.
- **Rule:** before posting anywhere, make ONE harmless test post and confirm it
  sticks. Verify account standing first; outreach second.

---

## C. Process mistakes

### C1. Trusting UI toasts instead of verifying by URL/data
- **What happened:** GitHub issue #11 showed an error toast but the issue WAS
  created; Gmail "Sent" toast was ambiguous (matched folder name).
- **Rule:** verify every mutation by reloading the target URL (or API) and
  checking the actual state. Toasts lie in both directions.

### C2. Saving a form before it settled (Agensi listing)
- **What happened:** save clicked on a mid-autofill form → fields silently
  discarded; draft-ID rotation emptied text fields.
- **Rule:** wait for the form to fully settle, fill, verify field-by-field,
  THEN save — and verify the saved state by reloading.

### B/C3. Tried to game a platform's moderation
- **What happened (avoided):** considered re-titling a blocked Show HN as a
  plain link to bypass `/showlim`. Didn't do it.
- **Rule:** never bypass platform limits (retitles, ban-evading reposts,
  automation). One removed post costs more trust than three slow retries.

### C4. Publishing without content approval
- **What happened (avoided):** established rule held throughout — every post,
  reply, and email was drafted → shown → approved → sent.
- **Rule:** keep this. One account, real identity, user approves every publish.

---

## D. Technical/automation mistakes

### D1. Invalid RegExp flags
- **What happened:** `new RegExp(pattern, "/")` → SyntaxError, killed a whole
  search batch.
- **Rule:** flags are `"g"`, `"/"` is not a flag.

### D2. Nested template literals inside execute scripts
- **What happened:** backticks inside backticks → SyntaxError, wasted a call.
- **Rule:** build strings with `JSON.stringify()` injected separately, or use
  array `.join("\n")` — never nest backticks.

### D3. Invoking a CLI as a module without `__main__.py`
- **What happened:** `python -m revertx ...` → silent exit → 30s timeouts across
  all test sessions.
- **Rule:** use the installed entry point (`.venv/Scripts/revertx.exe`), and
  when a subprocess times out instantly, check it actually starts (exit code)
  before debugging the protocol.

### D4. `select.select()` on Windows pipes
- **What happened:** WinError 10038 — select() only works on sockets on Windows.
- **Rule:** on Windows, drain child-process pipes with a reader thread, not
  select().

### D5. Sloppy ID parsing → failed rollback
- **What happened:** parsed `run_id=abc…` including the prefix → CLI reported
  "Run not found," rollback silently failed (exit 1).
- **Rule:** validate extracted IDs against the expected format before use, and
  always check exit codes — a printed error is not a success.

### D6. Stale browser tab IDs
- **What happened:** tabs die on server restart → `tab_unavailable` errors.
- **Rule:** call `tabs.list()` first; never reuse a tab ID from earlier context.

### D7. In-page `fetch()` failures treated as signal
- **What happened:** intermittent `TypeError: Failed to fetch` derailed checks.
- **Rule:** fall back to direct navigation; a fetch failure is usually the page
  context, not the data.

### D8. Re-loading a rate-limit redirect page
- **What happened:** reload on the `comment-toofast` redirect → "Unknown or
  expired link" (one-time fnid consumed).
- **Rule:** after any redirect/error page, navigate fresh to the original URL —
  never reload a consumed link.

### D9. Relied on a single research tool
- **What happened:** websearch went down (HTTP 402) mid-outreach research.
- **Rule:** keep fallbacks ready: HN Algolia API, DuckDuckGo, platform-native
  search. Verify tool availability at session start.

---

## Pre-flight checklist (run before any launch/outreach session)

1. Account health: logged in? valid email? test post sticks on the platform?
2. Reply availability checked on the exact target thread/comment?
3. Target profile read (they hate pitches? they asked for help?)
4. Message = gift first, ask never (or last)
5. ≤2 comments/day on low-karma accounts; if limited → stop, don't retry
6. Verify every mutation by URL reload, never by toast
7. One channel only; depth over spread
8. Story frame, not security-tool frame
9. Content approved by user before publish (always)
10. Fallback tool confirmed if primary is down
