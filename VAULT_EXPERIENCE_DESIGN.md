# Vault creation and signing experience

Status: frontend handoff for the current regtest member app, not a custody release.
The private signer in `poc/wallet/` is the primary surface. The separate dashboard
is a companion for vault status and local test funding.

## The user's job

Three people want to create one 2-of-3 vault, keep separate signing shares, receive
funds, and approve a payment after checking its exact effects. The creator is also
a member. Any member may propose or finish a payment. Every member needs to know
what they must do now, what the others must do, and when it is safe to receive or
consider a payment complete.

The product must never make a draft look funded, an approval look sent, or a
broadcast look confirmed. It must retain the roster comparison, the two backup
checks, the independently verified payment review, and a deliberate approval.
Regtest and no-real-funds language stays visible.

## Walkthrough of the current experience

| Moment | What works | What a first-time person encounters | Change |
| --- | --- | --- | --- |
| Start | Separate local app processes can hold separate member stores. | There is no install-and-open product. Each person needs a Rust build, a Python server command, a private URL and port; the local test flow also needs THS and relay setup. These are prototype operations, not reasonable wallet onboarding. | For this regtest slice, give a single clearly named launch path and show the private signer URL as the starting point. Packaging, device isolation and a real network service are separate product work; do not disguise the current setup as consumer-ready. |
| Open | A private signer link and optional dashboard separate keys from the dashboard. | Two URLs, a dashboard connection approval, and vault creation on both surfaces give no clear starting point. The signer home leads with payment relays before the vault list. | Name the signer as the place to create, join, and approve. Put vaults and the two main entry actions first. Keep dashboard connection and relay setup as secondary tasks. Remove the competing create form from the dashboard. |
| Create | The creator can create a draft without fabricating anyone else's identity. | A selector with one policy choice adds a decision that does not exist. Create, join, restore, and relay setup have similar visual weight. | Show the vault name and a plain “2 of 3 people approve payments” statement. Make Create vault primary, Join secondary, Restore a quieter recovery path. |
| Invite and join | Each slot has a one-use invite, expiry, and a clear Waiting/Joined state. | The creator must understand that Joined only means an app answered, then arrange everyone to be online for a timed ceremony. The joiner sees no preview of vault name and assigned slot before accepting the code. | Give the creator a simple “Send two invites / wait for two joins” task list. Preview verified invite metadata before the joiner's final acceptance, if the backend can do so without consuming the invite. Explain the simultaneous setup requirement before the creator sends invites. Keep expiry and failure visible. |
| Compare roster | Each member types the full fingerprint after comparing it out of band. | The long fingerprint and courier explanation compete with the one safety instruction. | Lead with “Call the other members and compare this code.” Keep the full fingerprint, identities, mismatch warning, and explicit confirmation. Put protocol explanation in a disclosure. Do not auto-confirm. |
| Back up | Words and final card are checked separately before the receive address appears. | The words form is visible before words are shown. At the final stage, create, download, and check controls share one card even though they are sequential. “Step 5 of 6” repeats during waits. | Show only the next backup action: reveal → record/check words → wait → create/download/check final card. State clearly that both artifacts are required. Keep final backup reports available after activation. |
| Receive and fund | The address is gated on backup; balance is tied to a named chain height. | Receive address requires another click, balance requires manual refresh, and the dashboard has a separate 5-ZEC faucet action. A user has to reconcile these to know whether they can pay. | Overview leads with vault state, receive address, balance and last scanned block. On regtest, label funding as test funding and show the next scan action after funding. Automatic chain sync is separate backend work; never imply the manual balance is live. |
| Propose | Exact decimal parsing avoids floating-point errors; proposal is sent through the relays. | The form appears above incoming requests. The app silently chooses the first pair containing the proposer, and only shows that pair after creating the draft. The form requires a memo. | Move New payment behind a clear action below pending work. Before sending, show recipient, amount, memo, fee, change, expiry, and selected approvers. Explain that this attempt cannot change its pair. Pair flexibility needs backend work; do not imply any two can approve this attempt yet. |
| Review and sign | The signer verifies transaction bytes and returns a review token bound to the exact package. Approval cannot be advanced automatically. | A payment card starts with a truncated ID and five protocol rows; the recipient and amount sit in a `pre` block lower down. There is no explicit decline action for a payment. | Put “Needs your approval” first and show amount, full recipient, memo, fee, change, and expiry in a readable review. Keep the verified source of those fields and the exact-package approval. Put IDs and mechanical stages in details. Decide separately whether decline means a local dismissal or a signed refusal before adding a button. |
| Send and confirm | Any member can finish once two shares exist; chain verification distinguishes broadcast from confirmed. | “Ready to send” and “Confirmed” are two rows in every card, including cards where no action is needed. The page also shows internal relay and scan activity as user-facing prose. | Put one current status and next action on each payment. Use “Approved by 2 of 2”, “Send payment”, “Sent, waiting for confirmation”, and “Confirmed on this device at block …” where evidence supports them. Keep a short detail disclosure for diagnostics and history. |

## Proposed screen hierarchy

1. **Signer home:** vault list and one primary Create vault action. Join vault is
   the adjacent alternative; Restore membership and relay diagnostics sit below.
   Pending approvals should be visible from the vault row when status data supports
   a trustworthy count. Do not claim a pending count from stale or unverified data.
2. **Vault setup:** one current task per screen, with compact progress. Preserve
   the actions that require a person: share invites, compare roster, check words,
   and check the saved final card. Waiting screens say exactly whose action or
   network connection is missing.
3. **Active vault:** pending requests first, then current balance and receive,
   then a New payment action and history. An approver arrives at the verified
   review without searching past a payment form.
4. **Payment review:** amount and recipient dominate; memo, fee, change and
   expiry are fully visible. The approval button names the effect. Payment ID,
   signer slots, relay receipts and protocol stages stay available as details.
5. **Dashboard:** connected vault list and regtest funding. It never appears to
   approve a payment. Remove its create form so there is one creation journey.

## Visual direction

Keep Loki's dark, restrained identity and the existing fonts. Use the serif for
the current task, regular sentence-case text for actions and labels, and mono
only for addresses, codes, and IDs. The current 11px tracked uppercase controls,
beveled cards, grid ground, decorative button glyphs and repeated animations put
similar emphasis on every task. Reduce those treatments so the active decision
is visually distinct. A vault screen should have one obvious primary action,
readable amounts, and a clear difference between action, status, warning, and
technical detail. Check desktop, narrow mobile, keyboard focus and reduced motion
in rendered screens before choosing final color and spacing values.

## Frontend handoff: pages and content

Use the current single-page signer and its existing state-driven sections. These
wireframes express hierarchy, not a request for a new router or component system.
Keep a persistent “Regtest · no real funds” label in the header and the existing
Lock and All vaults controls.

### 1. Profile and home

After profile creation or unlock, show this order:

```text
Your vaults                                      [Lock]
Your shares stay in this signer on this device.

[ Create vault ]   [ Join with invite ]

Vaults
  Treasury                 Member 1 · Setup: waiting for 2 members  [Open]
  Travel                   Member 2 · Ready                    [Open]

Restore membership  (secondary disclosure)
Connection and relay details  (secondary disclosure)
```

- Profile creation asks for name and unlock passphrase; unlock asks only for the
  passphrase. Keep the server's minimum passphrase requirement and form errors.
- An empty home says “No vaults on this device. Create one or paste an invite.”
  No network status card should precede these actions.
- Create opens a short form: Vault name, static “2 of 3 members must approve a
  payment”, Create vault. Remove the one-option policy selector in this flow.
  The API still sends `members: 3`.
- Join asks for the complete invite code and says it is assigned to one member.
  Do not promise a name/slot preview until the backend exposes one that does not
  claim the invite.
- Restore stays available with words and final card. It must say restoring does
  not revoke the old device. Optional Zcash account linking stays in a separate
  disclosure inside a vault, never in the create path.
- The signer home API lists names and member slots, but does not provide each
  vault's setup phase or pending-payment count. Do not invent either badge from
  `relay_setup`. Add a summary endpoint if those badges are required.

### 2. Creator and invited-member setup

Each phase has one heading, one short instruction, one primary action when the
person can act, and a visible waiting reason otherwise. The back control returns
to the vault list without discarding setup. The creator sees invite controls;
joiners do not. Use the current `status.phase` as the source of truth:

| Phase | Heading and next action | Required detail |
| --- | --- | --- |
| `waiting_for_members` | Creator: “Invite the other members”; joiner: “Waiting for the other members” | Show each slot as Waiting or Joined. Share/copy one code per slot, expiry and reachability. “Joined” means the other app answered, not that a human verified identity. Say everyone must be available for the key-creation round. |
| `compare_roster` | “Compare the member code” → “Confirm matching code” | Full fingerprint, member slots and mismatches stay visible. Explain a call or in-person comparison. Require the full matching fingerprint input; never prefill or auto-confirm. |
| `creating_keys` | “Creating vault keys” | Show confirmed/missing members or transport error; no action that suggests retrying DKG with the same material. |
| `back_up` | “Write down your 24 recovery words” → “Check my words” | Reveal words only on request. Show the word-entry form only after reveal. State that words and final card are both needed for restore. Clear the visible words after successful check and when leaving this vault. |
| `waiting_for_backups` | “Waiting for the other members’ backups” | Show checked count. Local setup retains “Continue to final backup” only when every check arrived; hosted setup continues automatically. |
| `final_backup` | “Save your recovery card” → “Download card” → “Check saved card” | Show only the action supported by `final_card_created`. Card check requires words and the actual saved file. Explain that a download alone is not a check. |
| `connecting_relays` | “Connecting payments” | Hosted connection progresses automatically. Do not show an address or payment action before payment handoff is ready. |
| `stopped` | “Setup stopped” | Show the actual error and the safe next step. Do not offer a blind retry or hide a mismatched roster. |

The creator's step indicator should name the current task, rather than repeat
“step 5 of 6” for a human action and a waiting period. Preserve `transport_error`,
invite expiry, invalid backup reports, and the warning that another member's
report cannot prove their card is still saved.

### 3. Active vault overview

```text
Treasury                         2 of 3 · Member 1 · Regtest

Needs your review                 (only if an exact verified review is ready)
  0.40000000 ZEC → uregtest1…      [Review payment]

Balance  5.00000000 ZEC           Scanned at block 1234  [Refresh]
Receive  uregtest1…               [Show full address / Copy]

[ New payment ]
Payments  (current items first, confirmed history after)
```

- Pending payment work goes before balance and the new-payment form. If no
  verified review is ready, show an ordinary payment status without claiming an
  approval is needed. A send-ready item likewise needs a prominent Send action.
- Do not treat a manually scanned balance as live. Until the first scan, display
  “Balance not checked on this device” and a Refresh balance action. After a
  scan, show the exact scanned height returned by `balance`.
- The receive address remains behind its existing final-backup gate. Once shown,
  render the entire address with wrapping and offer Copy; a shortened address is
  only a label, never the sole copy a person can inspect. If the app is locked,
  clear the visible address and balance as it does today.
- Keep relay failures beside Payments. Receive and balance remain usable. Local
  faucet funding remains on the dashboard and is explicitly labeled test funds.
  The signer may link there; it must not make funding look like a real-wallet
  deposit or proof of a current balance.
- If payment relays are not ready, the payment area says “Payment connection
  needed” with the existing Set up relays or Retry connections action for a
  local vault. Hosted vaults show connection progress instead of a manual
  setup button. Operator-provided vaults expose their existing kit steps there.
  Do not leave an enabled New payment action that fails only after submission.

### 4. Propose, review, and finish

**New payment:** show recipient Unified Address, amount in ZEC, and memo (required
by the current API). Echo the exact zat amount while typing. On creating a draft,
show the server-returned recipient, amount, fee, change, expiry, and fixed pair.
Then offer “Send proposal to members”. Do not publish immediately after draft
creation. This needs a durable draft-summary response on reload; the current
`GET /api/payments` provides only ID, pair, phase, and txid. Until that response
exists, do not claim the preview survives restart.

**Signer review:** the review panel uses only `POST /api/payment-review` fields,
not the proposal annotation. Suggested hierarchy:

```text
Approve payment from Treasury?
0.40000000 ZEC
To  uregtest1… [show complete address]
Memo  “browser payment journey”
Network fee  0.00010000 ZEC
Change to Treasury  4.59990000 ZEC
Expires at block 1234

[ Approve this payment ]
Verified transaction details  (ID, pair, exact zat values, review token hidden)
```

If memo bytes cannot render as text, retain the current refusal to approve here.
No approval occurs merely by opening the panel. Pass the exact review token to
`payment-approve` only after the click; discard it when the vault or attempt
changes. After clicking, say “Approval saved; delivering to the other members”
until relay storage is verified, then “Your approval was delivered.” Never say
the payment was sent at that point. No Decline button is in this slice because
there is no defined payment-refusal route.

**Payment status:** a card shows one primary status and the next meaningful
action. The existing protocol rows and `paymentActivity` can live in a details
disclosure. Keep the current poll and focus-preservation behavior.

| Data | Visible status | Action |
| --- | --- | --- |
| `draft` | “Draft on this device” | Send proposal (with a durable preview) |
| `queued_for_delivery` | “Sending proposal” | Wait; retry through the existing sync path if it fails |
| `published`, `received`, `commitments`, `package` without verified review | “Preparing payment for review” | Wait or Check for updates |
| Valid verified review for this member | “Needs your approval” | Open verified review, then approve |
| `approval_pending_delivery` | “Delivering your approval” | Wait; saved-message retry remains automatic |
| `approval_interrupted` | “Approval delivery needs attention” | Retry only saved messages if available; otherwise explain that a fresh payment attempt is required. Never ask for a new signature on the same consumed nonce. |
| `approved` | “Your approval was delivered; waiting for the other member” | Wait |
| `ready_to_send` and relay ready | “Two approvals verified” | Send payment |
| `ready_to_send` and relay unavailable | “Ready, but this device cannot send yet” | Show the relay reason and Check for updates |
| `broadcast` or `confirmation_needs_recheck` | “Sent; waiting for confirmation on this device” | Wait/check chain |
| `confirmed` | “Confirmed on this device” | View full txid and detail |

Do not infer a verified recipient or amount for a non-signer from the current
`GET /api/payments`: it does not return those fields. Before the finisher is asked
to send, a backend verified-effects summary is needed so they can see what they
are broadcasting. This is a backend acceptance dependency, not decorative UI.

### 5. Dashboard companion

The dashboard may connect to the signer to show vault name, slot, setup state,
relay state, and local test funding. Remove its duplicate Create vault form from
the primary journey; say “Open your private signer window to create or join a
vault.” The dashboard does not know the signer's private URL token, so it must
not manufacture a link or ask for that token. Dashboard connection
approval still shows the requesting origin, network, and requested access in the
signer. Disconnect must revoke the dashboard grant without changing membership.
Update the backend's dashboard-access description if vault creation is removed
from that surface. No dashboard action may approve a payment or access recovery
words. If the signer is locked, show “Unlock your signer to reconnect.”

## Interaction and visual rules

- One primary button per current task. Secondary controls use plain text or a
  quiet outline. Use sentence case: “Create vault”, “Check my words”, “Approve
  this payment”. Reserve mono for fingerprints, addresses, IDs, and exact units.
- Keep the current dark palette as a starting point: background `#0b131b`,
  surface `#111e29`, text `#ece8e1`, accent `#00e0a4`, warning `#f4b728`.
  Remove the decorative page grid, button glyphs, repeated bevels and repeated
  card entrance animation from task screens. Use the accent for the one action
  available now and warning color for safety gates, not for general decoration.
- Base body type 16px, supporting text at least 14px, button text at least 14px.
  Payment amount 28–32px. Keep lines around 65–75 characters; full addresses
  wrap without horizontal page scrolling. The narrow layout is one column with
  full-width primary actions and no hidden safety text.
- Keyboard order follows visual order. Move focus to the new task heading after
  a deliberate phase change, but preserve focus on review and approval controls
  during background polls. Announce meaningful transitions in a restrained live
  region; do not reannounce the entire payment list every 2–6 seconds. Respect
  reduced motion and keep visible focus and contrast in both themes.
- A failed action shows its error beside that action and leaves entered values
  available for retry. Waiting and empty states say who or what is needed. Never
  turn an uncertain funding or payment result into another payment request.

## Data contract and engineering split

The frontend can use existing routes for profile, create/join, `status`, setup,
backup, address, balance, relay status, payments, verified review, approval and
finish. Preserve the current `X-Loki-Token` boundary, origin checks, no-store
responses and lack of signing secrets in browser storage. The signer polls setup
status every 2 seconds and payment work every 6 seconds; an engineer may adjust
presentation without introducing repeated approvals or duplicate broadcasts.

Backend work needed for the full target:

1. Safe invite preview before a claim, if the join screen is to name the vault
   and slot before accepting.
2. A durable draft-detail read for the proposer. The create response already
   contains recipient, amount, fee, change, expiry and pair; the payments list
   does not. A read after reload must return the saved draft and memo from this
   member's vault, with the same vault/attempt validation as other payment calls.
3. A non-signer finisher review derived from the transaction that will actually
   be broadcast, not merely from proposal annotations. It must return recipient,
   amount, memo, fee, change, expiry and full identifiers, and bind the Send
   action to the exact reviewed bytes or recheck them before broadcast. The
   current `GET /api/payments` contains only metadata and `finish-check` does
   not supply a human-readable effects summary.
4. Home-row setup phase and pending-action counts, if those badges are desired.
5. A defined decline/refusal operation and any-two-of-three attempt orchestration
   are separate protocol features. The frontend must not simulate either.

The frontend engineer can ship the hierarchy, copy, progressive setup controls,
review presentation, responsive styling, and current-status cards using existing
routes first. The durable proposer preview and finisher review require items 2
and 3 before their acceptance checks can pass.

## Implementation order for the frontend engineer

1. **Hierarchy and setup:** change `index.html`, `app.js`, and `app.css` to put
   create/join ahead of diagnostics; make backup controls progressive; surface
   payment connection when it is needed. Keep the existing state and API calls.
   Update `dashboard.html` and `dashboard.js` so the dashboard tells the person
   to use their private signer window for vault creation. Update the dashboard
   access description in `member_app.py` only if its create route is
   also removed; do not claim a security boundary based on hiding a button.
2. **Payment review and status:** change `index.html`, `app.js`, and `app.css`
   so pending work comes first, the verified review reads like a transaction,
   and each attempt has one status and one next action. Preserve the exact
   review-token call, payment polling, saved-message retry, and focus across
   rerenders. Keep the full IDs and technical stage history in a disclosure.
3. **Data-backed preview:** coordinate the draft-detail and verified finisher
   review API additions before building those screens. Add browser
   fixtures for refresh during a draft, signer review, non-signer finishing,
   delivery interruption, and confirmation. Update `poc/wallet/README.md` to
   match the final screen sequence and regtest limits.

Release check: run the existing disclosure, payment rerender, payment poll,
hosted-setup and dashboard browser checks plus the real browser journey when
its binaries, THS, and browser are available. Review desktop and narrow mobile
screens in dark and light themes; use keyboard only for the full creator and
signer paths. The work is incomplete if a non-signer can broadcast without a
verified effects review or if a failed relay makes receiving disappear.

## Work boundaries and acceptance

The interface slice touches `index.html`, `app.js`, `app.css`, `dashboard.html`,
`dashboard.js`, browser fixtures and the member-app guide. It should reuse the
existing API and verified review fields. Do not add a UI-only “decline” that
falsely suggests other members were notified. Do not remove warning, error, or
recovery text that prevents unsafe actions.

1. A fresh user can identify the signer as the starting point and create a draft
   without choosing a fake policy option or setting up relays first.
2. The creator and joiners can tell whose action is required at each setup stage.
   The receive address stays hidden until the final card check succeeds.
3. An incoming signer can find the request before the new-payment form and read
   the verified recipient, amount, memo, fee, change and expiry before approving.
   The approval remains bound to the review token and cannot be automatic.
4. Proposer, approvers, and finisher can distinguish draft, approved, broadcast,
   and independently confirmed states. Polling preserves focus and an in-progress
   review. No browser storage or API response gains a share or signing nonce.
5. The revised screens work at desktop and mobile widths, with keyboard and
   reduced-motion checks. Browser and end-to-end checks remain required once the
   local runtime and browser are available.

## Functional gaps outside the interface slice

- The default signing pair is fixed when the draft is made. If one chosen signer
  is unavailable, the third cannot join that attempt. Supporting any two of
  three needs new payment orchestration and tests, not a label change.
- Setup currently depends on a reachable creator and a timed round. Polished
  waiting screens cannot make that ceremony asynchronous.
- A manual chain scan does not provide a live balance or notification service.
- Payment refusal has no protocol or UI route. Define the effect of “Decline”
  before offering it.
- The current launch procedure is a development harness. A normal download,
  install, and independent-device onboarding flow requires separate delivery work.
- The current worktree has no built member binaries or THS command, and no
  browser was available for visual inspection. This review is grounded in
  source, documentation, and the existing browser-flow tests; visual and
  live-flow observations remain open.
