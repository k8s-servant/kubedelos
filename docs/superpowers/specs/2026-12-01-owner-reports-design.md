# Owner reports by email (issue #15, first stage; folds in #28's per-recipient grouping)

## Why

Findings reach nobody unless someone opens kubedelos. The people who can fix them are the owners of the workloads, and
what we want from an owner is one thing: **fix the Critical and High findings in their images**. So a report is a to-do
list for one person, not a status summary. The cluster admin also wants the overall picture: who was told what, and
which namespaces have nobody to tell.

## Goals

- `kubedelos serve` emails each owner, on a schedule, the Critical and High findings in the images their namespaces run,
  fixable ones first, in risk order, saying which package to upgrade to which version.
- One email per address, covering every namespace that address owns (#28's `recipient` grouping).
- Namespaces with no owner go to a fallback recipient, so none drop out silently.
- An optional admin summary to one address.
- A preview of every email that would go out, in the UI, in both modes, before anything is sent.
- Plain SMTP.

## Non-goals (this stage)

- Microsoft 365 / Graph, Slack and Teams: later stages, behind the same sender interface.
- #28's `team` and `namespace` grouping: later; the grouping code takes the mode as a parameter so they slot in.
- Sending from `kubedelos ui` (a laptop). It previews only.
- A `kubedelos report send|preview` CLI. The original plan had one; the UI preview and the schedule cover this stage,
  and `serve` is the only sender. Left for later if asked for.
- Per-owner settings (frequency, severities). One configuration for everyone.

## Anti-goals

- **Noise.** A report people learn to ignore has failed even if it is delivered. Hence: weekly, nothing fixable means
  no email, accepted risks left out, one email per person.
- **A surprise email.** Nothing is sent until reports are turned on; the first round after that is a dry run; a
  dry run renders without sending.
- **Doubles.** A restarted pod or a misfire must never send the same week's report twice.
- **Leaking.** An owner's email holds only their own namespaces. The SMTP password never reaches the database, the logs
  or an error message.

## Decided with the user

- The report asks the owner to fix the Critical and High findings in their images.
- Email first, plain SMTP first; chat summaries come later.
- Allowed domains as an optional list (empty allows any address), and the first round after reports are turned on
  always a dry run (from the builder check).
- The shape below: per-recipient grouping, comma-separated owner addresses, fallback recipient, optional admin
  summary, preview in the UI, only `serve` sends, weekly by default and separate from the sweep, off until turned on,
  dry run, nothing-fixable means no email, SMTP settings from chart values with the password from a Secret, each send
  recorded with its run.
- Approach: reports are sent from inside `serve` (below).

## Approaches

1. **A second scheduled job inside `serve` (chosen).** Same process as the sweep: builds the emails from the database
   and sends them with the standard library's `smtplib`. A table records each send. Reuses the scheduler, the store and
   the settings; the chart only gains values and a Secret reference.
2. **A Kubernetes CronJob running a `report send` command.** Needs the database volume in a second pod: same node for a
   ReadWriteOnce volume, or RWX storage, and a second writer next to `serve`. More moving parts, nothing gained.
3. **Export only; users wire their own mail.** Every user solves the same problem; it is what #15 exists to avoid.

## Design

### Recipients

- An owner is an address in the namespace annotation `owner_annotation` (default `kubedelos.io/owner-email`), already
  stored per workload as `owner`. The annotation may hold several addresses separated by commas; each is trimmed and
  lowercased. A value that is not a plausible address (no `@`, spaces, over 254 characters) is ignored and listed in
  the admin summary and the preview as "unusable owner value", never sent to.
- Group by address: one email per address with every namespace it owns. A namespace with two owners appears in both
  emails.
- Namespaces with no usable owner go to `fallback_recipient`. Without one they are only listed in the admin summary and
  the preview.
- The admin summary goes to `admin_recipient` when set.
- **Allowed domains** (decided with the user): an optional `reports_allowed_domains` list. When set, an owner, fallback
  or admin address whose domain (after `@`, lowercased, exact match or a subdomain of a listed domain) is not in it is
  never sent to, and is listed in the admin summary and the preview as "outside the allowed domains". Empty allows any
  address. This stops a namespace annotation from sending that namespace's findings to an outside address.
- Order is deterministic: emails by address, namespaces by name, images by risk then ref, so the preview matches what
  is sent.

### The report run

Reports use **the newest completed sweep run of this `serve`'s cluster**: the newest run (status ok or partial) started
by the scheduled sweep (`scan_request.trigger = 'schedule'`), whatever scope `serve` is configured with. A run still
going is never used, and narrower scans started from the UI are never used: they would leave owners out. *(Builder
check; my call: "cluster-scope" would never match a `serve` with a narrowed scope, and reports would silently stop.)* If that run is the same one the last report used, the report is still sent (the week's to-do is
still the to-do), but "new" is computed against the last report's run, so nothing is marked new twice.

### An owner email

Subject: `kubedelos: N fixable Critical/High in <cluster> (<namespaces, up to 3, then "and K more">)`.

Body, HTML with a plain-text alternative:

1. One line per namespace: Critical, High, fixable, new since the last report.
2. **Fix these**, images in risk order (the existing `scored` order). Under each image: each fixable Critical/High
   package with installed version, fixed version, the CVEs it fixes, and a "new" marker for units not in the
   recipient's previous report run. Capped at 50 images; the rest are counted, and the CSV has them all.
3. One line: how many Critical/High findings have no fix yet, in how many images.
4. Accepted risks are left out and counted in one line ("3 accepted risks are not listed").
5. **Per recipient, not per run:** acceptance is judged against the recipient's namespaces only (a finding accepted
   for every one of *their* namespaces is left out, whatever other owners did), and every namespace list in the email
   and the CSV is cut to the recipient's namespaces, so no email names another owner's namespace. This needs a
   recipient-scoped variant of `ACCEPTED_CTES` and the fix-list SQL, not a plain reuse. *(Builder check; my call.)*
6. When `ui_url` is set, a link to the findings page of that run, filtered to Critical/High and fixable. The UI has no
   multi-namespace filter today, so the link is per namespace when there is one, else to the run's findings page.
7. Footer: cluster, run number and time, why they got this ("you are an owner of namespace X via annotation Y"), and
   how to stop it (remove the annotation or ask the admin).

Attachment: `kubedelos-<cluster>-<date>.csv`, the recipient's namespaces' Critical/High findings, same columns and
formula-injection escaping as the existing findings CSV (`web/routes/reports.py`, `safe_cell`).

**No email** when the recipient has no fixable Critical/High finding (`skip_empty`, default true). The admin summary
still lists them.

"New since the last report": a unit (ref, vuln, package, installed version) is new when it was not in the recipient's
namespaces in the baseline run: the run of the recipient's previous row with status `sent`, `dry-run` or
`skipped: nothing fixable` (each records its `run_id`). `failed` and `skipped: limit` rows are not a baseline, because
the owner never saw that report. So switching from dry-run to send gives sensible markers, and an owner with nothing
fixable for weeks is compared with last week, not with months ago. A recipient with no baseline marks nothing new
(saying "all 40 are new" is noise). *(Builder check; my call.)*

### Admin summary

Counts per namespace (owner, team, Critical, High, fixable), the namespaces with no usable owner, unusable owner
values, and the list of emails sent or skipped (and why) in this round. No finding details. Sent after the owner
emails, so it can report their outcome.

### Schedule and sending

- A second APScheduler job in `kubedelos/scheduler.py`, cron `reports_schedule` (default `0 7 * * 1`, Monday 07:00) in
  `sweep_timezone`, with the same misfire grace and coalescing as the sweep.
- `reports_mode`: `off` (default) | `dry-run` (build and record, send nothing, log one line per email) | `send`.
- **Idempotency:** a round is keyed by its scheduled fire time. A table `report_send` records (round, recipient, kind
  owner|fallback|admin, run_id, status sent|skipped|failed|dry-run, error class, sent_at). Before sending to a recipient
  the round checks the table; a recipient already `sent` in this round is skipped. A `report_round` row (fire time,
  started_at, finished_at) marks a round started and finished.
- **Restart mid-round:** the scheduler keeps jobs in memory, so a restarted pod never re-fires the missed time. At
  start, `serve` looks for the newest scheduled fire time within the misfire grace (one hour); if its `report_round`
  is missing or unfinished, it runs that round now, skipping recipients already `sent`. A pod down for longer than the
  grace skips that week, like the sweep does. *(Builder check; my call.)*
- **The first round after reports are turned on is always a dry run** (decided with the user): when `report_round` has
  no finished round in `send` or `dry-run` mode, the round builds and records everything as `dry-run`, owners get
  nothing, and the admin summary (when `admin_recipient` is set) is sent, marked "dry run: this is what would have been
  sent". Real owner emails start at the next round. This holds for a fresh install and for one with months of history,
  so someone always sees the list before any owner is emailed.
- One SMTP connection per round; a failed recipient is recorded as `failed` with the exception class only (never the
  server's message, which can echo credentials or addresses), and the round goes on. A failed recipient is retried at
  the next round, not in a loop.
- Rate: at most `reports_max_per_round` emails (default 200); the rest are recorded `skipped: limit`, and the admin
  summary says so. Protects against an annotation typo that fans out.

### SMTP

Settings (env `KUBEDELOS_SMTP_*`, chart `reports.smtp.*`): `host`, `port` (587), `security` `starttls` (default) |
`tls` | `none`, `username`, `password` (from a Secret, env only), `from_address` (required), `timeout_s` (30).
`security: none` is allowed only with no username, so a password never crosses in clear. Certificates are verified
with the system store; no "skip verify" option.

The password lives only in the env var and memory. It is not shown on the Settings page (which shows host, port,
security, user and from), not logged, not in error text (exceptions are logged by class).

### Settings (all `serve`, ignored by `ui` except for the preview)

`reports_mode`, `reports_schedule`, `reports_allowed_domains`, `ui_url` (the address owners open, for links), `fallback_recipient`,
`admin_recipient`, `reports_skip_empty` (true), `reports_max_per_round` (200), and the SMTP settings. Addresses are
validated at start: a bad one stops `serve` with a message naming the setting, like a bad cron does today.

### Helm chart

A `reports:` block: `mode`, `schedule`, `allowedDomains`, `uiUrl`, `fallbackRecipient`, `adminRecipient`, `skipEmpty`, `maxPerRound`,
`smtp: {host, port, security, username, fromAddress, existingSecret, passwordKey}`. The password only through
`existingSecret` (no plain value in values). `values.schema.json` validates the shape. NOTES.txt says reports are on
and where they go. The NetworkPolicy: when `networkPolicy.egress` is non-empty the user must allow the SMTP host;
the docs say so (the chart cannot know the IP).

### UI

- A **Reports → Owner emails** preview on the existing Reports page, both modes: for the run shown, the list of emails
  that would go out (recipient, kind, namespaces, fixable count, would-skip and why) and a view of each rendered email.
  Read-only, no send button. Under `serve` it also shows the last rounds from `report_send` (time, sent, skipped,
  failed).
- The Settings page shows the reports settings (no password).

### Code layout

- `kubedelos/reports/recipients.py`: owners per namespace from the run, address parsing, grouping, fallback.
- `kubedelos/reports/build.py`: the data of each email from the store (reusing `queries` fix-by-image logic and the
  accepted filter), the "new" set, the admin summary.
- `kubedelos/reports/render.py`: Jinja templates for HTML and text, the CSV.
- `kubedelos/notify/base.py`: a `Sender` protocol (`send(message) -> None`); `notify/smtp.py` implements it. Later
  senders (Graph, chat) implement the same protocol.
- `kubedelos/reports/round.py`: one round: pick the run, build, check `report_send`, send or dry-run, record.
- Migration 17: `report_send`.

## Constraints

- Cluster access unchanged: reports read only the database. Only the emails leave the cluster.
- Credentials never touch disk or logs (AGENTS.md).
- TDD, one test file per module; ruff 120; module docstrings.
- An SMTP end-to-end test in CI with a local SMTP test server (aiosmtpd in-process for unit-level, or Mailpit in the
  kind e2e), checking recipients, subjects, attachment and that a second fire in the same round sends nothing.

## Left to the builder

- Template wording and styling (inline CSS only; mail clients drop `<style>` blocks and external CSS).
- Exact SQL for the per-recipient fix list, as long as it reuses the accepted filter and the scored order.
- How the preview page lays out the list.
