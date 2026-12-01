# Owner Reports by Email Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `kubedelos serve` emails each namespace owner, weekly, the fixable Critical/High findings in their images, with a
fallback recipient, an admin summary, a UI preview and plain SMTP (issue #15, #28's per-recipient grouping).

**Architecture:** A second APScheduler job in `serve` runs a *round*: it picks the newest completed sweep run, plans
the recipients from the stored owner annotation, builds each email from the database with recipient-scoped
acceptance, and sends over one SMTP connection, recording each send in `report_send` so a round is never sent twice.
`ui` and `serve` both preview the emails read-only.

**Tech Stack:** Python 3.12+, SQLite, APScheduler 3, Jinja2, `smtplib`/`email` from the standard library, FastAPI,
Helm. Tests: pytest, `aiosmtpd` (in-process SMTP server) and `trustme` (test TLS certificates), both dev-only.

**Spec:** `docs/superpowers/specs/2026-12-01-owner-reports-design.md`

## Global Constraints

- Cluster access unchanged: reports read only the database. Only the emails leave the cluster.
- The SMTP password lives only in the env var and memory: never in SQLite, logs, error text or the Settings page.
  Exceptions are logged and stored **by class name only** (`type(exc).__name__`).
- Certificates are verified with the system store (`ssl.create_default_context()`); no "skip verify" option.
- `security: none` is allowed only with no username.
- `reports_mode` defaults to `off`; the first round after reports are turned on is always a dry run.
- One email per address. An owner email holds only that recipient's namespaces (lists, counts, CSV, acceptance).
- TDD, one test file per module, ruff line length 120, every module starts with a docstring.
- Placeholders only (`example.com`, `my-cluster`). Conventional Commits, lowercase subjects, no attribution lines,
  each commit body ends with `Refs #15`. Don't edit `CHANGELOG.md` or bump versions.
- Defaults: schedule `0 7 * * 1` in `sweep_timezone`, misfire grace 3600 s, `reports_skip_empty` true,
  `reports_max_per_round` 200, image cap 50 per email, SMTP port 587, security `starttls`, timeout 30 s,
  owner annotation `owner_annotation` (default `kubedelos.io/owner-email`).
- Foreign keys are ON (`store/db.py`): the report tables hold `run_id` as a plain INTEGER with **no** `REFERENCES`,
  so pruning or forgetting runs never fails on them.

## Review Focus

1. **Chart `mode: off` unquoted** is YAML boolean `false`. The default is quoted `"off"` and the schema's
   `enum: ["off", "dry-run", "send"]` with `type: string` rejects a bare `off` (test in Task 10).
2. **Messy owner annotations** (`" A@Example.com, a@example.com ,,bob"`) give one email to `a@example.com` and list
   `bob` as unusable (test in Task 3).
3. **A restart in the middle of a round** sends nobody twice and keeps the round's recorded mode, so a first-round dry
   run stays a dry run (tests in Tasks 7 and 8).
4. **A baseline run that retention deleted** marks nothing new rather than everything new or crashing (test in Task 2).
5. **One refused recipient or a dropped connection** is recorded `failed` by class and the rest of the round still
   goes out; a dropped connection reconnects for the next recipient (tests in Tasks 6 and 7).

---

### Task 1: Settings

**Files:**
- Modify: `kubedelos/config.py` (fields and validators), `kubedelos/scheduler.py` (`cron_error` takes the setting
  name), `kubedelos/web/routes/settings.py` (`shown_value` hides secrets)
- Create: `kubedelos/reports/__init__.py` (docstring only), `kubedelos/reports/addresses.py`
- Test: `tests/test_config.py`, `tests/test_scheduler.py`, `tests/web/test_settings_page.py`,
  `tests/reports/test_addresses.py`

**Interfaces:**
- Produces: `addresses.plausible(address: str) -> bool`, `addresses.domain_allowed(address: str, allowed:
  Sequence[str]) -> bool`; `Settings` fields below; `cron_error(expr, timezone, setting="KUBEDELOS_SWEEP_SCHEDULE")`.

New `Settings` fields (env `KUBEDELOS_<NAME>`):

| field | type | default |
|---|---|---|
| `reports_mode` | `Literal["off", "dry-run", "send"]` | `"off"` |
| `reports_schedule` | `str` | `"0 7 * * 1"` |
| `reports_allowed_domains` | `Annotated[list[str], NoDecode]` (comma list, lowercased, leading `@` and `.` stripped) | `[]` |
| `ui_url` | `str \| None` (http/https only, trailing `/` stripped) | `None` |
| `fallback_recipient`, `admin_recipient` | `str \| None` (plausible, lowercased) | `None` |
| `reports_skip_empty` | `bool` | `True` |
| `reports_max_per_round` | `int`, `Field(ge=1, le=10000)` | `200` |
| `smtp_host` | `str \| None` | `None` |
| `smtp_port` | `int`, `Field(ge=1, le=65535)` | `587` |
| `smtp_security` | `Literal["starttls", "tls", "none"]` | `"starttls"` |
| `smtp_username` | `str \| None` | `None` |
| `smtp_password` | `SecretStr \| None` | `None` |
| `smtp_from_address` | `str \| None` (plausible) | `None` |
| `smtp_timeout_s` | `int`, `Field(ge=1, le=300)` | `30` |

Blank strings become `None` for every optional string above (the chart may set them empty).

- [ ] **Step 1: Write the failing tests**

```python
# tests/reports/test_addresses.py
@pytest.mark.parametrize("a", ["dev@example.com", "a.b+c@sub.example.com", "x@localhost"])
def test_plausible(a): assert plausible(a)

@pytest.mark.parametrize("a", ["", "bob", "a b@example.com", "a@b@example.com", "<a@example.com>",
                               "a@example.com\nBcc: x@example.com", "a@exa_mple.com", "x" * 250 + "@example.com"])
def test_not_plausible(a): assert not plausible(a)

def test_domain_allowed():
    assert domain_allowed("a@example.com", [])
    assert domain_allowed("a@example.com", ["example.com"])
    assert domain_allowed("a@mail.example.com", ["example.com"])
    assert not domain_allowed("a@badexample.com", ["example.com"])
    assert not domain_allowed("a@example.org", ["example.com"])

# tests/test_config.py
def test_reports_defaults():
    s = Settings()
    assert (s.reports_mode, s.reports_schedule, s.reports_max_per_round, s.smtp_port, s.smtp_security) == (
        "off", "0 7 * * 1", 200, 587, "starttls")

def test_smtp_none_with_username_refused():
    with pytest.raises(ValidationError, match="KUBEDELOS_SMTP_SECURITY"):
        Settings(smtp_security="none", smtp_username="mailer")

def test_send_mode_needs_host_and_from():
    with pytest.raises(ValidationError, match="KUBEDELOS_SMTP_HOST"):
        Settings(reports_mode="send", smtp_from_address="kubedelos@example.com")
    with pytest.raises(ValidationError, match="KUBEDELOS_SMTP_FROM_ADDRESS"):
        Settings(reports_mode="send", smtp_host="smtp.example.com")

def test_bad_recipient_names_the_setting():
    with pytest.raises(ValidationError, match="fallback_recipient"):
        Settings(fallback_recipient="not an address")

def test_blank_recipients_are_none_and_addresses_lowercased(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_ADMIN_RECIPIENT", "")
    monkeypatch.setenv("KUBEDELOS_FALLBACK_RECIPIENT", "Ops@Example.com")
    monkeypatch.setenv("KUBEDELOS_REPORTS_ALLOWED_DOMAINS", "Example.com, @corp.example.com")
    s = Settings()
    assert s.admin_recipient is None and s.fallback_recipient == "ops@example.com"
    assert s.reports_allowed_domains == ["example.com", "corp.example.com"]

def test_ui_url_must_be_http():
    with pytest.raises(ValidationError): Settings(ui_url="javascript:alert(1)")
    assert Settings(ui_url="https://kubedelos.example.com/").ui_url == "https://kubedelos.example.com"

# tests/test_scheduler.py
def test_cron_error_names_the_given_setting():
    assert cron_error("bad", "UTC", "KUBEDELOS_REPORTS_SCHEDULE").startswith("KUBEDELOS_REPORTS_SCHEDULE:")

# tests/web/test_settings_page.py
def test_smtp_password_never_shown(app_with_password):  # build the app with Settings(smtp_password="s3cret-pass")
    page = client.get("/settings").text
    assert "s3cret-pass" not in page and "KUBEDELOS_SMTP_PASSWORD" in page and "set (hidden)" in page
```

- [ ] **Step 2: Run them to see them fail**

Run: `.venv/bin/pytest tests/reports/test_addresses.py tests/test_config.py tests/test_scheduler.py tests/web/test_settings_page.py -q`
Expected: FAIL (module `kubedelos.reports.addresses` missing, unknown fields).

- [ ] **Step 3: Implement**

`plausible`: `len <= 254`, exactly one `@`, local part non-empty with no whitespace or any of `,;<>"()[]\`, domain
matches `[A-Za-z0-9.-]+` with no empty label. `domain_allowed`: empty list allows all; else domain equals an entry or
ends with `"." + entry`. Validators raise messages naming the env var (`KUBEDELOS_SMTP_SECURITY: none is allowed only
without a username, so a password never crosses in clear`). `shown_value`: a `SecretStr` shows `"set (hidden)"`, a
`None` secret keeps the existing "not set" path. `cron_error` gets a third parameter used in its message.

- [ ] **Step 4: Run the tests and the whole suite**

Run: `.venv/bin/pytest -q && .venv/bin/ruff check . && .venv/bin/ruff format --check .`
Expected: PASS, clean.

- [ ] **Step 5: Commit** — `feat: add the owner report and smtp settings`

---

### Task 2: Report log tables (migration 17)

**Files:**
- Modify: `kubedelos/store/db.py` (append migration 17), `kubedelos/store/retention.py` (prune report rows)
- Create: `kubedelos/store/reportlog.py`
- Test: `tests/store/test_reportlog.py`, `tests/store/test_db.py`, `tests/store/test_retention.py`

**Interfaces:**
- Produces (`kubedelos/store/reportlog.py`):
  - `Mode = Literal["send", "dry-run"]`; `Status = Literal["sent", "dry-run", "skipped", "failed"]`;
    `Kind = Literal["owner", "fallback", "admin"]`
  - `fire_key(fire: datetime) -> str` — UTC ISO, seconds precision.
  - `round_mode(conn, fire_time: str) -> tuple[Mode, bool] | None` — the recorded mode and whether finished; None if new.
  - `start_round(conn, fire_time: str, mode: Mode, run_id: int | None, now: datetime) -> Mode` — `INSERT OR IGNORE`;
    returns the mode recorded (the first one wins, so a resumed round keeps its mode).
  - `finish_round(conn, fire_time: str, now: datetime) -> None`
  - `any_finished_round(conn) -> bool`
  - `recorded(conn, fire_time: str) -> set[str]` — addresses with any row in that round (any status, any kind).
  - `record(conn, fire_time, recipient, kind: Kind, run_id: int | None, status: Status, *, reason: str | None = None,
    error_class: str | None = None, now: datetime) -> None`
  - `baseline_run(conn, recipient: str) -> int | None` — the `run_id` of the recipient's newest row with status `sent`
    or `dry-run`, or `skipped` with reason `nothing fixable`, **only if that run still exists in `scan_run`**.
  - `RoundSummary(fire_time: str, mode: Mode, finished_at: str | None, sent: int, dry_run: int, skipped: int,
    failed: int)`; `recent_rounds(conn, limit: int = 10) -> list[RoundSummary]`, newest first.

Migration 17 (comment in the style of the others):

```sql
CREATE TABLE report_round (
    fire_time TEXT PRIMARY KEY,
    mode TEXT NOT NULL CHECK (mode IN ('send', 'dry-run')),
    run_id INTEGER,
    started_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE TABLE report_send (
    id INTEGER PRIMARY KEY,
    fire_time TEXT NOT NULL REFERENCES report_round(fire_time) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('owner', 'fallback', 'admin')),
    run_id INTEGER,
    status TEXT NOT NULL CHECK (status IN ('sent', 'dry-run', 'skipped', 'failed')),
    reason TEXT,
    error_class TEXT,
    at TEXT NOT NULL
);
CREATE INDEX idx_report_send_round ON report_send(fire_time, recipient);
CREATE INDEX idx_report_send_recipient ON report_send(recipient, id);
```

Skip reasons are exactly `nothing fixable` and `limit`.

- [ ] **Step 1: Write the failing tests** (in `tests/store/test_reportlog.py` unless noted)

`test_start_round_keeps_the_first_mode` (start dry-run, start send again → returns `"dry-run"`);
`test_round_mode_new_unfinished_finished`; `test_any_finished_round`;
`test_recorded_lists_every_status`;
`test_baseline_is_newest_sent_dry_run_or_nothing_fixable` (rows: sent run 1, failed run 2, skipped/limit run 3 →
baseline 1; then skipped/`nothing fixable` run 4 → 4);
`test_baseline_of_a_deleted_run_is_none` (delete the scan_run row → `None`);
`test_recent_rounds_counts`;
`tests/store/test_db.py::test_migration_17_tables`;
`tests/store/test_retention.py::test_prune_drops_old_report_rounds_and_keeps_recent` (rounds older than the cutoff
and their sends go; `retention_days=0` keeps them);
`tests/store/test_retention.py::test_prune_runs_with_report_rows_succeeds` (a run named by `report_send.run_id` is
pruned without an integrity error).

- [ ] **Step 2: Run them to see them fail** — `.venv/bin/pytest tests/store -q` → FAIL.

- [ ] **Step 3: Implement** migration 17, `reportlog.py` (short `with conn:` transactions, `now` passed in), and one
`DELETE FROM report_round WHERE started_at < :cutoff` in `retention.prune` inside its existing transaction.

- [ ] **Step 4: Run** `.venv/bin/pytest -q` → PASS.

- [ ] **Step 5: Commit** — `feat: record owner report rounds and sends`

---

### Task 3: Recipients

**Files:**
- Create: `kubedelos/reports/recipients.py`
- Test: `tests/reports/test_recipients.py`, plus `tests/reports/conftest.py` with the shared seeding helper below

**Interfaces:**
- Consumes: `addresses.plausible`, `addresses.domain_allowed` (Task 1).
- Produces:
  - `parse_owner(value: str | None) -> tuple[list[str], list[str]]` — (addresses trimmed, lowercased, deduplicated
    in first-seen order; unusable non-empty parts as written).
  - `namespace_owners(conn, run_id: int) -> dict[str, str | None]` — each namespace with a workload in the run →
    `MAX(workload.owner)` (the namespace annotation value), sorted by namespace.
  - `Recipient(address: str, kind: Literal["owner", "fallback"], namespaces: tuple[str, ...])`
  - `RecipientPlan(emails: tuple[Recipient, ...], unowned: tuple[str, ...], unusable: tuple[tuple[str, str], ...],
    outside: tuple[tuple[str, str], ...])` — `unusable`/`outside` are (namespace or setting name, value).
  - `plan(owners: Mapping[str, str | None], *, fallback: str | None, allowed_domains: Sequence[str]) -> RecipientPlan`

Rules (my calls, from the spec): a namespace whose owner values are all unusable or outside the allowed domains has
no usable owner and goes to the fallback. One email per address: a fallback address that is also an owner gets one
email with both sets of namespaces and kind `owner`; kind `fallback` only when every namespace came through the
fallback. A fallback outside the allowed domains is listed in `outside` as `("fallback_recipient", address)` and
sends nothing; then those namespaces are only in `unowned`. Emails sorted by address, namespaces by name.

Shared test helper in `tests/reports/conftest.py`:
`seed_run(repo, *, cluster="my-cluster", trigger="schedule", status="ok", images: list[SeedImage]) -> int` where
`SeedImage(ref: str, namespaces: dict[str, str | None], findings: list[tuple[vuln, severity, pkg, installed,
fixed]])` — `namespaces` maps namespace → owner annotation value; each image gets one Deployment per namespace.

- [ ] **Step 1: Write the failing tests**

```python
def test_parse_owner_trims_lowercases_dedups():
    assert parse_owner(" A@Example.com, a@example.com ,,bob") == (["a@example.com"], ["bob"])
def test_parse_owner_none(): assert parse_owner(None) == ([], [])

def test_plan_groups_by_address():
    p = plan({"web": "a@example.com", "api": "a@example.com,b@example.com", "db": None},
             fallback=None, allowed_domains=[])
    assert [(r.address, r.kind, r.namespaces) for r in p.emails] == [
        ("a@example.com", "owner", ("api", "web")), ("b@example.com", "owner", ("api",))]
    assert p.unowned == ("db",)

def test_plan_fallback_takes_unowned_and_unusable():
    p = plan({"web": "nobody", "db": None}, fallback="ops@example.com", allowed_domains=[])
    assert [(r.address, r.kind, r.namespaces) for r in p.emails] == [("ops@example.com", "fallback", ("db", "web"))]
    assert p.unusable == (("web", "nobody"),)

def test_plan_fallback_that_is_also_an_owner_gets_one_email():
    p = plan({"web": "ops@example.com", "db": None}, fallback="ops@example.com", allowed_domains=[])
    assert [(r.address, r.kind, r.namespaces) for r in p.emails] == [("ops@example.com", "owner", ("db", "web"))]

def test_plan_outside_allowed_domains_goes_to_fallback():
    p = plan({"web": "dev@gmail.example.org"}, fallback="ops@example.com", allowed_domains=["example.com"])
    assert p.outside == (("web", "dev@gmail.example.org"),)
    assert p.emails[0].address == "ops@example.com"

def test_plan_fallback_outside_domains_sends_nothing():
    p = plan({"db": None}, fallback="ops@example.org", allowed_domains=["example.com"])
    assert p.emails == () and p.unowned == ("db",) and p.outside == (("fallback_recipient", "ops@example.org"),)

def test_namespace_owners_reads_the_run(repo):  # seed_run with two images in "web" (owner a@) and one in "db" (None)
    assert namespace_owners(conn, run_id) == {"db": None, "web": "a@example.com"}
```

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** `.venv/bin/pytest tests/reports -q` → PASS.
- [ ] **Step 5: Commit** — `feat: plan owner report recipients from the owner annotation`

---

### Task 4: Report data (recipient-scoped)

**Files:**
- Modify: `kubedelos/store/accepted.py` (scoped CTE), `kubedelos/store/queries.py` (`newest_sweep_run`)
- Create: `kubedelos/reports/build.py`
- Test: `tests/store/test_accepted.py`, `tests/store/test_queries.py`, `tests/reports/test_build.py`

**Interfaces:**
- Consumes: `Recipient`, `RecipientPlan`, `namespace_owners` (Task 3); `reportlog.baseline_run` (Task 2);
  `queries.Run`, `_FIX_UNITS_SQL`, `_scored`, `_WP_CTE`, `_IS_ACCEPTED_SQL`.
- Produces:
  - `accepted.SCOPED_ACCEPTED_CTES` — `ACCEPTED_CTES` with `acc_ns` limited to `w.namespace IN (SELECT value FROM
    json_each(:nss))`; same parameters plus `:nss` (a JSON array). Build both strings from one template so they
    cannot drift. With `acc_ns` cut to the recipient's namespaces, the existing `accepted` rule gives exactly "accepted
    for every one of *their* namespaces".
  - `queries.newest_sweep_run(conn, cluster: str) -> Run | None` — newest run of `cluster` with
    `trigger = 'schedule'` and status `ok` or `partial`, any scope.
  - `build.IMAGE_CAP = 50`
  - `FixLine(pkg_name: str | None, installed_version: str | None, fixed_version: str, severity: str,
    vuln_ids: tuple[str, ...], new: bool)` — one per (image, package, installed, fixed); severity is the highest.
  - `ImageFixes(ref: str, namespaces: tuple[str, ...], score: int, critical: int, high: int,
    fixes: tuple[FixLine, ...])`
  - `NamespaceLine(namespace: str, critical: int, high: int, fixable: int, new: int)`
  - `OwnerReport(recipient: Recipient, run: Run, lines: tuple[NamespaceLine, ...], images: tuple[ImageFixes, ...],
    images_total: int, fixable: int, new: int, no_fix: int, no_fix_images: int, accepted: int, has_baseline: bool)`
  - `owner_report(conn, run: Run, recipient: Recipient, *, today: date, baseline_run_id: int | None,
    cap: int = IMAGE_CAP) -> OwnerReport`
  - `csv_rows(conn, run_id: int, namespaces: Sequence[str], *, today: date) -> Iterator[list[object]]` — the
    recipient's Critical/High units in `COLUMNS` order (Task 5 moves `COLUMNS`), namespaces cut to the recipient's,
    `accepted` judged per recipient.
  - `NamespaceSummary(namespace: str, owner: str | None, team: str | None, critical: int, high: int, fixable: int)`
  - `admin_namespaces(conn, run_id: int) -> list[NamespaceSummary]` — raw counts (acceptance never changes a count,
    as everywhere in the app).

Counting rules: a unit is (ref, vuln, package, installed), Critical/High only, in an image that runs in one of the
recipient's namespaces. `fixable`, `images_total`, `no_fix`, `no_fix_images` count units not accepted for the
recipient; `accepted` counts those left out. A unit is **new** when `baseline_run_id` is set and the same unit key is
absent from that run's units in the recipient's namespaces; with no baseline nothing is new. `NamespaceLine.new` and
`OwnerReport.new` count new fixable units. Images in risk order: `score DESC, critical DESC, high DESC, ref`, score as
`fix_by_image(scored=True)` computes it; fix lines by severity then package.

- [ ] **Step 1: Write the failing tests**

`tests/store/test_queries.py::test_newest_sweep_run_ignores_ui_running_and_failed` — runs: schedule/ok (1),
ui/ok (2), schedule/failed (3), schedule/running (4) → run 1.

`tests/store/test_accepted.py::test_scoped_acceptance_judges_only_the_given_namespaces` — image `a` in `web` and
`api`, CVE-1 accepted for `web` only: scoped to `["web"]` it is accepted, scoped to `["web", "api"]` it is not.

`tests/reports/test_build.py`:

```python
def test_owner_report_counts_only_the_recipients_namespaces(...)
    # image a in web (owner a@) with CVE-1 CRITICAL fixed 1.1, CVE-2 HIGH no fix; image b in api (owner b@) CVE-3
    r = owner_report(conn, run, Recipient("a@example.com", "owner", ("web",)), today=TODAY, baseline_run_id=None)
    assert (r.fixable, r.no_fix, r.no_fix_images, r.images_total) == (1, 1, 1, 1)
    assert [i.ref for i in r.images] == ["a"] and r.images[0].namespaces == ("web",)

def test_shared_image_lists_only_the_recipients_namespace(...)  # image a in web (a@) and api (b@)
    assert owner_report(..., Recipient("a@example.com", "owner", ("web",)), ...).images[0].namespaces == ("web",)

def test_accepted_for_my_namespaces_is_left_out_even_if_not_for_others(...)
    # CVE-1 accepted for web only; image in web (a@) and api (b@)
    assert a_report.accepted == 1 and a_report.fixable == 0
    assert b_report.accepted == 0 and b_report.fixable == 1

def test_fix_line_groups_cves_of_one_package_upgrade(...)
    # openssl 3.0.1 → 3.0.9 fixes CVE-1 (CRITICAL) and CVE-2 (HIGH)
    assert r.images[0].fixes == (FixLine("openssl", "3.0.1", "3.0.9", "CRITICAL", ("CVE-1", "CVE-2"), False),)

def test_new_against_baseline(...)  # baseline run has CVE-1 only; report run has CVE-1 and CVE-4
    assert r.new == 1 and [f.new for f in r.images[0].fixes] == [...]  # CVE-4's line only
def test_no_baseline_marks_nothing_new(...): assert r.new == 0 and not r.has_baseline

def test_images_capped_but_counted(...)  # 3 fixable images, cap=2
    assert len(r.images) == 2 and r.images_total == 3

def test_csv_rows_cut_namespaces_and_mark_acceptance(...)
def test_admin_namespaces_raw_counts(...)
```

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** (one SQL per report part, parameters `:run`, `:nss`, `:today`;
reuse `_FIX_UNITS_SQL`, `_scored`, `_WP_CTE` and `_IS_ACCEPTED_SQL`; mark `# noqa: S608` as the module does).
**Step 4: Run** `.venv/bin/pytest -q` → PASS.
- [ ] **Step 5: Commit** — `feat: build each owner's report from the newest sweep run`

---

### Task 5: Rendering the emails

**Files:**
- Create: `kubedelos/reports/csvfile.py` (moved from `web/routes/reports.py`: `COLUMNS`, `safe_cell`, `csv_line`),
  `kubedelos/reports/render.py`, `kubedelos/reports/templates/{owner.html,owner.txt,admin.html,admin.txt}`
- Modify: `kubedelos/web/routes/reports.py` (import from `csvfile`), `pyproject.toml` package-data
  (`"reports/templates/*"`)
- Test: `tests/reports/test_csvfile.py` (move the existing `safe_cell` tests here), `tests/reports/test_render.py`,
  `tests/test_packaging.py` (templates are in the wheel, if that file checks package data)

**Interfaces:**
- Consumes: `OwnerReport`, `NamespaceSummary`, `csv_rows` (Task 4); `RecipientPlan` (Task 3).
- Produces:
  - `Outcome(recipient: str, kind: str, status: str, reason: str | None, fixable: int)`
  - `AdminSummary(cluster: str, run: Run, namespaces: tuple[NamespaceSummary, ...], plan: RecipientPlan,
    outcomes: tuple[Outcome, ...], dry_run: bool)`
  - `subject(report: OwnerReport, cluster: str) -> str`
  - `owner_message(report: OwnerReport, *, cluster: str, from_address: str, ui_url: str | None,
    owner_annotation: str, csv: Iterable[list[object]]) -> EmailMessage`
  - `admin_message(summary: AdminSummary, *, to: str, from_address: str) -> EmailMessage`
  - `owner_text(...)` — same parameters as `owner_message` minus `csv` and `from_address`, returns the plain-text
    body (the UI preview shows it).

Exact copy fixed by the spec: subject `kubedelos: {N} fixable Critical/High in {cluster} ({namespaces})`, namespaces
up to 3 comma-separated, then `and {K} more`. The no-fix line: `{n} Critical/High findings have no fix yet, in {m}
images`. Accepted line: `{n} accepted risks are not listed`. Footer: cluster, `run #{number}` and its time, `You get
this because you are an owner of namespace {ns} via the annotation {owner_annotation}` (fallback: `because you are
the fallback recipient for namespaces with no owner`), and `To stop it, remove the annotation or ask your kubedelos
admin.` Attachment name `kubedelos-{cluster}-{YYYY-MM-DD}.csv` (cluster through the same `_UNSAFE_NAME` rule).
Admin subject: `kubedelos: owner report summary for {cluster}`, prefixed `[dry run] ` with the body line `Dry run:
this is what would have been sent.` when `dry_run`.

Links (when `ui_url`): per namespace `{ui_url}/findings?run_id={id}&severity=CRITICAL&severity=HIGH&has_fix=yes&namespace={ns}`
(URL-encoded); when the recipient has more than one namespace also one to the run's findings page without
`namespace`. Templates use inline styles only; the HTML environment uses `autoescape=True`. Cluster name and namespaces
pass through a one-line filter (`" ".join(s.split())`) before reaching a header.

- [ ] **Step 1: Write the failing tests**

```python
def test_subject_lists_three_namespaces_then_more(): ...  # == "kubedelos: 7 fixable Critical/High in my-cluster (api, db, web and 2 more)"
def test_owner_message_has_text_html_and_csv():
    m = owner_message(...)
    assert m["To"] == "a@example.com" and m.get_content_type() == "multipart/mixed"
    assert {p.get_content_type() for p in m.walk()} >= {"text/plain", "text/html", "text/csv"}
    assert m.get_payload()[-1].get_filename() == "kubedelos-my-cluster-2026-12-07.csv"
def test_html_escapes_package_names():  # pkg "<script>" → "&lt;script&gt;" in the HTML part
def test_csv_attachment_is_formula_safe():  # a title "=cmd" → "'=cmd"
def test_cluster_name_with_newline_stays_one_header_line():
def test_links_only_with_ui_url():
def test_footer_says_why(): ...  # owner and fallback wording
def test_admin_message_dry_run_prefix_and_no_finding_details():
```

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** `.venv/bin/pytest -q` (the existing
`tests/web/test_reports.py` CSV tests must still pass) → PASS.
- [ ] **Step 5: Commit** — `feat: render owner report emails with a csv attachment`

---

### Task 6: SMTP sender

**Files:**
- Create: `kubedelos/notify/__init__.py`, `kubedelos/notify/base.py`, `kubedelos/notify/smtp.py`
- Modify: `pyproject.toml` dev extra: `"aiosmtpd>=1.4,<2"`, `"trustme>=1.2,<2"` (run `scripts/lock-image.sh` only
  if `tests/test_packaging.py` requires it for dev deps)
- Test: `tests/notify/test_smtp.py`

**Interfaces:**
- Produces:
  - `base.Sender(Protocol)`: `send(self, message: EmailMessage) -> None`
  - `smtp.SmtpSender(host: str, port: int, security: Literal["starttls", "tls", "none"], username: str | None,
    password: SecretStr | None, timeout_s: int, *, ssl_context: ssl.SSLContext | None = None)` — a context manager;
    connects lazily on the first `send`; `__exit__` quits and ignores errors.
  - `smtp.from_settings(settings: Settings) -> SmtpSender`
  - `smtp.SmtpSecurityError(Exception)` — the server offers no STARTTLS when `starttls` is set.

Behaviour: `tls` uses `smtplib.SMTP_SSL(context=...)`; `starttls` uses `SMTP` + `ehlo` + `starttls(context=...)` +
`ehlo`, and raises `SmtpSecurityError` (before any `login`) when STARTTLS isn't offered; `none` sends plain and never
logs in. `ssl_context` defaults to `ssl.create_default_context()`. After `SMTPServerDisconnected` (or `OSError`) the
connection is dropped, the exception propagates, and the next `send` reconnects. Never put the password in an
exception or log.

- [ ] **Step 1: Write the failing tests** (aiosmtpd `Controller` on 127.0.0.1, a `trustme` CA for TLS)

`test_plain_send_delivers` (security none); `test_starttls_with_login_delivers` (server requires STARTTLS and AUTH;
client context trusts the trustme CA); `test_tls_delivers`; `test_untrusted_certificate_fails` (default context →
`ssl.SSLCertVerificationError`); `test_starttls_missing_refuses_before_login` (plain server, `starttls` set →
`SmtpSecurityError`, server saw no AUTH); `test_one_connection_for_many_sends` (3 sends → one session on the server);
`test_reconnects_after_disconnect` (fake `smtplib.SMTP` via monkeypatch: first `send_message` raises
`SMTPServerDisconnected`, the next send opens a new connection); `test_password_not_in_auth_error` (server rejects
login: `"s3cret-pass" not in str(exc)` and `repr(exc)`).

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** `.venv/bin/pytest tests/notify -q` → PASS.
- [ ] **Step 5: Commit** — `feat: send email over smtp with verified tls`

---

### Task 7: A report round

**Files:**
- Create: `kubedelos/reports/round.py`
- Test: `tests/reports/test_round.py`

**Interfaces:**
- Consumes: everything from Tasks 2–6.
- Produces:
  - `RoundResult(fire_time: str, mode: Mode, run_id: int | None, outcomes: tuple[Outcome, ...])`
  - `run_round(conn, settings: Settings, *, fire: datetime, open_sender: Callable[[], ContextManager[Sender]],
    now: Callable[[], datetime]) -> RoundResult | None` — None when `reports_mode` is `off` or that round is finished.
  - `preview(conn, settings: Settings, run: Run, *, today: date) -> list[tuple[Recipient, OwnerReport, str | None]]`
    — every planned email with its would-skip reason (`nothing fixable`, `limit`) for the UI; no writes.

Algorithm:

1. `reports_mode == "off"` → None. `round_mode` finished → None.
2. Mode: the recorded one when the round exists; else `dry-run` if `reports_mode == "dry-run"` or not
   `any_finished_round`, else `send`. `start_round(..., run_id)` with the run from `newest_sweep_run(settings.cluster_name)`.
3. No run → `finish_round`, log `owner reports: no completed sweep yet`, return a result with no outcomes.
4. `plan(namespace_owners(...), fallback=..., allowed_domains=...)`. Skip addresses in `recorded(fire)`.
5. For each email in order: build with `baseline_run(recipient)`; zero fixable and `reports_skip_empty` → record
   `skipped`/`nothing fixable`; past `reports_max_per_round` emails counted from the round's start → `skipped`/`limit`;
   `dry-run` → record `dry-run` and log `owner reports (dry run): {kind} report to {address}, {N} fixable`;
   `send` → send and record `sent`, or on any `Exception` record `failed` with `type(exc).__name__` and log the same
   class only, and go on.
6. Admin summary when `admin_recipient` is set, allowed, and not already recorded: in `send` mode it is sent; in a
   **forced** first-round dry run (`reports_mode == "send"` but recorded mode `dry-run`) it is sent with `dry_run=True`;
   in configured `dry-run` mode it is only recorded as `dry-run`. The admin email does not count toward the limit.
7. The sender is opened only when something is sent (one connection for the round). `finish_round`.

- [ ] **Step 1: Write the failing tests** (a `FakeSender` collecting messages; optional `fail_for: set[str]` that
raises `SMTPRecipientsRefused` with a message containing `"s3cret-pass"`)

```python
def test_off_does_nothing(): assert run_round(..., settings(reports_mode="off")) is None
def test_first_round_is_a_dry_run_even_in_send_mode():
    # owners a@, b@ fixable; admin ops@
    r = run_round(...)
    assert r.mode == "dry-run" and [m["To"] for m in sender.sent] == ["ops@example.com"]
    assert sender.sent[0]["Subject"].startswith("[dry run] ")
def test_second_round_sends_to_owners_then_admin(): ...  # To order: a@, b@, ops@
def test_same_round_twice_sends_nothing_more(): ...  # second call → None, sender.sent unchanged
def test_unfinished_round_resumes_without_doubles_and_keeps_its_mode():
    # start_round(fire, "dry-run") and record a@ by hand, leave unfinished; reports_mode="send"
    # → mode stays "dry-run", a@ not recorded twice
def test_failed_recipient_recorded_by_class_and_round_goes_on(caplog):
    assert statuses == {"a@example.com": "failed", "b@example.com": "sent"}
    assert error_class == "SMTPRecipientsRefused" and "s3cret-pass" not in caplog.text
def test_open_failure_marks_each_failed(): ...  # open_sender raises ConnectionRefusedError
def test_limit_skips_the_rest(): ...  # reports_max_per_round=1 → second owner skipped/limit, admin still sent
def test_nothing_fixable_is_skipped_and_becomes_the_baseline(): ...
def test_configured_dry_run_sends_nothing_and_logs_each(caplog): ...
def test_no_sweep_run_finishes_the_round(): ...
def test_outside_domain_owner_never_gets_mail(): ...
def test_preview_matches_what_a_round_sends(): ...  # same addresses and order as test_second_round_sends...
def test_round_over_real_smtp(): ...  # aiosmtpd in-process, security none, a finished dry-run round first:
    # the server gets one message per owner plus the admin, with the right To, Subject and CSV attachment,
    # and a second run_round for the same fire delivers nothing more (the spec's SMTP end-to-end test)
```

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** `.venv/bin/pytest -q` → PASS.
- [ ] **Step 5: Commit** — `feat: run weekly owner report rounds without sending twice`

---

### Task 8: The schedule in `serve`

**Files:**
- Modify: `kubedelos/scheduler.py` (`due_fire`, `ReportScheduler`), `kubedelos/cli.py` (`_serve` wiring, start-up
  checks and lines), `kubedelos/web/app.py` (`create_serve_app(..., reporter: ReportScheduler | None = None)` →
  `app.state.reporter`), `kubedelos/web/server.py` (stop `reporter` with the sweeper)
- Test: `tests/test_scheduler.py`, `tests/test_cli.py`, `tests/web/conftest.py` (a `FakeReporter`)

**Interfaces:**
- Consumes: `run_round`, `smtp.from_settings`.
- Produces:
  - `REPORT_JOB_ID = "reports"`
  - `due_fire(expr: str, timezone: str, now: datetime, grace_s: int = MISFIRE_GRACE_S) -> datetime | None` — the
    newest cron fire time in `(now - grace_s, now]`, else None.
  - `ReportScheduler(settings: Settings, on_due: Callable[[datetime], None], clock: Callable[[], datetime])` with
    `start()`, `stop()`, `next_run() -> datetime | None`. `start()` does nothing when `reports_mode == "off"`; else adds
    the cron job (same `coalesce`, `max_instances=1`, `misfire_grace_time` as the sweep) **and** a one-off job at
    start, both calling one `_tick()`: `fire = due_fire(...)`; if set, call `on_due(fire)` under a non-blocking
    `threading.Lock` (a tick while one runs is dropped). The start-up tick is the restart recovery: an unfinished or
    missed round within the grace runs then; `run_round` makes it idempotent.

`cli._serve`: when `reports_mode != "off"`, check `cron_error(settings.reports_schedule, settings.sweep_timezone,
"KUBEDELOS_REPORTS_SCHEDULE")` with the sweep's check and exit 2 with it. `on_due(fire)` opens `connect(db_path)`,
calls `run_round(conn, settings, fire=fire, open_sender=lambda: smtp.from_settings(settings), now=clock)`, closes,
and logs any exception by class (`owner reports: round failed ({Class})`). Print `next owner reports: {iso}` or
`owner reports are off`, after the sweep line.

- [ ] **Step 1: Write the failing tests**

```python
def test_due_fire_inside_grace():
    assert due_fire("0 7 * * 1", "UTC", datetime(2026, 12, 7, 7, 30, tzinfo=UTC)) == datetime(2026, 12, 7, 7, 0, tzinfo=UTC)
def test_due_fire_outside_grace_is_none():
    assert due_fire("0 7 * * 1", "UTC", datetime(2026, 12, 7, 8, 1, tzinfo=UTC)) is None
def test_due_fire_in_the_zone(): ...  # "0 7 * * 1" in Europe/Vilnius
def test_report_scheduler_off_schedules_nothing(): ...  # next_run() is None
def test_report_scheduler_start_tick_recovers_a_missed_round(): ...  # clock at 07:20 Monday → on_due(07:00) once
def test_overlapping_ticks_run_once(): ...  # on_due blocks on an Event; a second _tick returns at once
# tests/test_cli.py
def test_serve_refuses_a_bad_reports_schedule(): ...  # exit 2, "KUBEDELOS_REPORTS_SCHEDULE:"
def test_serve_prints_reports_off(): ...
```

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** `.venv/bin/pytest -q` → PASS.
- [ ] **Step 5: Commit** — `feat: schedule owner reports in kubedelos serve`

---

### Task 9: UI preview

**Files:**
- Create: `kubedelos/web/routes/owner_reports.py`, `kubedelos/web/templates/owner_reports.html`,
  `kubedelos/web/templates/owner_email.html`
- Modify: `kubedelos/web/app.py` (include the router), `kubedelos/web/templates/reports.html` (an "Owner emails"
  link)
- Test: `tests/web/test_owner_reports.py`

**Interfaces:**
- Consumes: `preview`, `owner_text`, `owner_message`, `csv_rows`, `newest_sweep_run`, `reportlog.recent_rounds`.
- Produces routes (GET only, both modes):
  - `GET /reports/owners?run_id=` — the run: `run_id` if given (checked with `get_run`), else
    `newest_sweep_run`, else the newest cluster-scope run. Lists each planned email (recipient, kind, namespaces,
    fixable, would-skip reason), unowned namespaces, unusable values and outside-domain addresses. Under `serve`
    (`app.state.reporter` set) also the mode and `recent_rounds` (time, mode, sent, dry run, skipped, failed).
  - `GET /reports/owners/email?run_id=&to=` — one email's subject and text body in a `<pre>`, and a download link.
  - `GET /reports/owners/email.eml?run_id=&to=` — the whole message (HTML and CSV included) as
    `message/rfc822` with `content-disposition: attachment`, so it opens in a mail client. The rendered HTML is
    never served inline: the UI's CSP blocks the inline styles mail needs, and an attachment avoids weakening it.
  - `to` not among the plan's addresses → 404. No send button, no POST.

- [ ] **Step 1: Write the failing tests**

`test_owner_preview_lists_emails_and_unowned`; `test_preview_shows_skip_reason`;
`test_email_page_shows_text_body`; `test_eml_download_is_an_attachment_with_csv`;
`test_unknown_recipient_is_404`; `test_serve_preview_shows_recent_rounds_and_mode`;
`test_ui_preview_works_without_a_sweep_run` (falls back to the newest cluster-scope run);
`test_preview_never_shows_the_smtp_password`; `test_reports_page_links_owner_emails`.

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** in the style of `web/routes/reports.py` (`open_db`,
`shown_context`, `render`). **Step 4: Run** `.venv/bin/pytest -q` → PASS.
- [ ] **Step 5: Commit** — `feat: preview owner report emails in the ui`

---

### Task 10: Helm chart

**Files:**
- Modify: `charts/kubedelos/values.yaml`, `values.schema.json`, `templates/configmap.yaml`,
  `templates/deployment.yaml` (password env from the Secret), `templates/_validate.tpl`, `templates/NOTES.txt`,
  `charts/kubedelos/README.md`
- Test: `tests/chart/test_chart.py`

Values (exact):

```yaml
# Weekly owner reports by email; see docs/owner-reports.md. The first round after turning them on is a dry run.
reports:
  mode: "off" # off | dry-run | send; quoted, since a bare off is a YAML boolean
  schedule: "0 7 * * 1" # in sweep.timezone
  allowedDomains: [] # empty allows any address
  uiUrl: "" # the address owners open, for links
  fallbackRecipient: ""
  adminRecipient: ""
  skipEmpty: true
  maxPerRound: 200
  smtp:
    host: ""
    port: 587
    security: starttls # starttls | tls | none (none only without a username)
    username: ""
    fromAddress: ""
    existingSecret: "" # a Secret holding the SMTP password; never a plain value here
    passwordKey: password
```

ConfigMap maps each to its `KUBEDELOS_*` variable, omitting empty strings; `allowedDomains` joined with commas.
Deployment adds `KUBEDELOS_SMTP_PASSWORD` from `secretKeyRef {name: existingSecret, key: passwordKey}` only when
`existingSecret` is set. `_validate.tpl` fails the render when `mode: send` without `smtp.host` or
`smtp.fromAddress`, when `smtp.username` is set without `existingSecret`, and when `security: none` with a username.
NOTES prints the mode and the recipients when reports are on, plus: `If networkPolicy.egress is set, allow the SMTP
host on its port.`

- [ ] **Step 1: Write the failing tests** (`KUBEDELOS_REQUIRE_HELM=1`)

`test_reports_off_by_default_sets_no_smtp_env`; `test_reports_send_renders_env_and_secret_ref` (no password value
anywhere in the rendered output); `test_bare_off_is_rejected_by_the_schema` (`--set-string` is not used; pass
`reports.mode=false` via a values file with `mode: off` → render fails); `test_send_without_host_fails`;
`test_username_without_secret_fails`; `test_none_with_username_fails`; `test_notes_mention_smtp_egress`.

- [ ] **Step 2: Run** `KUBEDELOS_REQUIRE_HELM=1 .venv/bin/pytest tests/chart -q` → FAIL. **Step 3: Implement.**
**Step 4: Run** it again → PASS.
- [ ] **Step 5: Commit** — `feat: configure owner reports from the helm chart`

---

### Task 11: Docs

**Files:**
- Create: `docs/owner-reports.md`
- Modify: `zensical.toml` (nav), `docs/README.md`, `docs/configuration.md` (every new variable),
  `docs/in-cluster.md` (a short section and the egress note), `docs/security-model.md` (emails are the one new thing
  that leaves the cluster; the password handling), `docs/ui.md` (the preview), `README.md` (one line)
- Test: `tests/test_docs_site.py` (already checks the nav)

`docs/owner-reports.md` covers: what an owner gets and why, the annotation (comma-separated addresses), fallback and
admin, allowed domains, modes and the forced first dry run, the schedule, "new since the last report", skip-empty and
the per-round limit, SMTP settings with a Secret example (`kubectl create secret generic kubedelos-smtp
--from-literal=password=...`), the preview, and what is recorded.

- [ ] **Step 1:** write the pages. **Step 2:** `.venv/bin/zensical build --strict --clean` and
`.venv/bin/pytest tests/test_docs_site.py -q` → PASS (install `requirements/docs.txt` into a scratch venv if zensical
isn't in `.venv`).
- [ ] **Step 3: Commit** — `docs: document owner reports by email`

---

### Final check

Run `.venv/bin/pytest -q`, `KUBEDELOS_REQUIRE_HELM=1 .venv/bin/pytest tests/chart -q`, `.venv/bin/ruff check . &&
.venv/bin/ruff format --check .`, `.venv/bin/pre-commit run --all-files`. Then a live check on `kind-lab` only: serve
with `reports_mode=send` against a local Mailpit or aiosmtpd, confirm the first round is a dry run (admin summary
only), force a second round, and confirm the owner emails, subjects and CSV, and that a restart sends nothing twice.
