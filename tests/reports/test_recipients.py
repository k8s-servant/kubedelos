from kubedelos.reports.recipients import namespace_owners, parse_owner, plan
from tests.reports.conftest import SeedImage, seed_run


def _emails(p):
    return [(r.address, r.kind, r.namespaces) for r in p.emails]


def test_parse_owner_trims_lowercases_dedups():
    assert parse_owner(" A@Example.com, a@example.com ,,bob") == (["a@example.com"], ["bob"])


def test_parse_owner_none():
    assert parse_owner(None) == ([], [])


def test_plan_groups_by_address():
    p = plan(
        {"web": "a@example.com", "api": "a@example.com,b@example.com", "db": None}, fallback=None, allowed_domains=[]
    )
    assert _emails(p) == [("a@example.com", "owner", ("api", "web")), ("b@example.com", "owner", ("api",))]
    assert p.unowned == ("db",)


def test_plan_fallback_takes_unowned_and_unusable():
    p = plan({"web": "nobody", "db": None}, fallback="ops@example.com", allowed_domains=[])
    assert _emails(p) == [("ops@example.com", "fallback", ("db", "web"))]
    assert p.unusable == (("web", "nobody"),)


def test_plan_fallback_that_is_also_an_owner_gets_one_email():
    p = plan({"web": "ops@example.com", "db": None}, fallback="ops@example.com", allowed_domains=[])
    assert _emails(p) == [("ops@example.com", "owner", ("db", "web"))]


def test_plan_outside_allowed_domains_goes_to_fallback():
    p = plan({"web": "dev@gmail.example.org"}, fallback="ops@example.com", allowed_domains=["example.com"])
    assert p.outside == (("web", "dev@gmail.example.org"),)
    assert p.emails[0].address == "ops@example.com"


def test_plan_fallback_outside_domains_sends_nothing():
    p = plan({"db": None}, fallback="ops@example.org", allowed_domains=["example.com"])
    assert p.emails == () and p.unowned == ("db",) and p.outside == (("fallback_recipient", "ops@example.org"),)


def test_plan_partly_usable_owner_keeps_the_usable_address():
    p = plan({"web": "a@example.com, nobody"}, fallback="ops@example.com", allowed_domains=[])
    assert _emails(p) == [("a@example.com", "owner", ("web",))]
    assert p.unusable == (("web", "nobody"),)


def test_namespace_owners_reads_the_run(repo, conn):
    run_id = seed_run(
        repo,
        images=[
            SeedImage("reg.example.com/a:1", {"web": "a@example.com"}),
            SeedImage("reg.example.com/b:1", {"web": "a@example.com", "db": None}),
        ],
    )
    assert namespace_owners(conn, run_id) == {"db": None, "web": "a@example.com"}
