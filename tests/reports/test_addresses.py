import pytest

from kubedelos.reports.addresses import domain_allowed, plausible


@pytest.mark.parametrize("a", ["dev@example.com", "a.b+c@sub.example.com", "x@localhost"])
def test_plausible(a):
    assert plausible(a)


@pytest.mark.parametrize(
    "a",
    [
        "",
        "bob",
        "a b@example.com",
        "a@b@example.com",
        "<a@example.com>",
        "a@example.com\nBcc: x@example.com",
        "a@exa_mple.com",
        "x" * 250 + "@example.com",
        "a@example..com",
        "@example.com",
        "jürgen@example.com",
        "a@exämple.com",
        "a\x01b@example.com",
        "a\x7f@example.com",
    ],
)
def test_not_plausible(a):
    assert not plausible(a)


def test_domain_allowed():
    assert domain_allowed("a@example.com", [])
    assert domain_allowed("a@example.com", ["example.com"])
    assert domain_allowed("a@mail.example.com", ["example.com"])
    assert not domain_allowed("a@badexample.com", ["example.com"])
    assert not domain_allowed("a@example.org", ["example.com"])
