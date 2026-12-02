import re
from pathlib import Path

import platformdirs
import pytest
from pydantic import ValidationError

from kubedelos.config import Settings, setting_sources


def test_defaults_use_platformdirs(monkeypatch):
    monkeypatch.delenv("KUBEDELOS_CACHE_DIR", raising=False)
    monkeypatch.setattr(platformdirs, "user_cache_dir", lambda *a, **k: "/patched/cache")
    assert Settings().cache_dir == Path("/patched/cache")


def test_env_overrides(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_DATA_DIR", "/x")
    assert Settings().db_path == Path("/x/kubedelos.db")


def test_parallelism_bounds():
    with pytest.raises(ValidationError):
        Settings(parallelism=0)
    with pytest.raises(ValidationError):
        Settings(parallelism=33)


def test_pkg_types_default_is_os_and_library():
    settings = Settings()
    assert settings.pkg_types == ("library", "os")
    assert settings.scan_level == "library,os"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("library,os", ("library", "os")),
        ("OS, Library", ("library", "os")),
        (["os", "os", "library"], ("library", "os")),
        ("os", ("os",)),
    ],
)
def test_pkg_types_normalised(value, expected):
    assert Settings(pkg_types=value).pkg_types == expected


@pytest.mark.parametrize("value", ["", "secrets", [], "os,,"])
def test_pkg_types_rejects_unknown_and_empty(value):
    with pytest.raises(ValidationError):
        Settings(pkg_types=value)


def test_pkg_types_from_env(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_PKG_TYPES", "os")
    assert Settings().pkg_types == ("os",)


def test_selectors_default_none_and_blank_is_none():
    assert Settings().selector is None and Settings().namespace_selector is None
    assert Settings(selector="  ", namespace_selector="").selector is None
    assert Settings(namespace_selector=" team=x ").namespace_selector == "team=x"


def test_exclude_images_from_env_json(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_EXCLUDE_IMAGES", '["a/*","b:*"]')
    assert Settings().exclude_images == ["a/*", "b:*"]


def test_scope_is_canonical():
    import json

    a = Settings(namespaces=["b", "a"], exclude_images=["y", "x"], selector="app=web")
    b = Settings(namespaces=["a", "b"], exclude_images=["x", "y"], selector="app=web")
    assert a.scope == b.scope
    assert json.loads(a.scope) == {
        "namespaces": ["a", "b"], "exclude_namespaces": [], "namespace_selector": None, "selector": "app=web",
        "exclude_images": ["x", "y"],
    }  # fmt: skip


def test_setting_sources_name_the_flag_the_environment_or_the_default():
    settings = Settings(context="c", parallelism=2, scan_timeout_s=5)
    environ = {"KUBEDELOS_PARALLELISM": "2", "kubedelos_scan_timeout_s": "5", "KUBEDELOS_CONTEXT": "x", "HOME": "/h"}
    sources = setting_sources(settings, flags={"context"}, environ=environ)
    assert set(sources) == set(Settings.model_fields)
    assert sources["context"] == "flag"  # a flag wins over the variable, as in Settings(**flags)
    assert sources["parallelism"] == "environment"
    assert (
        sources["scan_timeout_s"] == "environment"
    )  # variable names are case-insensitive, as pydantic-settings reads them
    assert sources["namespaces"] == "default"


def test_no_setting_is_named_like_a_secret():
    # The Settings page lists every field; a credential must never become one.
    # secrets_dir is only the path of a directory and pod_pull_secret_namespaces a list of namespace names, not values.
    names = [name for name in Settings.model_fields if re.search(r"token|password|secret|key|credential", name)]
    # smtp_password is the one credential, a SecretStr the Settings page shows only as "set (hidden)".
    assert names == ["secrets_dir", "pod_pull_secret_namespaces", "smtp_password"]


def test_scope_ignores_repeated_values():
    once = Settings(namespaces=["a", "b"], exclude_namespaces=["c"], exclude_images=["x"])
    twice = Settings(namespaces=["b", "a", "b"], exclude_namespaces=["c", "c"], exclude_images=["x", "x"])
    assert once.scope == twice.scope


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("Registry.Example.com/team/*", "registry.example.com/team/*"),
        ("INDEX.DOCKER.IO/library/nginx:*", "docker.io/library/nginx:*"),
        ("index.docker.io/*", "docker.io/*"),
        ("localhost:5000/App/*", "localhost:5000/App/*"),  # only the host is case-insensitive
        ("Team/App:*", "Team/App:*"),  # no host: left as written
        ("nginx:1.*", "nginx:1.*"),
    ],
)
def test_exclude_image_hosts_are_normalised_like_image_names(pattern, expected):
    assert Settings(exclude_images=[pattern]).exclude_images == [expected]


def test_sweep_timezone_must_be_a_known_zone():
    with pytest.raises(ValidationError, match="sweep_timezone"):
        Settings(sweep_timezone="Mars/Olympus")
    assert Settings(sweep_timezone="Europe/Vilnius").sweep_timezone == "Europe/Vilnius"


def test_allowed_hosts_normalised():
    assert Settings(allowed_hosts=["Example.COM", "[::1]"]).allowed_hosts == ["example.com", "::1"]


def test_allowed_hosts_from_env_json(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_ALLOWED_HOSTS", '["Example.com"]')
    assert Settings().allowed_hosts == ["example.com"]


def test_retention_days_not_negative():
    with pytest.raises(ValidationError):
        Settings(retention_days=-1)
    assert Settings(retention_days=0).retention_days == 0


def test_serve_defaults():
    settings = Settings()
    assert (settings.cluster_name, settings.sweep_schedule, settings.sweep_timezone) == (None, "0 3 * * *", "UTC")
    assert settings.sweep_enabled is True and settings.retention_days == 180
    assert settings.allowed_hosts == ["localhost", "127.0.0.1"]


def test_allowed_hosts_from_env_comma_list(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_ALLOWED_HOSTS", "Example.com, [::1]")
    assert Settings().allowed_hosts == ["example.com", "::1"]
    monkeypatch.setenv("KUBEDELOS_ALLOWED_HOSTS", "[::1],a.example.com,")
    assert Settings().allowed_hosts == ["::1", "a.example.com"]


def test_allowed_hosts_drop_a_port():
    assert Settings(allowed_hosts=["Example.com:8080", "[::1]:8080", "::1"]).allowed_hosts == [
        "example.com",
        "::1",
        "::1",
    ]


def test_serve_write_settings_default():
    settings = Settings()
    assert settings.read_only is False
    assert settings.trust_proxy_headers is False
    assert settings.identity_header == "X-Auth-Request-Email"


def test_identity_header_must_be_a_header_name():
    for bad in ("X Auth", ""):
        with pytest.raises(ValidationError):
            Settings(identity_header=bad)
    assert Settings(identity_header="Remote-User").identity_header == "Remote-User"


def test_secure_cookies_and_trivy_dir_from_env(monkeypatch):
    assert (Settings().secure_cookies, Settings().trivy_dir) == (False, None)
    monkeypatch.setenv("KUBEDELOS_SECURE_COOKIES", "true")
    monkeypatch.setenv("KUBEDELOS_TRIVY_DIR", "/opt/trivy")
    settings = Settings()
    assert settings.secure_cookies is True and settings.trivy_dir == Path("/opt/trivy")


def test_docker_configs_need_secrets_dir(tmp_path):
    assert Settings().docker_configs == [] and Settings().secrets_dir is None
    with pytest.raises(ValidationError, match="KUBEDELOS_SECRETS_DIR is required for registry credentials"):
        Settings(docker_configs=[tmp_path / "a.json"])
    settings = Settings(
        docker_configs=[tmp_path / "a.json"],
        secrets_dir=tmp_path / "s",
        data_dir=tmp_path / "d",
        cache_dir=tmp_path / "c",
    )
    assert settings.docker_configs == [tmp_path / "a.json"]


def test_docker_configs_from_env_comma_or_json(monkeypatch, tmp_path):
    monkeypatch.setenv("KUBEDELOS_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("KUBEDELOS_DOCKER_CONFIGS", "/a/one.json, /b/two.json")
    assert Settings().docker_configs == [Path("/a/one.json"), Path("/b/two.json")]
    monkeypatch.setenv("KUBEDELOS_DOCKER_CONFIGS", '["/a/one.json"]')
    assert Settings().docker_configs == [Path("/a/one.json")]


def test_pod_pull_secret_namespaces_default_env_and_secrets_dir(monkeypatch, tmp_path):
    assert Settings().pod_pull_secret_namespaces == []
    with pytest.raises(ValidationError, match="KUBEDELOS_SECRETS_DIR is required for registry credentials"):
        Settings(pod_pull_secret_namespaces=["web"])
    monkeypatch.setenv("KUBEDELOS_SECRETS_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("KUBEDELOS_POD_PULL_SECRET_NAMESPACES", "web, ops")
    monkeypatch.setenv("KUBEDELOS_DATA_DIR", str(tmp_path / "d"))
    monkeypatch.setenv("KUBEDELOS_CACHE_DIR", str(tmp_path / "c"))
    assert Settings().pod_pull_secret_namespaces == ["web", "ops"]
    monkeypatch.setenv("KUBEDELOS_POD_PULL_SECRET_NAMESPACES", '["web"]')
    assert Settings().pod_pull_secret_namespaces == ["web"]


@pytest.mark.parametrize("where", ["same_data", "inside_data", "contains_data", "inside_cache", "contains_cache"])
def test_secrets_dir_must_not_overlap_data_or_cache(tmp_path, where):
    data, cache = tmp_path / "data", tmp_path / "cache"
    secrets = {
        "same_data": data,
        "inside_data": data / "s",
        "contains_data": tmp_path,
        "inside_cache": cache / "s",
        "contains_cache": tmp_path,
    }[where]
    with pytest.raises(ValidationError, match="KUBEDELOS_SECRETS_DIR must not"):
        Settings(data_dir=data, cache_dir=cache, secrets_dir=secrets)


def test_secrets_dir_must_not_contain_docker_configs(tmp_path):
    secrets = tmp_path / "secrets"
    with pytest.raises(ValidationError, match="KUBEDELOS_SECRETS_DIR must not contain"):
        Settings(
            data_dir=tmp_path / "d", cache_dir=tmp_path / "c", secrets_dir=secrets, docker_configs=[secrets / "c.json"]
        )
    ok = Settings(
        data_dir=tmp_path / "d", cache_dir=tmp_path / "c", secrets_dir=secrets, docker_configs=[tmp_path / "c.json"]
    )
    assert ok.secrets_dir == secrets


def test_cloud_identity_defaults_to_none_and_is_read_from_the_environment(monkeypatch):
    assert Settings().cloud_provider == "none" and Settings().cloud_identity is None
    monkeypatch.setenv("KUBEDELOS_CLOUD_PROVIDER", "azure")
    monkeypatch.setenv("KUBEDELOS_CLOUD_IDENTITY", "client-id-123")
    settings = Settings()
    assert settings.cloud_provider == "azure" and settings.cloud_identity == "client-id-123"


def test_cloud_provider_must_be_a_known_one():
    with pytest.raises(ValidationError):
        Settings(cloud_provider="oracle")


def test_attack_surface_setting_defaults_on_and_reads_env(monkeypatch):
    monkeypatch.delenv("KUBEDELOS_ATTACK_SURFACE", raising=False)
    assert Settings().attack_surface is True
    monkeypatch.setenv("KUBEDELOS_ATTACK_SURFACE", "false")
    assert Settings().attack_surface is False


def test_threat_feeds_setting_defaults_on_and_reads_env(monkeypatch):
    monkeypatch.delenv("KUBEDELOS_THREAT_FEEDS", raising=False)  # tests/conftest.py turns the feeds off
    assert Settings().threat_feeds is True
    monkeypatch.setenv("KUBEDELOS_THREAT_FEEDS", "false")
    assert Settings().threat_feeds is False


def test_reports_defaults():
    s = Settings()
    assert (s.reports_mode, s.reports_schedule, s.reports_max_per_round, s.smtp_port, s.smtp_security) == (
        "off",
        "0 7 * * 1",
        200,
        587,
        "starttls",
    )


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
    with pytest.raises(ValidationError):
        Settings(ui_url="javascript:alert(1)")
    assert Settings(ui_url="https://kubedelos.example.com/").ui_url == "https://kubedelos.example.com"


def test_blank_optional_strings_are_none(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_SMTP_HOST", " ")
    monkeypatch.setenv("KUBEDELOS_SMTP_PASSWORD", "")
    monkeypatch.setenv("KUBEDELOS_UI_URL", "")
    s = Settings()
    assert s.smtp_host is None and s.smtp_password is None and s.ui_url is None


def test_smtp_username_without_password_refused_when_sending():
    with pytest.raises(ValidationError, match="KUBEDELOS_SMTP_PASSWORD"):
        Settings(
            reports_mode="send", smtp_host="smtp.example.com", smtp_from_address="r@example.com", smtp_username="mailer"
        )
    Settings(reports_mode="dry-run", smtp_username="mailer")
    Settings(reports_mode="off", smtp_username="mailer")


@pytest.mark.parametrize(
    "url", ["https://user:pw@kubedelos.example.com", "https://kubedelos.example.com/a b", "https://x.example.com/\nx"]
)
def test_ui_url_refuses_userinfo_and_whitespace(url):
    with pytest.raises(ValidationError, match="KUBEDELOS_UI_URL"):
        Settings(ui_url=url)
