import pytest
import urllib3
from fakes import (
    FakeKubeApi,
    cronjob,
    deployment,
    namespace,
    network_policy,
    node,
    pod,
    role,
    role_binding,
    service,
    service_account,
)
from kubernetes.client import V1ContainerPort, V1ObjectMeta, V1SecurityContext
from kubernetes.client.rest import ApiException

from kubedelos.config import Settings
from kubedelos.kube import facts as fact_builders
from kubedelos.kube.inventory import InventoryWarning, collect, collect_inventory, parse_image_id, parse_user_ref
from kubedelos.models import ImageRef, Workload

DIGEST = "sha256:" + "a" * 64
ID = f"docker-pullable://nginx@{DIGEST}"


def test_inventory_dedupes_by_digest():
    api = FakeKubeApi(
        namespaces=[namespace("web")],
        pods={
            "web": [
                pod("p1", "web", image_id=ID, owner=("ReplicaSet", "front-5d9"), labels={"pod-template-hash": "5d9"}),
                pod(
                    "p2",
                    "web",
                    image="nginx:1.26",
                    image_id=ID,
                    owner=("ReplicaSet", "front-5d9"),
                    labels={"pod-template-hash": "5d9"},
                ),
                pod("p3", "web", image_id=ID),
            ]
        },
    )
    items, warnings = collect(api, Settings())
    assert warnings == []
    assert len(items) == 1
    assert items[0].image.digest == DIGEST
    # p1 and p2 are the same Deployment workload; the bare pod is a second one
    assert [(w.kind, w.name) for w in items[0].workloads] == [("Deployment", "front"), ("Pod", "p3")]


def test_inventory_includes_init_ephemeral_and_templates():
    api = FakeKubeApi(
        namespaces=[namespace("ops")],
        pods={
            "ops": [pod("p", "ops", image="app:1", init=("init", "busybox:1", ""), ephemeral=("dbg", "alpine:3", ""))]
        },
        deployments={"ops": [deployment("idle", "ops", "idle:1", 0), deployment("busy", "ops", "busy:1", 2)]},
        cronjobs={"ops": [cronjob("nightly", "ops", "job:1")]},
    )
    items, _ = collect(api, Settings())
    refs = {i.image.ref: i.workloads[0] for i in items}
    assert set(refs) == {
        "docker.io/library/app:1",
        "docker.io/library/busybox:1",
        "docker.io/library/alpine:3",
        "docker.io/library/idle:1",
        "docker.io/library/job:1",
    }
    assert (refs["docker.io/library/idle:1"].kind, refs["docker.io/library/idle:1"].name) == ("Deployment", "idle")
    assert (refs["docker.io/library/job:1"].kind, refs["docker.io/library/job:1"].name) == ("CronJob", "nightly")
    assert refs["docker.io/library/alpine:3"].container == "dbg"


@pytest.mark.parametrize(
    ("image_id", "expected"),
    [
        ("", ImageRef(ref="docker.io/library/nginx:latest", repo="docker.io/library/nginx", tag="latest")),
        (
            "sha256:abc",
            ImageRef(ref="docker.io/library/nginx:latest", repo="docker.io/library/nginx", tag="latest"),
        ),
        (
            "docker-pullable://nginx@sha256:" + "c" * 64,
            ImageRef(
                ref="docker.io/library/nginx@sha256:" + "c" * 64,
                repo="docker.io/library/nginx",
                tag="latest",  # an untagged spec image is pulled as :latest
                digest="sha256:" + "c" * 64,
            ),
        ),
        ("nginx", ImageRef(ref="docker.io/library/nginx:latest", repo="docker.io/library/nginx", tag="latest")),
    ],
)
def test_inventory_imageid_variants(image_id, expected):
    assert parse_image_id("nginx", image_id) == expected


@pytest.mark.parametrize(
    ("image", "image_id", "ref", "tag"),
    [
        ("bitnami/redis", "", "docker.io/bitnami/redis:latest", "latest"),
        ("ghcr.io/x/y:1", "", "ghcr.io/x/y:1", "1"),
        ("localhost:5000/app", "", "localhost:5000/app:latest", "latest"),
        ("ghcr.io/x/y:1", "docker://ghcr.io/x/y@sha256:" + "c" * 64, "ghcr.io/x/y@sha256:" + "c" * 64, "1"),
        ("nginx@sha256:" + "c" * 64, "", "docker.io/library/nginx@sha256:" + "c" * 64, None),
        ("MyReg.Example.com/app:1", "", "myreg.example.com/app:1", "1"),
        (
            "nginx:1.19",
            "docker.io/library/nginx@sha256:" + "c" * 64,
            "docker.io/library/nginx@sha256:" + "c" * 64,
            "1.19",
        ),
        (
            "nginx:1.19",
            "docker-pullable://index.docker.io/library/nginx@sha256:" + "c" * 64,
            "docker.io/library/nginx@sha256:" + "c" * 64,
            "1.19",
        ),
    ],
)
def test_parse_image_id_registries_and_tags(image, image_id, ref, tag):
    parsed = parse_image_id(image, image_id)
    assert (parsed.ref, parsed.tag) == (ref, tag)


def test_inventory_forbidden_namespace_skipped():
    api = FakeKubeApi(
        namespaces=[namespace("ok"), namespace("secret")],
        pods={"ok": [pod("p", "ok")], "secret": [pod("q", "secret")]},
        forbidden={"secret"},
    )
    # Without attack-surface facts: the forbidden namespace would also make the cluster-wide RBAC lists partial.
    items, warnings = collect(api, Settings(attack_surface=False))
    assert [w.namespace for i in items for w in i.workloads] == ["ok"]
    assert warnings == [InventoryWarning("skipped namespace secret: forbidden", coverage=True)]


def test_inventory_namespace_list_forbidden_with_explicit_namespaces():
    api = FakeKubeApi(pods={"a": [pod("p", "a")]}, namespaces_forbidden=True)
    items, warnings = collect(api, Settings(namespaces=["a"]))
    assert len(items) == 1
    assert items[0].workloads[0].owner is None
    assert len(warnings) == 1
    assert "owner info unavailable" in warnings[0].text
    assert warnings[0].coverage is False  # every selected namespace is still scanned


def test_inventory_namespace_list_forbidden_without_selection_raises():
    from kubernetes.client.rest import ApiException

    with pytest.raises(ApiException):
        collect(FakeKubeApi(namespaces_forbidden=True), Settings())


def test_inventory_namespace_selection_and_exclusion():
    api = FakeKubeApi(
        namespaces=[namespace("a"), namespace("b"), namespace("c")],
        pods={n: [pod("p", n, image=f"{n}:1")] for n in "abc"},
    )
    items, _ = collect(api, Settings(namespaces=["a", "b"], exclude_namespaces=["b"]))
    assert [w.namespace for i in items for w in i.workloads] == ["a"]


def test_inventory_platform_from_node():
    api = FakeKubeApi(
        namespaces=[namespace("d")],
        pods={
            "d": [
                pod("on-arm", "d", image="a:1", node_name="n-arm"),
                pod("no-node", "d", image="b:1"),
            ]
        },
        nodes=[node("n-arm", "arm64"), node("n-amd1", "amd64"), node("n-amd2", "amd64")],
    )
    items, _ = collect(api, Settings())
    assert {i.image.repo: i.platform for i in items} == {
        "docker.io/library/a": "linux/arm64",  # from the pod's own node, the minority arch
        "docker.io/library/b": "linux/amd64",  # most common node arch
    }


def test_inventory_forbidden_resource_skips_only_that_resource():
    api = FakeKubeApi(
        namespaces=[namespace("d")],
        pods={"d": [pod("p", "d")]},
        deployments={"d": [deployment("idle", "d", "idle:1", 0)]},
        cronjobs={"d": [cronjob("nightly", "d", "job:1")]},
        forbidden_resources={("cronjobs", "d")},
    )
    items, warnings = collect(api, Settings())
    assert {i.image.ref for i in items} == {"docker.io/library/nginx:1.25", "docker.io/library/idle:1"}
    assert warnings == [InventoryWarning("skipped cronjobs in namespace d: forbidden", coverage=True)]


def test_inventory_missing_selected_namespace_warns():
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a")]})
    items, warnings = collect(api, Settings(namespaces=["a", "ghost"]))
    assert len(items) == 1
    assert warnings == [InventoryWarning("namespace ghost not found", coverage=True)]


def test_inventory_platform_defaults_to_amd64_without_nodes():
    api = FakeKubeApi(namespaces=[namespace("d")], pods={"d": [pod("p", "d")]})
    items, _ = collect(api, Settings())
    assert items[0].platform == "linux/amd64"


def test_inventory_job_owner_keeps_kind():
    api = FakeKubeApi(namespaces=[namespace("d")], pods={"d": [pod("p", "d", owner=("Job", "migrate-1"))]})
    items, _ = collect(api, Settings())
    assert (items[0].workloads[0].kind, items[0].workloads[0].name) == ("Job", "migrate-1")


def test_owner_from_namespace_annotation():
    api = FakeKubeApi(
        namespaces=[namespace("pay", {"kubedelos.io/owner-email": "a@x.io"}, {"kubedelos.io/team": "pay"})],
        pods={"pay": [pod("p", "pay")]},
        deployments={"pay": [deployment("idle", "pay", "idle:1", 0)]},
    )
    items, _ = collect(api, Settings())
    assert items
    for item in items:
        for w in item.workloads:
            assert (w.owner, w.team) == ("a@x.io", "pay")


@pytest.mark.parametrize("bad", ["sha256:abc", "sha256:" + "C" * 64, "sha256:" + "c" * 63, "sha256:" + "c" * 65])
def test_parse_image_id_malformed_digest_is_tag_ref(bad):
    parsed = parse_image_id("nginx", f"docker-pullable://nginx@{bad}")
    assert parsed.digest is None and parsed.ref == "docker.io/library/nginx:latest"
    spec = parse_image_id(f"nginx@{bad}", "")
    assert spec.digest is None and spec.ref == "docker.io/library/nginx:latest"


def test_parse_image_id_ignores_local_import_image_id():
    # kind and `ctr import` report a synthetic repo in imageID; its digest does not belong to the spec image
    parsed = parse_image_id("myapp:dev", "docker.io/library/import-2024-01-01@sha256:" + "c" * 64)
    assert parsed == ImageRef(ref="docker.io/library/myapp:dev", repo="docker.io/library/myapp", tag="dev")


def test_parse_image_id_other_repo_falls_back_to_spec_digest():
    spec_digest = "sha256:" + "d" * 64
    parsed = parse_image_id(f"reg.example.com/app@{spec_digest}", "docker.io/library/import-x@sha256:" + "c" * 64)
    assert parsed.ref == f"reg.example.com/app@{spec_digest}" and parsed.digest == spec_digest


def test_inventory_nodes_forbidden_is_informational():
    api = FakeKubeApi(namespaces=[namespace("d")], pods={"d": [pod("p", "d")]}, nodes_forbidden=True)
    items, warnings = collect(api, Settings())
    assert items[0].platform == "linux/amd64"
    assert [(w.text, w.coverage) for w in warnings] == [
        ("cannot list nodes: HTTP 403; assuming a default platform", False)
    ]


def test_inventory_namespace_scoped_identity_has_no_coverage_gaps():
    api = FakeKubeApi(pods={"team": [pod("p", "team")]}, namespaces_forbidden=True, nodes_forbidden=True)
    items, warnings = collect(api, Settings(namespaces=["team"]))
    assert len(items) == 1
    assert len(warnings) == 2
    assert not any(w.coverage for w in warnings)


def test_inventory_platform_uses_node_os():
    api = FakeKubeApi(
        namespaces=[namespace("d")],
        pods={"d": [pod("win", "d", image="win:1", node_name="n-win"), pod("lin", "d", image="lin:1", node_name="n1")]},
        nodes=[node("n-win", "amd64", os="windows"), node("n1", "arm64"), node("n2", "arm64", os="")],
    )
    items, warnings = collect(api, Settings())
    assert warnings == []
    assert {i.image.repo: i.platform for i in items} == {
        "docker.io/library/win": "windows/amd64",  # kept and scanned for its own platform, not skipped
        "docker.io/library/lin": "linux/arm64",
    }


def _refs(items):
    return sorted(i.image.ref for i in items)


def test_namespace_selector_filters_namespaces():
    api = FakeKubeApi(
        namespaces=[namespace("a", labels={"team": "x"}), namespace("b", labels={"team": "y"})],
        pods={"a": [pod("p", "a", image="a:1")], "b": [pod("p", "b", image="b:1")]},
    )
    items, _ = collect(api, Settings(namespace_selector="team=x"))
    assert _refs(items) == ["docker.io/library/a:1"]
    assert ("list_namespaces", "team=x") in api.selectors


def test_selector_passed_to_every_namespaced_list():
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [pod("web", "a", image="web:1", labels={"app": "web"}), pod("db", "a", image="db:1")]},
    )
    items, _ = collect(api, Settings(selector="app=web"))
    assert _refs(items) == ["docker.io/library/web:1"]
    for method in ("list_pods", "list_deployments", "list_statefulsets", "list_cronjobs"):
        assert (method, "app=web") in api.selectors


def test_namespace_selector_with_forbidden_namespace_list_fails_closed():
    api = FakeKubeApi(namespaces_forbidden=True, pods={"a": [pod("p", "a")]})
    with pytest.raises(RuntimeError, match="the namespace selector needs list rights"):
        collect(api, Settings(namespaces=["a"], namespace_selector="team=x"))


def test_named_namespace_outside_selector_warns():
    api = FakeKubeApi(
        namespaces=[namespace("a", labels={"team": "x"}), namespace("b")],
        pods={"a": [pod("p", "a", image="a:1")], "b": [pod("p", "b", image="b:1")]},
    )
    items, warnings = collect(api, Settings(namespaces=["a", "b"], namespace_selector="team=x"))
    assert _refs(items) == ["docker.io/library/a:1"]
    assert (
        InventoryWarning("namespace b does not match the namespace selector; not scanned", coverage=False) in warnings
    )


def test_invalid_selector_is_a_clear_error():
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a")]})
    with pytest.raises(ValueError, match=r"invalid label selector 'app in \('"):
        collect(api, Settings(selector="app in ("))


def test_selector_rejected_only_by_the_workload_list_is_a_clear_error():
    # The pod list accepted the selector, but listing Deployments with it answered 400.
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a")]}, bad_request={"list_deployments"})
    with pytest.raises(ValueError, match=r"invalid label selector 'app=web': Bad Request"):
        collect(api, Settings(selector="app=web"))


def test_bad_request_without_a_selector_is_not_blamed_on_one():
    from kubernetes.client.rest import ApiException

    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a")]}, bad_request={"list_pods"})
    with pytest.raises(ApiException) as raised:
        collect(api, Settings())
    assert raised.value.status == 400


@pytest.mark.parametrize("pattern", ["nginx:*", "library/nginx:*", "docker.io/library/nginx:*"])
def test_exclude_image_matches_any_docker_hub_spelling(pattern):
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [pod("short", "a", image="nginx:1.19"), pod("long", "a", image="docker.io/library/nginx:1.19")]},
    )
    items, _ = collect(api, Settings(exclude_images=[pattern]))
    assert items == []


def test_exclude_image_keeps_others_and_warns():
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [pod("pause", "a", image="registry.k8s.io/pause:3.9"), pod("web", "a", image="nginx:1.19")]},
    )
    items, warnings = collect(api, Settings(exclude_images=["registry.k8s.io/*"]))
    assert _refs(items) == ["docker.io/library/nginx:1.19"]
    assert InventoryWarning("excluded 1 image(s) matching the image exclusions", coverage=False) in warnings


def test_exclude_image_digest_only_ref():
    image = f"registry.example/team/app@{DIGEST}"
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a", image=image)]})
    # A pattern for every tag of this very repo: a ref with no tag must not match it.
    assert collect(api, Settings(exclude_images=["registry.example/team/app:*"]))[0] != []
    assert collect(api, Settings(exclude_images=["registry.example/team/*"]))[0] == []


APP_ID = f"docker-pullable://registry.example/team/app@{DIGEST}"


@pytest.mark.parametrize("stable_first", [True, False])
def test_exclude_image_matches_each_containers_own_tag_of_a_shared_digest(stable_first):
    pods = [
        pod("stable", "a", image="registry.example/team/app:stable", image_id=APP_ID),
        pod("pinned", "a", image="registry.example/team/app:1", image_id=APP_ID),
    ]
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": pods if stable_first else pods[::-1]})
    items, warnings = collect(api, Settings(exclude_images=["registry.example/team/app:stable"]))
    # The digest still runs under an unexcluded tag, so it is scanned, for that workload only, in either pod order.
    assert [(i.image.digest, i.image.tag) for i in items] == [(DIGEST, "1")]
    assert [w.name for w in items[0].workloads] == ["pinned"]
    assert warnings == [
        InventoryWarning(
            "left out the excluded containers of 1 image(s) still scanned for containers that run them under another ref",
            coverage=False,
        )
    ]


@pytest.mark.parametrize("stable_first", [True, False])
def test_exclude_image_drops_a_shared_digest_when_every_tag_matches(stable_first):
    pods = [
        pod("stable", "a", image="registry.example/team/app:stable", image_id=APP_ID),
        pod("pinned", "a", image="registry.example/team/app:1", image_id=APP_ID),
    ]
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": pods if stable_first else pods[::-1]})
    items, warnings = collect(api, Settings(exclude_images=["registry.example/team/app:*"]))
    assert items == []
    assert InventoryWarning("excluded 1 image(s) matching the image exclusions", coverage=False) in warnings


def test_excluded_template_image_is_not_kept():
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        deployments={"a": [deployment("idle", "a", "registry.k8s.io/pause:3.9", 0)]},
        cronjobs={"a": [cronjob("nightly", "a", "registry.k8s.io/pause:3.9")]},
    )
    items, warnings = collect(api, Settings(exclude_images=["registry.k8s.io/*"]))
    assert items == []
    assert InventoryWarning("excluded 1 image(s) matching the image exclusions", coverage=False) in warnings


def test_no_exclusion_no_warning():
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a")]})
    _, warnings = collect(api, Settings())
    assert not any("--exclude-image" in w.text for w in warnings)


@pytest.mark.parametrize("pattern", ["nginx:*", "nginx:latest"])
def test_exclude_image_matches_untagged_running_pod(pattern):
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a", image="nginx", image_id=ID)]})
    assert collect(api, Settings(exclude_images=[pattern]))[0] == []


def test_untagged_running_image_records_latest_like_its_template():
    assert parse_image_id("nginx", ID).tag == "latest"
    assert parse_image_id("nginx", "").tag == "latest"
    assert parse_image_id(f"nginx@{DIGEST}", ID).tag is None  # pinned by digest only: no tag was involved


@pytest.mark.parametrize("prefix", ["", "docker://"])
def test_parse_image_id_keeps_a_bare_local_image_id(prefix):
    # kind's preloaded images report only the local image ID, a hash of the image's config
    image_id = "sha256:" + "e" * 64
    parsed = parse_image_id("registry.k8s.io/etcd:3.6.6-0", prefix + image_id)
    assert parsed == ImageRef(
        ref="registry.k8s.io/etcd:3.6.6-0", repo="registry.k8s.io/etcd", tag="3.6.6-0", image_id=image_id
    )


def test_parse_image_id_drops_a_malformed_or_superseded_image_id():
    assert parse_image_id("nginx:1", "sha256:abc").image_id is None
    digest = "sha256:" + "d" * 64
    assert parse_image_id(f"nginx@{digest}", "sha256:" + "e" * 64).image_id is None  # the spec digest wins


def test_inventory_records_pull_secret_names_in_listed_namespaces(tmp_path):
    api = FakeKubeApi(
        namespaces=[namespace("web"), namespace("jobs")],
        pods={
            "web": [
                pod("p1", "web", pull_secrets=["regcred", "other"]),
                pod("p2", "web", pull_secrets=["regcred"]),
            ],
            "jobs": [pod("p3", "jobs", image="redis:7", pull_secrets=["jobcred"])],
        },
    )
    items, _ = collect(
        api,
        Settings(
            pod_pull_secret_namespaces=["web"],
            secrets_dir=tmp_path / "s",
            data_dir=tmp_path / "d",
            cache_dir=tmp_path / "c",
        ),
    )
    by_image = {item.image.repo: item for item in items}
    assert by_image["docker.io/library/nginx"].pull_secrets == [("web", "regcred"), ("web", "other")]
    assert by_image["docker.io/library/redis"].pull_secrets == []
    assert api.secret_reads == []  # collect only reads the names


def test_pull_secrets_off_by_default():
    api = FakeKubeApi(namespaces=[namespace("web")], pods={"web": [pod("p1", "web", pull_secrets=["regcred"])]})
    items, _ = collect(api, Settings())
    assert items[0].pull_secrets == []


def test_templates_carry_pull_secrets_in_listed_namespaces(tmp_path):
    api = FakeKubeApi(
        namespaces=[namespace("web")],
        deployments={"web": [deployment("idle", "web", "reg.example.com/idle:1", 0, pull_secrets=["regcred"])]},
        cronjobs={"web": [cronjob("nightly", "web", "reg.example.com/nightly:1", pull_secrets=["cron-cred"])]},
    )
    items, _ = collect(
        api,
        Settings(
            pod_pull_secret_namespaces=["web"],
            secrets_dir=tmp_path / "s",
            data_dir=tmp_path / "d",
            cache_dir=tmp_path / "c",
        ),
    )
    assert {i.image.repo: i.pull_secrets for i in items} == {
        "reg.example.com/idle": [("web", "regcred")],
        "reg.example.com/nightly": [("web", "cron-cred")],
    }


@pytest.mark.parametrize("image", ["", "-x", "a b", "reg.example.com/app@sha256:xyz", "reg.example.com/app@"])
def test_parse_user_ref_rejects_what_would_scan_another_image(image):
    assert parse_user_ref(image) is None


def test_parse_user_ref_accepts_a_tag_and_a_digest():
    digest = "sha256:" + "a" * 64
    assert parse_user_ref("registry.example.com/team/app:1").ref == "registry.example.com/team/app:1"
    assert parse_user_ref(f"registry.example.com/team/app@{digest}").digest == digest


# --- attack-surface facts ---

NEW_CALLS = {
    "list_services",
    "list_ingresses",
    "list_httproutes",
    "list_network_policies",
    "list_service_accounts",
    "list_roles",
    "list_role_bindings",
    "list_cluster_roles",
    "list_cluster_role_bindings",
}


def _facts_of(inv, ns, kind, name, container="app"):
    (fact,) = [
        f
        for item in inv.items
        for w, f in item.facts.items()
        if (w.namespace, w.kind, w.name, w.container) == (ns, kind, name, container)
    ]
    return fact


def _web_pod(name="p1", ns="web", labels=None, **kw):
    return pod(name, ns, owner=("ReplicaSet", "front-5d9"), labels={"pod-template-hash": "5d9", **(labels or {})}, **kw)


def test_facts_attached_per_workload():
    api = FakeKubeApi(
        namespaces=[namespace("web")],
        pods={"web": [_web_pod(labels={"app": "front"})]},
        services={"web": [service("front", "web", {"app": "front"}, type="NodePort")]},
        network_policies={
            "web": [network_policy("deny", "web", match_labels={"app": "front"}, policy_types=["Ingress"])]
        },
        service_accounts={"web": [service_account("default", "web")]},
        roles={"web": [role("mk", "web", [([""], ["pods"], ["create"], None)])]},
        role_bindings={"web": [role_binding("b", "web", "Role", "mk", [("ServiceAccount", "default", "web")])]},
    )
    inv = collect_inventory(api, Settings())
    facts = _facts_of(inv, "web", "Deployment", "front")
    assert facts.exposure.level == "external"
    assert facts.network.ingress_isolated is True
    assert facts.rights.creates_workloads
    assert inv.fact_sources == {
        "pod_security": "ok",
        "services": "ok",
        "ingresses": "ok",
        "httproutes": "ok",
        "network_policies": "ok",
        "service_accounts": "ok",
        "rbac": "ok",
    }
    assert inv.warnings == []


def test_same_image_two_namespaces_keeps_separate_facts():
    api = FakeKubeApi(
        namespaces=[namespace("a"), namespace("b")],
        pods={
            "a": [_web_pod("p", "a", labels={"app": "x"}, image_id=ID)],
            "b": [_web_pod("p", "b", labels={"app": "x"}, image_id=ID)],
        },
        services={"a": [service("x", "a", {"app": "x"}, type="LoadBalancer")], "b": []},
    )
    inv = collect_inventory(api, Settings())
    assert len(inv.items) == 1
    assert _facts_of(inv, "a", "Deployment", "front").exposure.level == "external"
    assert _facts_of(inv, "b", "Deployment", "front").exposure.level == "none"


def test_template_workloads_use_template_labels():
    cj = cronjob("job", "ops", "busybox:1")
    cj.spec.job_template.spec.template.metadata = V1ObjectMeta(labels={"app": "job"})
    api = FakeKubeApi(
        namespaces=[namespace("ops")],
        cronjobs={"ops": [cj]},
        services={"ops": [service("job", "ops", {"app": "job"})]},
    )
    inv = collect_inventory(api, Settings())
    assert _facts_of(inv, "ops", "CronJob", "job").exposure.level == "cluster"


def test_template_without_labels_defaults_to_empty():
    api = FakeKubeApi(namespaces=[namespace("ops")], deployments={"ops": [deployment("d", "ops", "nginx:1", 0)]})
    assert _facts_of(collect_inventory(api, Settings()), "ops", "Deployment", "d").exposure.level == "none"


def test_rollout_pods_merge_to_the_riskier_facts():
    safe, risky = _web_pod("p1"), _web_pod("p2")
    risky.spec.containers[0].security_context = V1SecurityContext(privileged=True)
    api = FakeKubeApi(namespaces=[namespace("web")], pods={"web": [safe, risky]})
    inv = collect_inventory(api, Settings())
    assert _facts_of(inv, "web", "Deployment", "front").pod.privileged is True


def test_switch_off_makes_no_new_calls():
    api = FakeKubeApi(namespaces=[namespace("web")], pods={"web": [_web_pod()]})
    inv = collect_inventory(api, Settings(attack_surface=False))
    assert not NEW_CALLS & set(api.calls)
    assert inv.fact_sources == {
        "pod_security": "ok",
        "services": "off",
        "ingresses": "off",
        "httproutes": "off",
        "network_policies": "off",
        "service_accounts": "off",
        "rbac": "off",
    }
    assert inv.warnings == []
    facts = _facts_of(inv, "web", "Deployment", "front")
    assert facts.exposure.level == "unknown" and facts.rights.status == "off"


def test_forbidden_policies_in_some_namespaces_is_partial_with_one_warning():
    api = FakeKubeApi(
        namespaces=[namespace("a"), namespace("b"), namespace("c")],
        pods={ns: [_web_pod("p", ns)] for ns in "abc"},
        forbidden_resources={("networkpolicies", "a"), ("networkpolicies", "b")},
    )
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["network_policies"] == "partial"
    assert [w.text for w in inv.warnings] == [
        "attack-surface: cannot list networkpolicies in 2 namespaces (forbidden); their facts are unknown"
    ]
    assert inv.warnings[0].coverage is False
    assert _facts_of(inv, "a", "Deployment", "front").network.ingress_isolated is None
    assert _facts_of(inv, "c", "Deployment", "front").network.ingress_isolated is False


def test_all_forbidden_singular_warning_and_status():
    api = FakeKubeApi(
        namespaces=[namespace("a")], pods={"a": [_web_pod("p", "a")]}, forbidden_resources={("services", "a")}
    )
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["services"] == "forbidden"
    assert [w.text for w in inv.warnings] == [
        "attack-surface: cannot list services in 1 namespace (forbidden); their facts are unknown"
    ]
    assert _facts_of(inv, "a", "Deployment", "front").exposure.level == "unknown"


def test_httproute_crd_absent_is_absent_without_warning():
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [_web_pod("p", "a", labels={"app": "x"})]},
        services={"a": [service("x", "a", {"app": "x"})]},
        missing={"list_httproutes"},
    )
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["httproutes"] == "absent"
    assert inv.warnings == []
    assert _facts_of(inv, "a", "Deployment", "front").exposure.level == "cluster"  # routes [], not unknown


@pytest.mark.parametrize(
    ("method", "source", "resource"),
    [
        ("list_services", "services", "services"),
        ("list_ingresses", "ingresses", "ingresses"),
        ("list_network_policies", "network_policies", "networkpolicies"),
        ("list_service_accounts", "service_accounts", "serviceaccounts"),
    ],
)
def test_not_found_on_a_core_list_is_an_error_not_absent(method, source, resource):
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [_web_pod("p", "a", labels={"app": "x"})]},
        services={"a": [service("x", "a", {"app": "x"})]},
        missing={method},
    )
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources[source] == "error"
    assert [w.text for w in inv.warnings] == [
        f"attack-surface: cannot list {resource} in 1 namespace (error); their facts are unknown"
    ]
    facts = _facts_of(inv, "a", "Deployment", "front")
    if source == "services":
        assert facts.exposure.level == "unknown"
    if source == "network_policies":
        assert facts.network.ingress_isolated is None
    if source == "service_accounts":
        assert facts.pod.automount_token is None


def test_host_port_without_a_service_is_external():
    p = _web_pod("p", "a")
    p.spec.containers[0].ports = [V1ContainerPort(container_port=80, host_port=8080)]
    inv = collect_inventory(api := FakeKubeApi(namespaces=[namespace("a")], pods={"a": [p]}), Settings())
    assert api.calls  # the run went through
    exposure = _facts_of(inv, "a", "Deployment", "front").exposure
    assert (exposure.level, exposure.host_ports) == ("external", (8080,))


def test_pod_security_source_is_error_when_every_workload_failed(monkeypatch):
    def broken(*_args):
        raise KeyError("boom")

    monkeypatch.setattr(fact_builders, "network", broken)
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [_web_pod("p", "a")]})
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["pod_security"] == "error"


def test_a_failing_fact_builder_never_fails_the_scan(monkeypatch, caplog):
    real = fact_builders.network

    def flaky(labels, policies):
        if labels.get("app") == "bad":
            raise KeyError("boom")
        return real(labels, policies)

    monkeypatch.setattr(fact_builders, "network", flaky)
    bad = [pod(f"b{i}", "a", owner=("ReplicaSet", "bad-5d9"), labels={"app": "bad", "pod-template-hash": "5d9"})
           for i in range(2)]  # fmt: skip
    cj = cronjob("job", "a", "busybox:1")
    cj.spec.job_template.spec.template.metadata = V1ObjectMeta(labels={"app": "bad"})
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [_web_pod("p", "a", labels={"app": "good"}), *bad]},
        cronjobs={"a": [cj]},
    )
    with caplog.at_level("DEBUG", logger="kubedelos.kube.inventory"):
        inv = collect_inventory(api, Settings())
    assert [(w.text, w.coverage) for w in inv.warnings] == [
        ("attack-surface: could not derive facts for 2 workload(s); their facts are unknown", False)
    ]
    assert "a/Deployment/bad" in caplog.text and "KeyError" in caplog.text
    assert inv.fact_sources["pod_security"] == "partial"
    good = _facts_of(inv, "a", "Deployment", "front")
    assert good.network.ingress_isolated is False and good.rights.status == "ok"
    for kind, name in (("Deployment", "bad"), ("CronJob", "job")):
        f = _facts_of(inv, "a", kind, name)
        assert f.exposure.level == "unknown"
        assert (f.network.ingress_isolated, f.network.egress_isolated) == (None, None)
        assert f.rights.status == "unknown"
        assert (f.pod.runs_as_root, f.pod.automount_token) == (None, None)
        assert f.pod.privileged and f.pod.allow_privilege_escalation and not f.pod.read_only_root_fs
        assert f.pod.host_network and f.pod.host_pid and f.pod.host_ipc


def test_forbidden_httproutes_keep_exposure_unknown_and_warn():
    api = FakeKubeApi(
        namespaces=[namespace("a"), namespace("b")],
        pods={"a": [_web_pod("p", "a", labels={"app": "x"})]},
        services={"a": [service("x", "a", {"app": "x"})]},
        forbidden_resources={("httproutes", "b")},
    )
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["httproutes"] == "partial"
    assert [w.text for w in inv.warnings] == [
        "attack-surface: cannot list httproutes in 1 namespace (forbidden); their facts are unknown"
    ]
    assert _facts_of(inv, "a", "Deployment", "front").exposure.level == "unknown"


def test_transport_error_on_a_list_is_an_error_not_a_crash():
    class Flaky(FakeKubeApi):
        def list_ingresses(self, ns):
            raise urllib3.exceptions.ProtocolError("reset")

    api = Flaky(namespaces=[namespace("a")], pods={"a": [_web_pod("p", "a")]})
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["ingresses"] == "error"
    assert "(error)" in inv.warnings[0].text


def test_partial_rbac_warns_once():
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [_web_pod("p", "a")]},
        forbidden_resources={("roles", "*")},
    )
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["rbac"] == "partial"
    assert [w.text for w in inv.warnings] == [
        "attack-surface: cannot fully list roles and bindings (partial); service account rights are partial"
    ]


def test_forbidden_rbac_warns_unknown():
    api = FakeKubeApi(
        namespaces=[namespace("a")],
        pods={"a": [_web_pod("p", "a")]},
        forbidden_resources={("roles", "*"), ("roles", "a"), ("rolebindings", "*"), ("rolebindings", "a"),
                             ("clusterroles", "*"), ("clusterrolebindings", "*")},
    )  # fmt: skip
    inv = collect_inventory(api, Settings())
    assert inv.fact_sources["rbac"] == "forbidden"
    assert inv.warnings[0].text.endswith("(forbidden); service account rights are unknown")


def test_collect_still_returns_two_values():
    api = FakeKubeApi(namespaces=[namespace("web")], pods={"web": [_web_pod()]})
    items, warnings = collect(api, Settings())
    assert len(items) == 1 and warnings == []
    assert isinstance(next(iter(items[0].facts)), Workload)


# Listing across namespaces (#20): one cluster-wide call per resource when no namespaces are named.

NAMESPACED = (
    "list_pods",
    "list_deployments",
    "list_statefulsets",
    "list_cronjobs",
    "list_services",
    "list_ingresses",
    "list_network_policies",
    "list_service_accounts",
    "list_httproutes",
)


def _three_namespaces(**kw) -> FakeKubeApi:
    return FakeKubeApi(
        namespaces=[namespace("a"), namespace("b"), namespace("c")],
        pods={"a": [pod("p", "a")], "b": [pod("q", "b", image="redis:7")], "c": [pod("r", "c", image="busybox:1")]},
        cronjobs={"b": [cronjob("nightly", "b", "alpine:3")]},
        **kw,
    )


def _workloads(items) -> list[tuple[str, str]]:
    return sorted((w.namespace, w.name) for i in items for w in i.workloads)


def test_lists_each_resource_once_across_namespaces():
    api = _three_namespaces()
    items, warnings = collect(api, Settings())
    assert _workloads(items) == [("a", "p"), ("b", "nightly"), ("b", "q"), ("c", "r")]
    assert warnings == []
    for method in NAMESPACED:
        assert [ns for m, ns in api.namespaces_asked if m == method] == [None], method


def test_across_namespaces_keeps_only_the_selected_namespaces():
    api = _three_namespaces()
    items, _ = collect(api, Settings(exclude_namespaces=["c"]))
    assert _workloads(items) == [("a", "p"), ("b", "nightly"), ("b", "q")]
    assert [ns for m, ns in api.namespaces_asked if m == "list_pods"] == [None]


def test_across_namespaces_passes_the_label_selector():
    api = FakeKubeApi(
        namespaces=[namespace("a"), namespace("b")],
        pods={"a": [pod("p", "a", labels={"app": "web"})], "b": [pod("q", "b", labels={"app": "db"})]},
    )
    items, _ = collect(api, Settings(selector="app=web"))
    assert _workloads(items) == [("a", "p")]
    assert ("list_pods", "app=web") in api.selectors
    assert [ns for m, ns in api.namespaces_asked if m == "list_pods"] == [None]


@pytest.mark.parametrize(
    "kw",
    [
        {"namespaces": ["a", "b"]},  # named namespaces: list just those
        {"namespace_selector": "team=x"},  # a selector may pick a few of many: listing all would fetch the rest
    ],
)
def test_named_or_selected_namespaces_are_listed_one_by_one(kw):
    api = FakeKubeApi(
        namespaces=[namespace("a", labels={"team": "x"}), namespace("b", labels={"team": "x"}), namespace("c")],
        pods={"a": [pod("p", "a")], "b": [pod("q", "b")], "c": [pod("r", "c")]},
    )
    items, _ = collect(api, Settings(**kw))
    assert _workloads(items) == [("a", "p"), ("b", "q")]
    assert sorted(ns for m, ns in api.namespaces_asked if m == "list_pods") == ["a", "b"]


def test_a_single_namespace_is_listed_on_its_own():
    api = FakeKubeApi(namespaces=[namespace("a")], pods={"a": [pod("p", "a")]})
    collect(api, Settings())
    assert [ns for m, ns in api.namespaces_asked if m == "list_pods"] == ["a"]


def test_forbidden_across_namespaces_falls_back_namespace_by_namespace():
    api = _three_namespaces(forbidden={"c"})
    items, warnings = collect(api, Settings(attack_surface=False))
    assert _workloads(items) == [("a", "p"), ("b", "nightly"), ("b", "q")]
    assert warnings == [InventoryWarning("skipped namespace c: forbidden", coverage=True)]
    assert [ns for m, ns in api.namespaces_asked if m == "list_pods"] == [None, "a", "b", "c"]


def test_forbidden_fact_list_across_namespaces_falls_back():
    api = _three_namespaces(
        services={"a": [service("web", "a", {"app": "web"})]}, forbidden_resources={("services", "*")}
    )
    inventory = collect_inventory(api, Settings())
    # Rights in each namespace, but not across all of them: listed one by one, so nothing is lost.
    assert [ns for m, ns in api.namespaces_asked if m == "list_services"] == [None, "a", "b", "c"]
    assert inventory.fact_sources["services"] == "ok"


@pytest.mark.parametrize(
    "error", [ApiException(status=500, reason="boom"), urllib3.exceptions.ProtocolError("connection reset")]
)
def test_failed_list_across_namespaces_falls_back(error):
    api = _three_namespaces()
    calls = {"n": 0}
    original = api.list_pods

    def flaky(ns, label_selector=None):
        calls["n"] += 1
        if ns is None:
            raise error
        return original(ns, label_selector)

    api.list_pods = flaky
    items, _ = collect(api, Settings(attack_surface=False))
    assert _workloads(items) == [("a", "p"), ("b", "nightly"), ("b", "q"), ("c", "r")]
    assert calls["n"] == 4


def test_missing_crd_across_namespaces_is_asked_once():
    api = _three_namespaces(missing={"list_httproutes"})
    inventory = collect_inventory(api, Settings())
    assert api.calls.count("list_httproutes") == 1
    assert inventory.fact_sources["httproutes"] == "absent"
