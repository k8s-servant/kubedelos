"""Collect the container images running in a cluster, with their workloads and owners."""

import logging
from collections import Counter
from dataclasses import dataclass
from fnmatch import fnmatchcase

from kubernetes.client import V1Namespace, V1ObjectMeta
from kubernetes.client.rest import ApiException
from urllib3.exceptions import HTTPError

from kubedelos.config import Settings
from kubedelos.kube import facts as fact_builders
from kubedelos.kube import owners
from kubedelos.kube.client import KubeApi
from kubedelos.kube.rbac import RbacIndex
from kubedelos.models import (
    FactSources,
    ImageRef,
    InventoryItem,
    Workload,
    WorkloadFacts,
    is_digest,
    is_valid_ref,
)

logger = logging.getLogger(__name__)

DEFAULT_PLATFORM = "linux/amd64"
_PREFIXES = ("docker-pullable://", "docker://")


@dataclass(frozen=True)
class InventoryWarning:
    """Something the inventory could not see.

    ``coverage`` is True when images may be missing from the scan (a skipped namespace or resource). It is False when
    every image is still found and only extra detail is lost (owner info, the node platform), so that a run by a
    namespace-scoped identity without cluster-wide list rights is not marked incomplete.
    """

    text: str
    coverage: bool

    def __str__(self) -> str:
        return self.text


@dataclass(frozen=True)
class Inventory:
    """What ``collect_inventory`` found: the items (with each workload's facts), the warnings and the status of every
    fact source for the run."""

    items: list[InventoryItem]
    warnings: list[InventoryWarning]
    fact_sources: FactSources
    namespaces_selected: int  # namespaces in scope
    namespaces_listed: int  # of those, the ones whose pods could be listed


def _normalise(name: str) -> str:
    """Return ``name`` (no tag or digest) with an explicit registry host, adding ``library/`` on Docker Hub."""
    first, sep, rest = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        host, path = first.lower(), rest  # registry hosts are case-insensitive
    else:
        host, path = "docker.io", name
    if host in ("docker.io", "index.docker.io"):
        host = "docker.io"
        if "/" not in path:
            path = f"library/{path}"
    return f"{host}/{path}"


def _split(image: str) -> tuple[str, str | None, str | None]:
    """Split ``image`` into (normalised repo, tag, digest)."""
    name, _, digest = image.partition("@")
    tag = None
    head, sep, last = name.rpartition(":")
    if sep and "/" not in last:
        name, tag = head, last
    return _normalise(name), tag, digest or None


def parse_image_id(image: str, image_id: str) -> ImageRef:
    """Build an ``ImageRef`` from a container's spec image and its status ``imageID``."""
    for prefix in _PREFIXES:
        image_id = image_id.removeprefix(prefix)
    spec_repo, spec_tag, spec_digest = _split(image)
    repo, digest = "", None
    if "@sha256:" in image_id:
        repo, _, digest = _split(image_id)
        if repo != spec_repo:  # e.g. kind's "import-<date>" repo for a locally loaded image: not this image's digest
            repo, digest = "", None
    if digest and is_digest(digest):
        # An untagged spec image was pulled as :latest; record that, as the template path does, so tag patterns match.
        tag = spec_tag or (None if spec_digest else "latest")
        return ImageRef(ref=f"{repo}@{digest}", repo=repo, tag=tag, digest=digest)
    if spec_digest and is_digest(spec_digest):
        return ImageRef(ref=f"{spec_repo}@{spec_digest}", repo=spec_repo, tag=spec_tag, digest=spec_digest)
    tag = spec_tag or "latest"
    local_id = image_id if is_digest(image_id) else None  # a bare "sha256:..." is the node's local image ID
    return ImageRef(ref=f"{spec_repo}:{tag}", repo=spec_repo, tag=tag, image_id=local_id)


def parse_user_ref(image: str) -> ImageRef | None:
    """The ``ImageRef`` of an image a user typed, or None when it is not a plausible ref.

    ``parse_image_id`` falls back to ``:latest`` for a malformed digest; for a typed ref that would check another image.
    """
    ref = parse_image_id(image, "")
    if not is_valid_ref(ref.ref) or ("@" in image and ref.digest is None):
        return None
    return ref


def _status_ids(pod) -> dict[str, str]:
    status = pod.status
    if not status:
        return {}
    statuses = [*(status.container_statuses or []), *(status.init_container_statuses or [])]
    statuses += status.ephemeral_container_statuses or []
    return {s.name: s.image_id or "" for s in statuses}


def _spec_containers(spec) -> list:
    if not spec:
        return []
    return [
        *(spec.containers or []),
        *(spec.init_containers or []),
        *(getattr(spec, "ephemeral_containers", None) or []),
    ]


def _pod_owner(pod) -> tuple[str, str]:
    refs = pod.metadata.owner_references or []
    if not refs:
        return "Pod", pod.metadata.name
    ref = refs[0]
    if ref.kind == "ReplicaSet":
        rs_name = ref.name
        hash_ = (pod.metadata.labels or {}).get("pod-template-hash")
        if hash_ and rs_name.endswith(f"-{hash_}"):
            return "Deployment", rs_name.removesuffix(f"-{hash_}")
        return "Deployment", rs_name.rsplit("-", 1)[0]
    return ref.kind, ref.name


def _is_forbidden(exc: ApiException) -> bool:
    return exc.status == 403


def image_names(image: ImageRef) -> set[str]:
    """Every name an image exclusion pattern may match for ``image``, whatever spelling the pod spec used.

    ``repo``, ``repo:tag`` and ``repo@digest`` on the normalised repo, plus the short Docker Hub forms people type
    (``nginx:1.19`` and ``library/nginx:1.19`` for ``docker.io/library/nginx:1.19``).
    """
    repos = {image.repo}
    host, _, path = image.repo.partition("/")  # the repo is normalised, so the first segment is always the host
    if host == "docker.io":
        repos.add(path)
        if path.startswith("library/"):
            repos.add(path.removeprefix("library/"))
    names = set(repos)
    for repo in repos:
        if image.tag:
            names.add(f"{repo}:{image.tag}")
        if image.digest:
            names.add(f"{repo}@{image.digest}")
    return names


def is_excluded(image: ImageRef, patterns: list[str]) -> bool:
    return any(fnmatchcase(name, pattern) for name in image_names(image) for pattern in patterns)


def _with_selector(list_fn, selector: str | None, *args: str) -> list:
    """Call ``list_fn`` with ``selector``; a selector the API server cannot parse (HTTP 400) is a clear error."""
    try:
        return list_fn(*args, label_selector=selector)
    except ApiException as exc:
        if selector is not None and exc.status == 400:
            raise ValueError(f"invalid label selector {selector!r}: {exc.reason}") from None
        raise


def _list_or_warn(list_fn, resource: str, ns: str, warnings: list[InventoryWarning], selector: str | None) -> list:
    try:
        return _with_selector(list_fn, selector, ns)
    except ApiException as exc:
        if not _is_forbidden(exc):
            raise
        warnings.append(InventoryWarning(f"skipped {resource} in namespace {ns}: forbidden", coverage=True))
        return []


def _list_fact(list_fn, ns: str, may_be_absent: bool = False) -> tuple[list | None, str]:
    """List one namespace's ``list_fn`` for the attack-surface facts. Returns ``(result, outcome)``: ``ok``; ``absent``
    (HTTP 404 from a kind that ``may_be_absent``, a CRD that is not installed, so ``[]``); or ``forbidden`` or ``error``
    with a result of None. A 404 from a built-in kind is an ``error``: it says nothing about what is there. A failed
    list only makes facts unknown, so no API or transport error escapes."""
    try:
        return list_fn(ns), "ok"
    except ApiException as exc:
        if exc.status == 404 and may_be_absent:
            return [], "absent"
        return None, "forbidden" if _is_forbidden(exc) else "error"
    except HTTPError:
        return None, "error"


class _AcrossNamespaces:
    """A namespaced list method served from one call across every namespace, when that call is allowed.

    Listing namespace by namespace costs one API call per namespace and resource, which is slow on a big cluster. The
    first call lists every namespace at once (``ns=None``) and later calls answer from it. If that list fails, it falls
    back to the namespace's own list, so the outcome is what listing one by one gives: an identity with rights in some
    namespaces only gets a 403 across all of them but still lists the ones it may. A 404 (a CRD that is not installed)
    is the same answer for every namespace, so it is replayed instead of asked again.
    """

    def __init__(self, list_fn, enabled: bool) -> None:
        self._list = list_fn
        self._tried = not enabled
        self._by_namespace: dict[str, list] | None = None
        self._missing: ApiException | None = None

    def __call__(self, ns: str, **kwargs) -> list:
        if not self._tried:
            self._tried = True
            self._list_all(**kwargs)
        if self._missing is not None:
            raise ApiException(status=404, reason=self._missing.reason)
        if self._by_namespace is not None:
            return self._by_namespace.get(ns, [])
        return self._list(ns, **kwargs)

    def _list_all(self, **kwargs) -> None:
        name = getattr(self._list, "__name__", "list")
        try:
            objs = self._list(None, **kwargs)
        except ApiException as exc:
            if exc.status == 404:
                self._missing = exc
                return
            logger.debug("%s across namespaces failed (HTTP %s); listing namespace by namespace", name, exc.status)
            return
        except HTTPError as exc:
            logger.debug("%s across namespaces failed (%s); listing namespace by namespace", name, type(exc).__name__)
            return
        grouped: dict[str, list] = {}
        for obj in objs:
            meta = obj.get("metadata", {}) if isinstance(obj, dict) else obj.metadata
            ns = meta.get("namespace") if isinstance(meta, dict) else getattr(meta, "namespace", None)
            if ns:
                grouped.setdefault(ns, []).append(obj)
        self._by_namespace = grouped


class _Tally:
    """The per-namespace outcomes of one fact source, and the status and warning they add up to."""

    def __init__(self, resource: str) -> None:
        self.resource = resource
        self.outcomes: list[str] = []

    def record(self, outcome: str) -> None:
        self.outcomes.append(outcome)

    @property
    def failures(self) -> list[str]:
        return [o for o in self.outcomes if o in ("forbidden", "error")]

    @property
    def status(self) -> str:
        failed = self.failures
        if not failed:
            return "absent" if self.outcomes and set(self.outcomes) == {"absent"} else "ok"
        if "ok" in self.outcomes:
            return "partial"
        return "forbidden" if set(failed) == {"forbidden"} else "error"

    def warning(self) -> InventoryWarning | None:
        failed = self.failures
        if not failed:
            return None
        why = "forbidden" if set(failed) == {"forbidden"} else "error"
        count = len(failed)
        return InventoryWarning(
            f"attack-surface: cannot list {self.resource} in {count} namespace{'s' if count != 1 else ''} ({why}); "
            "their facts are unknown",
            coverage=False,
        )


@dataclass
class _NamespaceLists:
    """One namespace's lists for the facts; None is a list that failed or was not made."""

    services: list | None = None
    ingresses: list | None = None
    network_policies: list | None = None
    sa_automount: dict[str, bool | None] | None = None


def _select_namespaces(api: KubeApi, settings: Settings, warnings: list[InventoryWarning]) -> list[V1Namespace]:
    wanted = set(settings.namespaces)
    selector = settings.namespace_selector
    try:
        found = _with_selector(api.list_namespaces, selector)
    except ApiException as exc:
        if _is_forbidden(exc) and selector is not None:
            # The labels cannot be read, so the selector cannot be applied: never guess which namespaces it means.
            raise RuntimeError(
                "cannot list namespaces: forbidden; the namespace selector needs list rights on namespaces"
            ) from None
        if not (_is_forbidden(exc) and wanted):
            raise
        warnings.append(
            InventoryWarning(
                "cannot list namespaces: forbidden; owner info unavailable for the selected namespaces", coverage=False
            )
        )
        found = [V1Namespace(metadata=V1ObjectMeta(name=name)) for name in settings.namespaces]
    unmatched: set[str] = set()
    if selector is not None and wanted - {ns.metadata.name for ns in found}:
        # A named namespace the selector dropped is not missing: say so instead of reporting it as not found. The
        # unfiltered list needs no handling of its own: the filtered list above just succeeded with the same rights.
        unmatched = (wanted & {ns.metadata.name for ns in api.list_namespaces()}) - {ns.metadata.name for ns in found}
        for name in sorted(unmatched):
            warnings.append(
                InventoryWarning(f"namespace {name} does not match the namespace selector; not scanned", coverage=False)
            )
    for missing in sorted(wanted - unmatched - {ns.metadata.name for ns in found}):
        warnings.append(InventoryWarning(f"namespace {missing} not found", coverage=True))
    excluded = set(settings.exclude_namespaces)
    return [ns for ns in found if (not wanted or ns.metadata.name in wanted) and ns.metadata.name not in excluded]


def collect(api: KubeApi, settings: Settings) -> tuple[list[InventoryItem], list[InventoryWarning]]:
    """Return the inventory (grouped by image key and platform) and any warnings."""
    inventory = collect_inventory(api, settings)
    return inventory.items, inventory.warnings


def collect_inventory(api: KubeApi, settings: Settings) -> Inventory:
    """Return the inventory (grouped by image key and platform), any warnings, and each workload's facts."""
    warnings: list[InventoryWarning] = []
    namespaces = _select_namespaces(api, settings, warnings)

    node_platform: dict[str, str] = {}
    try:
        for node in api.list_nodes():
            info = node.status.node_info if node.status else None
            if info and info.architecture:
                # windows/<arch> nodes are kept: their images are scanned for their own platform
                node_platform[node.metadata.name] = f"{info.operating_system or 'linux'}/{info.architecture}"
    except ApiException as exc:
        warnings.append(
            InventoryWarning(f"cannot list nodes: HTTP {exc.status}; assuming a default platform", coverage=False)
        )
    common = Counter(node_platform.values()).most_common(1)
    fallback = common[0][0] if common else DEFAULT_PLATFORM

    items: dict[tuple[str, str], InventoryItem] = {}

    pull_namespaces = set(settings.pod_pull_secret_namespaces)

    # One list across every namespace instead of one per namespace (#20), unless the scope names its namespaces or picks
    # them by label: those may be a few of many, and listing all of them would fetch every other namespace's objects.
    across = not settings.namespaces and settings.namespace_selector is None and len(namespaces) > 1
    lister = {
        name: _AcrossNamespaces(getattr(api, name), across)
        for name in (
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
    }

    scanned: list[tuple[V1Namespace, list]] = []
    for ns in namespaces:
        try:
            scanned.append((ns, _with_selector(lister["list_pods"], settings.selector, ns.metadata.name)))
        except ApiException as exc:
            if not _is_forbidden(exc):
                raise
            warnings.append(InventoryWarning(f"skipped namespace {ns.metadata.name}: forbidden", coverage=True))
    scanned_names = [ns.metadata.name for ns, _ in scanned]

    attack_surface = settings.attack_surface
    tallies = {
        name: _Tally(resource)
        for name, resource in (
            ("services", "services"),
            ("ingresses", "ingresses"),
            ("httproutes", "httproutes"),
            ("network_policies", "networkpolicies"),
            ("service_accounts", "serviceaccounts"),
        )
    }
    httproutes: list[dict] | None = None
    rbac, rbac_status = RbacIndex.off(), "off"
    if attack_surface:
        # A route may point at a Service in another namespace, so every namespace's routes come first.
        routes: list[dict] = []
        route_lists = [_list_fact(lister["list_httproutes"], name, may_be_absent=True) for name in scanned_names]
        for found, outcome in route_lists:
            tallies["httproutes"].record(outcome)
            routes += found or []
        # One unread namespace could hold a route that exposes anything: unknown, not "no routes".
        httproutes = None if tallies["httproutes"].failures else routes
        rbac, rbac_status = RbacIndex.load(api, scanned_names)

    seen: set[tuple[str, str, str]] = set()  # every workload whose facts were derived
    failed: set[tuple[str, str, str]] = set()  # (namespace, kind, name) of the workloads whose facts failed
    # Image exclusions match the ref each container names, before images are deduped by digest: two tags of one digest
    # are excluded or kept container by container, whatever order the pods are listed in.
    excluded: set[tuple[str, str]] = set()  # (image key, platform) of the containers an exclusion matched

    def skip(image: ImageRef, platform: str) -> bool:
        if is_excluded(image, settings.exclude_images):
            excluded.add((image.key, platform))
            return True
        return False

    def add(
        image: ImageRef,
        platform: str,
        workload: Workload,
        pull_secrets: list[str] | None = None,
        facts: WorkloadFacts | None = None,
    ) -> None:
        item = items.setdefault((image.key, platform), InventoryItem(image=image, platform=platform))
        if workload not in item.workloads:
            item.workloads.append(workload)
        if facts is not None:
            known = item.facts.get(workload)
            item.facts[workload] = fact_builders.merge(known, facts) if known else facts
        if workload.namespace in pull_namespaces:
            for secret_name in pull_secrets or []:
                ref = (workload.namespace, secret_name)
                if ref not in item.pull_secrets:
                    item.pull_secrets.append(ref)

    for ns, pods in scanned:
        name = ns.metadata.name
        owner, team = owners.resolve(ns, settings)
        lists = _NamespaceLists()
        if attack_surface:
            lists.services = _record(tallies["services"], _list_fact(lister["list_services"], name))
            lists.ingresses = _record(tallies["ingresses"], _list_fact(lister["list_ingresses"], name))
            lists.network_policies = _record(
                tallies["network_policies"], _list_fact(lister["list_network_policies"], name)
            )
            accounts = _record(tallies["service_accounts"], _list_fact(lister["list_service_accounts"], name))
            if accounts is not None:
                lists.sa_automount = {a.metadata.name: a.automount_service_account_token for a in accounts}

        def facts_for(workload, spec, container, labels, name=name, lists=lists) -> WorkloadFacts:
            # Facts never fail a scan: whatever goes wrong deriving them, the workload gets unknown facts instead.
            service_account = getattr(spec, "service_account_name", None) or "default"
            seen.add((workload.namespace, workload.kind, workload.name))
            try:
                return WorkloadFacts(
                    pod=fact_builders.pod_security(spec, container, lists.sa_automount),
                    exposure=fact_builders.exposure(
                        labels, name, lists.services, lists.ingresses, httproutes, container
                    ),
                    network=fact_builders.network(labels, lists.network_policies),
                    rights=rbac.rights(name, service_account),
                )
            except Exception as exc:  # any failure only makes these facts unknown
                failed.add((workload.namespace, workload.kind, workload.name))
                logger.debug(
                    "attack-surface: facts for %s/%s/%s container %s failed: %s",
                    workload.namespace,
                    workload.kind,
                    workload.name,
                    workload.container,
                    type(exc).__name__,
                )
                return fact_builders.unknown(service_account)

        deployments = _list_or_warn(lister["list_deployments"], "deployments", name, warnings, settings.selector)
        statefulsets = _list_or_warn(lister["list_statefulsets"], "statefulsets", name, warnings, settings.selector)
        cronjobs = _list_or_warn(lister["list_cronjobs"], "cronjobs", name, warnings, settings.selector)

        for pod in pods:
            ids = _status_ids(pod)
            kind, workload_name = _pod_owner(pod)
            platform = (node_platform.get(pod.spec.node_name) if pod.spec else None) or fallback
            for c in _spec_containers(pod.spec):
                image = parse_image_id(c.image, ids.get(c.name, ""))
                if skip(image, platform):
                    continue
                workload = Workload(
                    namespace=name, kind=kind, name=workload_name, container=c.name, owner=owner, team=team
                )
                facts = facts_for(workload, pod.spec, c, pod.metadata.labels or {})
                add(image, platform, workload, _pull_secret_names(pod.spec), facts)

        templates = [("Deployment", d) for d in deployments if d.spec and d.spec.replicas == 0]
        templates += [("StatefulSet", s) for s in statefulsets if s.spec and s.spec.replicas == 0]
        for kind, obj in templates:
            template = obj.spec.template
            _add_template(add, skip, facts_for, name, kind, obj.metadata.name, template, owner, team, fallback)
        for cj in cronjobs:
            template = cj.spec.job_template.spec.template
            _add_template(add, skip, facts_for, name, "CronJob", cj.metadata.name, template, owner, team, fallback)

    pod_security = "ok" if not failed else "error" if failed >= seen else "partial"
    fact_sources = {"pod_security": pod_security}
    for source, tally in tallies.items():
        fact_sources[source] = tally.status if attack_surface else "off"
        if warning := tally.warning():
            warnings.append(warning)
    fact_sources["rbac"] = rbac_status
    if failed:
        warnings.append(
            InventoryWarning(
                f"attack-surface: could not derive facts for {len(failed)} workload(s); their facts are unknown",
                coverage=False,
            )
        )
    if rbac_status in ("partial", "forbidden", "error"):
        outcome = "partial" if rbac_status == "partial" else "unknown"
        warnings.append(
            InventoryWarning(
                f"attack-surface: cannot fully list roles and bindings ({rbac_status}); "
                f"service account rights are {outcome}",
                coverage=False,
            )
        )

    # An image is excluded only when no container kept it under another, unexcluded ref; one that was kept still says
    # that some of its containers were left out, so they don't vanish from the run without a word.
    if dropped := len(excluded - items.keys()):
        warnings.append(InventoryWarning(f"excluded {dropped} image(s) matching the image exclusions", coverage=False))
    if shared := len(excluded & items.keys()):
        text = f"left out the excluded containers of {shared} image(s) still scanned for containers that run them under"
        warnings.append(InventoryWarning(f"{text} another ref", coverage=False))
    return Inventory(list(items.values()), warnings, fact_sources, len(namespaces), len(scanned))


def _record(tally: _Tally, listed: tuple[list | None, str]) -> list | None:
    """Count one namespace's outcome in ``tally`` and return the list."""
    result, outcome = listed
    tally.record(outcome)
    return result


def _pull_secret_names(spec) -> list[str]:
    """The names in a pod spec's ``imagePullSecrets``; the Secrets themselves are not read here."""
    return [ref.name for ref in (spec.image_pull_secrets if spec else None) or [] if ref.name]


def _add_template(add, skip, facts_for, ns: str, kind: str, name: str, template, owner, team, platform: str) -> None:
    """Add a workload that has no pod right now (scaled to zero, or a CronJob) from its pod template, leaving out the
    containers whose image ``skip`` excludes."""
    pod_spec = template.spec
    labels = (template.metadata.labels if template.metadata else None) or {}
    pull_secrets = _pull_secret_names(pod_spec)
    for c in _spec_containers(pod_spec):
        image = parse_image_id(c.image, "")
        if skip(image, platform):
            continue
        workload = Workload(namespace=ns, kind=kind, name=name, container=c.name, owner=owner, team=team)
        add(image, platform, workload, pull_secrets, facts_for(workload, pod_spec, c, labels))
