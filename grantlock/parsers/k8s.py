"""Kubernetes manifest parser.

Two pure stages, because references cross files (a RoleBinding in rbac.yaml
names a ServiceAccount in sa.yaml; a Deployment names a Secret elsewhere):

    load_objects(rel_path, text) -> (objects, warnings)   # one file
    build(objects)               -> (entries, warnings)   # whole repository

Secret ``data`` values are never base64-decoded and ``stringData`` values are
never kept: only key names, the Secret type and a format class are recorded.
ConfigMap ``data`` and container ``args`` / ``command`` are read for literal
secrets only (D-070, D-071); their values are never kept either.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from .. import model
from .common import LineFinder, argv_secret_literals, merge_entries, seq, split_command

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"}
RBAC_ROLE_KINDS = {"Role", "ClusterRole"}
RBAC_BINDING_KINDS = {"RoleBinding", "ClusterRoleBinding"}
FEDERATION_ANNOTATIONS = {
    "eks.amazonaws.com/role-arn": "aws",
    "iam.gke.io/gcp-service-account": "gcp",
    "azure.workload.identity/client-id": "azure",
}
SA_TOKEN_TYPE = "kubernetes.io/service-account-token"
DECLARATION_FEDERATION = {
    "aws": "static AWS keys declared although IRSA / EKS Pod Identity is available",
    "gcp": "static GCP key declared although GKE Workload Identity is available",
    "azure": "static Azure secret declared although Azure Workload Identity is available",
}


def looks_like_k8s(text: str) -> bool:
    return bool(re.search(r"^\s*apiVersion:", text, re.M) and re.search(r"^\s*kind:", text, re.M))


def load_objects(rel_path: str, text: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    if not looks_like_k8s(text):
        return [], []
    try:
        nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
        docs = list(yaml.safe_load_all(text))
    except (yaml.YAMLError, RecursionError) as exc:
        mark = getattr(exc, "problem_mark", None)
        return [], [{"file": rel_path, "message": f"unparseable Kubernetes YAML near line {mark.line + 1 if mark else '?'} (templated manifest?)"}]
    objs: list[dict[str, Any]] = []
    lines = [n.start_mark.line + 1 if n is not None else 1 for n in nodes]
    for i, doc in enumerate(docs):
        line = lines[i] if i < len(lines) else 1
        items = doc.get("items") if isinstance(doc, dict) and doc.get("kind") == "List" else [doc]
        for d in seq(items or []):
            if isinstance(d, dict) and isinstance(d.get("apiVersion"), str) and isinstance(d.get("kind"), str):
                md = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
                if not isinstance(md.get("name"), str) or not md["name"]:
                    continue
                objs.append({"doc": d, "kind": d["kind"], "name": md["name"],
                             # an empty namespace is the default one, as kubectl applies it (A-6)
                             "namespace": md["namespace"] if isinstance(md.get("namespace"), str) and md["namespace"]
                             else "default",
                             "file": rel_path, "line": line, "text": text})
    return objs, []


def _secret_identity(ns: str, secret: str, key: str | None) -> tuple[str, str, str]:
    """-> (identity_id, provider, credential name) for a Secret key (or a whole Secret)."""
    name = f"{ns}/{secret}" + (f".{key}" if key else "")
    prov = model.infer_provider(key or "", [secret]) if key else model.infer_provider(secret)
    if prov == "unknown" and key:
        prov = model.infer_provider(secret)
    return f"{prov}:k8s-secret:{name}", prov, name


# `$(VAR)` in args / command is Kubernetes' expansion of a container env var: a reference, not a literal (D-071)
_K8S_EXPANSION = re.compile(r"\$\([A-Za-z_][A-Za-z0-9_]*\)")


def _has_k8s_expansion(value: str) -> bool:
    return bool(_K8S_EXPANSION.search(value))


def _list(value: Any) -> list[Any]:
    """A list, or [] for anything else where a list belongs (the API server rejects it; A-1)."""
    return value if isinstance(value, list) else []


def _dict(value: Any) -> dict[str, Any]:
    """A mapping, or {} for anything else where a mapping belongs (A-1)."""
    return value if isinstance(value, dict) else {}


def _sa_identity(ns: str, sa: str) -> str:
    return f"kubernetes:serviceaccount:{ns}/{sa}"


def _pod_spec(kind: str, doc: dict[str, Any]) -> dict[str, Any]:
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = _dict(_dict(spec.get("jobTemplate")).get("spec"))
    tmpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
    return tmpl.get("spec") if isinstance(tmpl.get("spec"), dict) else {}


def _rule_scopes(rules: Any, prefix: str) -> list[str]:
    out = []
    for r in seq(rules or []):
        if not isinstance(r, dict):
            continue
        groups = seq(r.get("apiGroups") or [""])
        for verb in seq(r.get("verbs") or []):
            for res in seq(r.get("resources") or []):
                for g in groups:
                    rname = res if g in ("", None) else (f"{res}.{g}" if g != "*" else f"{res}.*")
                    names = seq(r.get("resourceNames") or [None]) or [None]
                    for n in names:
                        out.append(f"rbac:{prefix}:{verb}:{rname}" + (f"#{n}" if n else ""))
            for url in seq(r.get("nonResourceURLs") or []):
                out.append(f"rbac:{prefix}:{verb}:url:{url}")
    return sorted(set(out))


def build(objects: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    warnings: list[dict[str, str]] = []
    entries: list[dict[str, Any]] = []
    secrets: dict[tuple[str, str], dict[str, Any]] = {}
    sas: dict[tuple[str, str], dict[str, Any]] = {}
    roles: dict[tuple[str, str], dict[str, Any]] = {}
    configmaps: dict[tuple[str, str], dict[str, Any]] = {}
    for o in objects:
        if o["kind"] == "ConfigMap":
            configmaps[(o["namespace"], o["name"])] = o
        elif o["kind"] in ("Secret", "SealedSecret"):
            secrets[(o["namespace"], o["name"])] = o
        elif o["kind"] == "ServiceAccount":
            sas[(o["namespace"], o["name"])] = o
        elif o["kind"] == "Role":
            roles[(o["namespace"], o["name"])] = o
        elif o["kind"] == "ClusterRole":
            roles[("", o["name"])] = o

    def ev(o, needle=None, locator=""):
        lf = LineFinder(o["text"])
        line = (lf.find(needle, o["line"]) if needle else None) or o["line"]
        return [{"file": o["file"], "line": line, "locator": f"{o['kind']}/{o['name']}{('.' + locator) if locator else ''}"}]

    def base_res(o):
        return [{"kind": "namespace", "value": o["namespace"]}]

    def sa_storage(ns, sa):
        o = sas.get((ns, sa))
        ann = _dict(_dict((o or {}).get("doc", {}).get("metadata")).get("annotations"))
        for a, prov in FEDERATION_ANNOTATIONS.items():
            if isinstance(ann.get(a), str) and ann[a].strip():
                return "federated", prov, ann[a]
        return "vault_ref", None, None

    # ---- Secrets (declarations) ------------------------------------------
    for (ns, name), o in sorted(secrets.items()):
        comp = model.make_component("k8s_secret", name, o["file"], local_id=f"{o['kind']}/{ns}/{name}")
        d = o["doc"]
        stype = d.get("type") if isinstance(d.get("type"), str) else "Opaque"
        if stype == SA_TOKEN_TYPE:
            sa = _dict(_dict(d.get("metadata")).get("annotations")).get("kubernetes.io/service-account.name", name)
            fed, reason = model.federation_context("k8s_secret", "kubernetes", "vault_ref", "token")
            entries.append(model.make_entry(
                identity=f"kubernetes:sa-token:{ns}/{sa}", component=comp, provider="kubernetes", ctype="token",
                name=f"sa-token:{ns}/{sa}", storage="vault_ref", resources=base_res(o), lifespan="long_lived",
                federation_available=fed, federation_reason=reason, evidence=ev(o, "type:", "type")))
            continue
        blocks = [("data", d.get("data")), ("stringData", d.get("stringData"))]
        if o["kind"] == "SealedSecret":
            blocks = [("encryptedData", _dict(d.get("spec")).get("encryptedData"))]
        for block, values in blocks:
            if not isinstance(values, dict):
                continue
            for raw_key in sorted(values, key=str):
                key = str(raw_key)
                v = values[raw_key]
                ident, prov, cname = _secret_identity(ns, name, key)
                present = isinstance(v, (str, int, float)) and str(v).strip() != ""
                if block == "encryptedData" or not present:
                    storage, fmt = "vault_ref", None
                elif block == "data":
                    storage, fmt = "inline", {"class": "k8s_secret_data_base64", "prefix": None}  # never decoded
                elif model.is_placeholder(str(v)) or model.is_reference(str(v)):
                    storage, fmt = "vault_ref", None
                else:
                    storage, fmt = "inline", model.classify_literal(str(v))
                ctype = model.classify_type(key)
                if ctype == "unknown" and stype == "kubernetes.io/dockerconfigjson":
                    ctype = "token"
                entries.append(model.make_entry(
                    identity=ident, component=comp, provider=prov, ctype=ctype, name=cname, storage=storage, fmt=fmt,
                    resources=base_res(o), evidence=ev(o, f"{key}:", f"{block}.{key}")))

    # ---- ConfigMaps (D-070): a literal secret under a credential-named key ------
    # A ConfigMap is configuration, not a credential store: a key becomes an identity only when its value is itself
    # a literal secret (G1). Ordinary settings, placeholders and references never do, and workloads reading the
    # ConfigMap are not linked to it. The component kind is the declaration kind k8s_secret (holds credential
    # material, is not a consumer), told apart by its local id `ConfigMap/<ns>/<name>`.
    for (ns, name), o in sorted(configmaps.items()):
        data = o["doc"].get("data")
        if not isinstance(data, dict):
            continue
        comp = model.make_component("k8s_secret", name, o["file"], local_id=f"ConfigMap/{ns}/{name}")
        for raw_key in sorted(data, key=str):
            key, v = str(raw_key), data[raw_key]
            if not isinstance(v, str) or not model.literal_is_secret(key, v):
                continue
            fmt = model.classify_literal(v)
            prov = model.infer_provider(key, [name])
            if prov == "unknown":
                prov = model.FORMAT_PROVIDER.get(fmt["class"], "unknown")
            ctype = model.classify_type(key)
            if ctype == "unknown":
                ctype = model.FORMAT_TYPE.get(fmt["class"], "unknown")
            entries.append(model.make_entry(
                identity=f"{prov}:k8s-configmap:{ns}/{name}.{key}", component=comp, provider=prov, ctype=ctype,
                name=f"{ns}/{name}.{key}", storage="inline", fmt=fmt, resources=base_res(o),
                evidence=ev(o, f"{key}:", f"data.{key}")))

    # ---- ServiceAccounts (declarations) -----------------------------------
    for (ns, name), o in sorted(sas.items()):
        storage, fprov, principal = sa_storage(ns, name)
        res = base_res(o) + ([{"kind": "role", "value": principal}] if principal else [])
        entries.append(model.make_entry(
            identity=_sa_identity(ns, name), component=model.make_component("k8s_service_account", name, o["file"], local_id=f"{ns}/{name}"),
            provider="kubernetes", ctype="service_account", name=f"serviceaccount:{ns}/{name}", storage=storage,
            resources=res, lifespan="ephemeral", evidence=ev(o, "annotations:" if principal else None, "metadata")))

    # ---- RBAC bindings -> scopes on the subject identity ------------------
    bound: set[int] = set()
    for o in sorted((x for x in objects if x["kind"] in RBAC_BINDING_KINDS), key=lambda x: (x["file"], x["line"], x["name"])):
        d = o["doc"]
        ref = d.get("roleRef") if isinstance(d.get("roleRef"), dict) else {}
        rkind, rname = ref.get("kind"), ref.get("name")
        if not isinstance(rname, str):
            continue
        cluster = o["kind"] == "ClusterRoleBinding"
        prefix = "cluster" if cluster else "ns"
        role_obj = roles.get(("", rname)) if rkind == "ClusterRole" else roles.get((o["namespace"], rname))
        if role_obj is not None:
            bound.add(id(role_obj))
            scopes = _rule_scopes(role_obj["doc"].get("rules"), prefix)
            comp_obj = role_obj
        else:
            scopes = [f"role:{rname}"] + ([f"rbac:{prefix}:bound:{rname}"] if cluster else [])
            comp_obj = o
        comp = model.make_component("k8s_rbac", comp_obj["name"], comp_obj["file"], local_id=f"{comp_obj['kind']}/{comp_obj['namespace']}/{comp_obj['name']}")
        for sub in seq(d.get("subjects") or []):
            if not isinstance(sub, dict) or not isinstance(sub.get("name"), str):
                continue
            skind = sub.get("kind")
            if skind == "ServiceAccount":
                sns = sub.get("namespace") or o["namespace"]
                if not isinstance(sns, str):
                    continue  # a namespace that is not a string: the API server rejects the binding (A-1)
                ident, cname = _sa_identity(sns, sub["name"]), f"serviceaccount:{sns}/{sub['name']}"
                storage = sa_storage(sns, sub["name"])[0]
            elif skind in ("User", "Group"):
                ident, cname, storage = f"kubernetes:{skind.lower()}:{sub['name']}", f"{skind.lower()}:{sub['name']}", "federated"
            else:
                continue
            entries.append(model.make_entry(
                identity=ident, component=comp, provider="kubernetes", ctype="service_account", name=cname,
                storage=storage, scopes=scopes, scopes_known=True, scope_source="declared",
                resources=base_res(o), lifespan="ephemeral",
                evidence=ev(comp_obj, "rules:" if comp_obj is role_obj else "roleRef:", "rules" if comp_obj is role_obj else "roleRef")))

    # ---- unbound Role / ClusterRole: the role itself is the identity (D-040) ----
    for (rns, rname), ro in sorted(roles.items()):
        if id(ro) in bound:
            continue  # bound roles are tracked through their subjects (no double counting)
        cluster = ro["kind"] == "ClusterRole"
        ident = f"kubernetes:clusterrole:{rname}" if cluster else f"kubernetes:role:{rns}/{rname}"
        comp = model.make_component("k8s_rbac", rname, ro["file"], local_id=f"{ro['kind']}/{ro['namespace']}/{rname}")
        entries.append(model.make_entry(
            identity=ident, component=comp, provider="kubernetes", ctype="unknown", name=ident.split(":", 1)[1],
            storage="vault_ref", scopes=_rule_scopes(ro["doc"].get("rules"), "cluster" if cluster else "ns"),
            scopes_known=True, scope_source="declared", resources=base_res(ro), lifespan="unknown",
            evidence=ev(ro, "rules:", "rules")))

    # ---- workloads (consumers) --------------------------------------------
    for o in sorted((x for x in objects if x["kind"] in WORKLOAD_KINDS), key=lambda x: (x["file"], x["line"], x["name"])):
        ns = o["namespace"]
        comp = model.make_component("k8s_workload", o["name"], o["file"], local_id=f"{o['kind']}/{ns}/{o['name']}")
        spec = _pod_spec(o["kind"], o["doc"])
        containers = [c for c in _list(spec.get("containers")) + _list(spec.get("initContainers")) if isinstance(c, dict)]
        res = base_res(o) + [{"kind": "image", "value": c["image"]} for c in containers if isinstance(c.get("image"), str)]
        raw: list[dict[str, Any]] = []

        def use_secret(secret: str, key: str | None, locator: str, needle: str, env_name: str | None = None,
                       provider_hint: bool = False):
            if not isinstance(secret, str):
                return
            keys = [key] if key else None
            if keys is None and (ns, secret) in secrets:
                sd = secrets[(ns, secret)]["doc"]
                found: set[str] = set()
                for block in (sd.get("data"), sd.get("stringData"), _dict(sd.get("spec")).get("encryptedData")):
                    if isinstance(block, dict):
                        found |= {str(k) for k in block}
                keys = sorted(found) or None
            for k in keys or [None]:
                ident, prov, cname = _secret_identity(ns, secret, k)
                if provider_hint and prov == "unknown" and env_name and (ns, secret) not in secrets:
                    # a key file named by a credential-file env var (D-065): the Secret is not in the repository,
                    # so the env var's name is the only provider evidence (e.g. GOOGLE_APPLICATION_CREDENTIALS -> gcp)
                    prov = model.infer_provider(env_name, [o["name"]])
                    ident = f"{prov}:k8s-secret:{cname}"
                ctype = model.classify_type(k or "")
                if ctype == "unknown" and env_name:
                    ctype = model.classify_type(env_name)
                fed, reason = model.federation_context("k8s_workload", prov, "vault_ref", ctype)
                raw.append(model.make_entry(
                    identity=ident, component=comp, provider=prov, ctype=ctype, name=cname, storage="vault_ref",
                    resources=res, federation_available=fed, federation_reason=reason,
                    evidence=ev(o, needle, locator)))

        sa = spec.get("serviceAccountName") or spec.get("serviceAccount")
        if isinstance(sa, str) and sa:
            storage = sa_storage(ns, sa)[0]
            raw.append(model.make_entry(
                identity=_sa_identity(ns, sa), component=comp, provider="kubernetes", ctype="service_account",
                name=f"serviceaccount:{ns}/{sa}", storage=storage, resources=res, lifespan="ephemeral",
                evidence=ev(o, "serviceAccount", "spec.serviceAccountName")))
            if (ns, sa) not in sas:
                warnings.append({"file": o["file"], "message": f"{o['kind']}/{o['name']} uses ServiceAccount '{sa}' not defined in the repository"})
        # credential-file env vars that point into a mounted Secret volume (D-065): volume name -> (key, env name)
        secret_vols = {v["name"]: v["secret"] for v in seq(spec.get("volumes") or [])
                       if isinstance(v, dict) and isinstance(v.get("name"), str) and isinstance(v.get("secret"), dict)}
        key_files: dict[str, tuple[str, str]] = {}

        def key_file_in_secret_volume(c: dict[str, Any], path: str) -> tuple[str, str] | None:
            for m in seq(c.get("volumeMounts") or []):
                if (not isinstance(m, dict) or not isinstance(m.get("name"), str) or m["name"] not in secret_vols
                        or not isinstance(m.get("mountPath"), str)):
                    continue
                mp = m["mountPath"].rstrip("/")
                if isinstance(m.get("subPath"), str) and path == mp:
                    return m["name"], m["subPath"]
                if path.startswith(mp + "/"):
                    rel = path[len(mp) + 1:]
                    items = seq(secret_vols[m["name"]].get("items") or [])
                    for it in items:
                        if isinstance(it, dict) and it.get("path") == rel and it.get("key") is not None:
                            return m["name"], str(it["key"])
                    if "/" not in rel and not items:
                        return m["name"], rel
            return None

        for ci, c in enumerate(containers):
            for env in seq(c.get("env") or []):
                if not isinstance(env, dict) or not isinstance(env.get("name"), str):
                    continue
                en = env["name"]
                loc = f"containers[{ci}].env.{en}"
                if isinstance(env.get("value"), str):
                    v = env["value"]
                    if model.literal_is_secret(en, v):
                        fmt = model.classify_literal(v)
                        prov = model.infer_provider(en, [o["name"]])
                        if prov == "unknown":
                            prov = model.FORMAT_PROVIDER.get(fmt["class"], "unknown")
                        ctype = model.classify_type(en)
                        if ctype == "unknown":
                            ctype = model.FORMAT_TYPE.get(fmt["class"], "unknown")
                        fed, reason = model.federation_context("k8s_workload", prov, "inline", ctype)
                        raw.append(model.make_entry(
                            identity=model.identity_id(prov, en), component=comp, provider=prov, ctype=ctype, name=en,
                            storage="inline", fmt=fmt, resources=res, federation_available=fed, federation_reason=reason,
                            evidence=ev(o, f"name: {en}", loc)))
                    elif model.is_credential_name(en) and model.looks_like_key_file(v):
                        # a credential file read from a path (D-065, as compose D-024): the key lives outside the manifest
                        linked = key_file_in_secret_volume(c, v.strip())
                        if linked:
                            key_files.setdefault(linked[0], (linked[1], en))
                        else:
                            prov = model.infer_provider(en, [o["name"]])
                            ctype = model.classify_type(en)
                            fed, reason = model.federation_context("k8s_workload", prov, "env", ctype)
                            raw.append(model.make_entry(
                                identity=model.identity_id(prov, en), component=comp, provider=prov, ctype=ctype, name=en,
                                storage="env", resources=res, federation_available=fed, federation_reason=reason,
                                evidence=ev(o, f"name: {en}", loc)))
                    continue
                vf = env.get("valueFrom") if isinstance(env.get("valueFrom"), dict) else {}
                ref = vf.get("secretKeyRef") if isinstance(vf.get("secretKeyRef"), dict) else None
                if ref:
                    use_secret(ref.get("name"), str(ref.get("key")) if ref.get("key") is not None else None, loc, f"name: {en}", en)
            # args / command: literal secrets on the container's command line (D-071), scoped to the workload
            cname_c = c["name"] if isinstance(c.get("name"), str) else f"containers[{ci}]"
            for where in ("command", "args"):
                argv = split_command(c.get(where)) if isinstance(c.get(where), list) else None
                for i, flag, fmt in argv_secret_literals(argv or [], _has_k8s_expansion):
                    part = f"{where}.{flag}" if flag else f"{where}[{i}]"
                    prov = model.infer_provider(flag or "", [o["name"]])
                    if prov == "unknown":
                        prov = model.FORMAT_PROVIDER.get(fmt["class"], "unknown")
                    ctype = model.classify_type(flag or "")
                    if ctype == "unknown":
                        ctype = model.FORMAT_TYPE.get(fmt["class"], "unknown")
                    fed, reason = model.federation_context("k8s_workload", prov, "inline", ctype)
                    raw.append(model.make_entry(
                        identity=f"{prov}:{comp['id']}:containers[{ci}].{part}", component=comp, provider=prov,
                        ctype=ctype, name=f"{cname_c}.{part}", storage="inline", fmt=fmt, resources=res,
                        federation_available=fed, federation_reason=reason,
                        evidence=ev(o, f"-{flag}" if flag else f"{where}:", f"containers[{ci}].{where}[{i}]")))
            for ef in seq(c.get("envFrom") or []):
                if isinstance(ef, dict) and isinstance(ef.get("secretRef"), dict):
                    use_secret(ef["secretRef"].get("name"), None, f"containers[{ci}].envFrom", "secretRef")
        for vi, vol in enumerate(seq(spec.get("volumes") or [])):
            if isinstance(vol, dict) and isinstance(vol.get("secret"), dict):
                if isinstance(vol.get("name"), str) and vol["name"] in key_files:
                    k, en = key_files[vol["name"]]
                    use_secret(vol["secret"].get("secretName"), k, f"volumes[{vi}]", "secretName", en, provider_hint=True)
                    continue
                items = seq(vol["secret"].get("items") or [])
                keys = [str(i["key"]) for i in items if isinstance(i, dict) and i.get("key") is not None]
                for k in keys or [None]:
                    use_secret(vol["secret"].get("secretName"), k, f"volumes[{vi}]", "secretName")
        for pi, ips in enumerate(seq(spec.get("imagePullSecrets") or [])):
            if isinstance(ips, dict) and isinstance(ips.get("name"), str):
                use_secret(ips["name"], None, f"imagePullSecrets[{pi}]", "imagePullSecrets")
        entries += raw

    # ---- declaration-side G6 (D-042): static cloud keys no workload uses ---
    used = {e["identity_id"] for e in entries if e["component"]["kind"] == "k8s_workload"}
    # a Secret any key of which a workload uses is "in use": G6 stays on the workload (no double counting)
    used_secrets = {e["component"]["id"] for e in entries if e["component"]["kind"] == "k8s_secret" and e["identity_id"] in used}
    # ConfigMaps are excluded: their readers are not tracked, so "no workload uses it" is not known (D-070)
    static_unused = [e for e in entries if e["component"]["kind"] == "k8s_secret"
                     and ":k8s-configmap:" not in e["identity_id"]
                     and e["credential"]["provider"] in DECLARATION_FEDERATION
                     and e["credential"]["type"] in model.STATIC_KEY_TYPES and e["component"]["id"] not in used_secrets]
    for e in static_unused:
        e["context"] = {"federation_available": True, "reason": DECLARATION_FEDERATION[e["credential"]["provider"]]}
    for (ns, name), o in sorted(sas.items()):
        if sa_storage(ns, name)[0] == "federated":
            continue
        comp = model.make_component("k8s_service_account", name, o["file"], local_id=f"{ns}/{name}")
        for e in static_unused:
            sec_ns = next((r["value"] for r in e["resources"] if r["kind"] == "namespace"), None)
            if e["component"]["file"] != o["file"] or sec_ns != ns:
                continue  # link only a Secret declared next to the ServiceAccount
            entries.append(model.make_entry(
                identity=e["identity_id"], component=comp, provider=e["credential"]["provider"], ctype=e["credential"]["type"],
                name=e["credential"]["name"], storage="vault_ref", resources=base_res(o), lifespan="long_lived",
                federation_available=True,
                federation_reason=DECLARATION_FEDERATION[e["credential"]["provider"]] + " (ServiceAccount is not federated)",
                evidence=ev(o, None, "metadata")))
    return merge_entries(entries), warnings


def parse_k8s(rel_path: str, text: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Single-file convenience: load + build."""
    objs, w1 = load_objects(rel_path, text)
    entries, w2 = build(objs)
    return entries, w1 + w2
