"""E-3 (D-061): the versioned schemas' `$id` is an https URI on the reserved host example.invalid.

With `"$id": "urn:grantlock:schema:<type>:1.0"`, jsonschema 4.17.3 (the version the Action vendors, pure-Python)
cannot resolve a `$ref` reached from inside `$defs` (`urljoin` does not join onto a `urn:` base) and raises
RefResolutionError (BUSINESS-PHASE2-1 §3.2). An https base joins, so 4.17.3 and 4.25.1 both resolve every
`#/$defs/...` reference inside the schema. The host is example.invalid (RFC 2606: never resolves), the same
precedent as the SARIF `informationUri`; no reference may need it, which the tests below pin down.
"""

import copy
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pytest

import grantlock
from grantlock import schemas

REPO = Path(__file__).parent / "fixtures" / "repo_basic"
DOCS = {
    schemas.DOC_INVENTORY: "inventory", schemas.DOC_LOCK: "lock", schemas.DOC_FINDINGS: "findings",
    schemas.DOC_POLICY: "policy", schemas.DOC_EVIDENCE: "evidence",
}


def _walk(node, path=()):
    yield path, node
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, path + (i,))


def _pointer(schema, ref):
    node = schema
    for part in ref[2:].split("/"):
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node


@pytest.mark.parametrize("doc,name", sorted(DOCS.items()))
def test_id_is_an_example_invalid_https_uri(doc, name):
    schema = schemas.schema_for(doc)
    assert schema["$id"] == f"https://example.invalid/grantlock/schema/{name}/1.0"
    assert urlsplit(schema["$id"]).hostname == "example.invalid"
    # the only $id is the root's, and the old urn: form is gone
    assert [p for p, n in _walk(schema) if isinstance(n, dict) and "$id" in n] == [()]
    assert "urn:" not in repr(schema)


def test_ids_are_distinct():
    assert len({schemas.schema_for(d)["$id"] for d in DOCS}) == len(DOCS)


@pytest.mark.parametrize("doc", sorted(DOCS))
def test_every_ref_is_local_and_resolves_in_the_schema(doc):
    schema = schemas.schema_for(doc)
    refs = [n["$ref"] for _, n in _walk(schema) if isinstance(n, dict) and "$ref" in n]
    assert bool(refs) == (doc != schemas.DOC_POLICY), doc   # the policy schema has no $ref
    for ref in refs:
        assert ref.startswith("#/"), ref
        # joined onto the base, a fragment stays in the same document: nothing to fetch
        assert urljoin(schema["$id"], ref) == schema["$id"] + ref
        _pointer(schema, ref)   # KeyError if the target is missing


def test_dialect_is_still_declared():
    for doc in DOCS:
        assert schemas.schema_for(doc)["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_nested_ref_is_followed():
    # entries[].component is reached via #/$defs/entry -> #/$defs/component: the nesting that failed under urn: ids
    inv = grantlock.scan(REPO)
    schemas.validate(inv, schemas.DOC_INVENTORY)
    bad = copy.deepcopy(inv)
    bad["entries"][0]["component"]["kind"] = "not-a-kind"
    errs = schemas.validation_errors(bad, schemas.DOC_INVENTORY)
    assert any(e.startswith("entries/0/component/kind:") for e in errs), errs
