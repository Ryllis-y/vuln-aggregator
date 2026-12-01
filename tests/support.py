"""Synthetic records shared by the B module tests."""

from copy import deepcopy


def affected(package="demo-package", ecosystem="PyPI", fixed="1.2.0"):
    return {
        "ecosystem": ecosystem, "package": package,
        "ranges": [{"kind": "expression", "expression": f">=1.0.0,<{fixed}"}],
        "fixed_versions": [fixed],
    }


def record(source="osv", source_id="PYSEC-2099-1", cve="CVE-2099-9001", **changes):
    result = {
        "source": source, "source_id": source_id,
        "aliases": [cve] if cve else [], "affected": [affected()],
        "cvss": [], "references": ["https://example.com/advisory"],
        "updated_at": "2099-01-01T00:00:00Z", "withdrawn_at": None,
    }
    result.update(deepcopy(changes))
    return result


def batch(records=(), source="osv", scope_key="demo", mode="incremental", day=1):
    return {
        "source": source, "scope_key": scope_key, "mode": mode,
        "through": f"2099-01-{day:02d}T00:00:00Z", "records": deepcopy(list(records)),
    }
