"""Course project baseline for sorting remediation priorities."""

from .models import PriorityScore, Vulnerability

SOURCE_ORDER = {source: index for index, source in enumerate(("nvd", "ghsa", "osv", "cnnvd"))}


def score(vuln: Vulnerability) -> PriorityScore:
    candidates = [
        (SOURCE_ORDER[entry["source"]], -base_score, entry["vector"] or "", entry["source_id"], entry)
        for entry in vuln["cvss"]
        if entry["version"] == "3.1"
        and entry["source"] in SOURCE_ORDER
        and (base_score := entry["score"]) is not None
        and 0 <= base_score <= 10
    ]
    selected = min(candidates, key=lambda candidate: candidate[:4])[-1] if candidates else None
    base = selected["score"] if selected else None
    kev = vuln["kev"]
    total = round(8 * base + 20 * int(kev), 1) if base is not None and kev is not None else None
    return {
        "priority_score": total,
        "status": "scored" if total is not None else "needs_review",
        "cvss_version": selected["version"] if selected else None,
        "cvss_score": base,
        "cvss_source": selected["source"] if selected else None,
        "cvss_vector": selected["vector"] if selected else None,
        "kev": kev,
    }
