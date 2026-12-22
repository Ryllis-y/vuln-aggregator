"""Priority scoring for aggregated vulnerabilities (member C).

The contract fixes the ranking rule: ``8 × selected CVSS base score + 20 × KEV``,
one decimal place.  A source may publish only a CVSS vector (OSV does), so the
base score is derived from the vector when the record has no number.  A vector
that cannot be scored leaves the item unscored rather than guessing. CVSS
4.0 is a last fallback only when the source publishes its numeric base score.
"""

from __future__ import annotations

import math
from typing import Any

from .models import PriorityScore, Vulnerability

SOURCE_ORDER = {source: index for index, source in enumerate(("nvd", "ghsa", "osv", "cnnvd"))}

_WEIGHT = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "C": {"N": 0.85, "L": 0.68, "H": 0.5},
    },
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup(value: float) -> float:
    """CVSS round-up: the smallest one-decimal value not below ``value``."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def _metrics(vector: str) -> dict[str, str] | None:
    parts = vector.strip().split("/")
    if not parts or not parts[0].upper().startswith("CVSS:3."):
        return None
    metrics = {}
    for part in parts[1:]:
        key, separator, value = part.partition(":")
        if not separator:
            return None
        metrics[key.upper()] = value.upper()
    return metrics if all(name in metrics for name in _REQUIRED) else None


def base_score(vector: Any) -> float | None:
    """CVSS 3.x base score for ``vector``; ``None`` when it cannot be scored."""
    if not isinstance(vector, str) or not vector.strip():
        return None
    metrics = _metrics(vector)
    if metrics is None:
        return None
    scope = metrics["S"]
    if scope not in ("U", "C"):
        return None
    try:
        attack_vector = _WEIGHT["AV"][metrics["AV"]]
        attack_complexity = _WEIGHT["AC"][metrics["AC"]]
        privileges = _WEIGHT["PR"][scope][metrics["PR"]]
        interaction = _WEIGHT["UI"][metrics["UI"]]
        confidentiality = _WEIGHT["CIA"][metrics["C"]]
        integrity = _WEIGHT["CIA"][metrics["I"]]
        availability = _WEIGHT["CIA"][metrics["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * attack_vector * attack_complexity * privileges * interaction
    if impact <= 0:
        return 0.0
    total = impact + exploitability
    if scope == "C":
        total *= 1.08
    return _roundup(min(total, 10.0))


def _number(entry: dict[str, Any]) -> float | None:
    """Score for one evidence row: the published number wins, else the vector."""
    version = entry.get("version")
    vector = entry.get("vector")
    if version not in ("3.1", "3.0", "4.0"):
        return None
    if isinstance(vector, str) and vector.strip() and not vector.strip().upper().startswith(f"CVSS:{version}/"):
        return None
    published = entry.get("score")
    if type(published) in (int, float) and 0 <= published <= 10:
        return float(published)
    if version == "4.0":
        # The v3 formula is not a v4 calculator. Never fabricate a v4 score.
        return None
    return base_score(vector)


def score(vuln: Vulnerability) -> PriorityScore:
    """Rank one aggregated vulnerability; ``None`` means "needs review".

    Use a valid 3.1 score first, then 3.0, then source-published 4.0.
    Versions are never mixed or converted; retain the selected version.
    """
    selected = None
    for version in ("3.1", "3.0", "4.0"):
        candidates = []
        for entry in vuln["cvss"]:
            if entry["version"] != version or entry["source"] not in SOURCE_ORDER:
                continue
            base = _number(entry)
            if base is None:
                continue
            candidates.append((
                SOURCE_ORDER[entry["source"]],
                -base,
                entry["vector"] or "",
                entry["source_id"],
                entry,
            ))
        if candidates:
            selected = min(candidates, key=lambda candidate: candidate[:4])[-1]
            break
    base = _number(selected) if selected else None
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
