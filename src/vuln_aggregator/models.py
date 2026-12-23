"""JSON-compatible records and interfaces shared by the three modules."""

import math
import re
from copy import deepcopy
from datetime import UTC, datetime
from typing import Literal, NotRequired, Protocol, TypedDict

Source = Literal["osv", "ghsa", "nvd", "cisa_kev", "cnnvd"]


class Event(TypedDict, total=False):
    introduced: str
    fixed: str
    last_affected: str
    limit: str


class EventRange(TypedDict):
    kind: Literal["events"]
    events: list[Event]


class ExpressionRange(TypedDict):
    kind: Literal["expression"]
    expression: str


class AffectedPackage(TypedDict):
    ecosystem: str
    package: str
    ranges: list[EventRange | ExpressionRange]
    fixed_versions: list[str]


class Cvss(TypedDict):
    version: str | None
    vector: str | None
    score: float | None


class SourceRef(TypedDict):
    source: Source
    source_id: str


class SourceRecord(SourceRef):
    aliases: list[str]
    affected: list[AffectedPackage]
    cvss: list[Cvss]
    references: list[str]
    fix_references: NotRequired[list[str]]
    updated_at: str | None
    withdrawn_at: str | None


class AffectedEvidence(AffectedPackage, SourceRef):
    pass


class CvssEvidence(Cvss, SourceRef):
    pass


class Vulnerability(TypedDict):
    canonical_id: str
    aliases: list[str]
    sources: list[SourceRef]
    affected: list[AffectedEvidence]
    cvss: list[CvssEvidence]
    references: list[str]
    fix_prs: list[str]
    fix_commits: list[str]
    kev: bool | None
    kev_as_of: str | None
    warnings: list[str]


class PriorityScore(TypedDict):
    priority_score: float | None
    status: Literal["scored", "needs_review"]
    cvss_version: str | None
    cvss_score: float | None
    cvss_source: Source | None
    cvss_vector: str | None
    kev: bool | None


class SyncScope(TypedDict):
    scope_key: str
    ecosystem: str
    packages: list[str]
    cve_ids: list[str]
    since: str | None
    until: str


class SourceBatch(TypedDict):
    source: Source
    scope_key: str
    mode: Literal["incremental", "snapshot"]
    through: str
    records: list[SourceRecord]


class ImportSummary(TypedDict):
    inserted: int
    updated: int
    removed: int
    unchanged: int


class SyncState(TypedDict):
    through: str
    last_success_at: str


class ReportItem(Vulnerability):
    priority: PriorityScore


class Report(TypedDict):
    schema_version: Literal["1.0"]
    generated_at: str
    items: list[ReportItem]


class SourceFetchError(Exception):
    def __init__(self, source: Source, kind: str, retryable: bool, message: str):
        super().__init__(message)
        self.source = source
        self.kind = kind
        self.retryable = retryable
        self.message = message


class SourceAdapter(Protocol):
    def fetch(self, scope: SyncScope) -> SourceBatch: ...


class Repository(Protocol):
    def apply_batch(self, batch: SourceBatch) -> ImportSummary: ...

    def query(
        self, ecosystem: str | None = None, package: str | None = None
    ) -> list[Vulnerability]: ...

    def get_sync_state(self, source: Source, scope_key: str) -> SyncState | None: ...


SOURCES = frozenset(("osv", "ghsa", "nvd", "cisa_kev", "cnnvd"))
PACKAGE_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm"}


def normalize_identifier(value: str) -> str:
    """Advisory identifiers are compared without case or surrounding spaces."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Expected a non-empty identifier")
    return value.strip().upper()


def normalize_ecosystem(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Expected a non-empty ecosystem")
    value = value.strip()
    return PACKAGE_ECOSYSTEMS.get(value.casefold(), value)


def normalize_package(value: str, ecosystem: str = "PyPI") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Expected a non-empty package")
    value = value.strip()
    return re.sub(r"[-_.]+", "-", value).lower() if normalize_ecosystem(ecosystem) == "PyPI" else value


def utc_timestamp(value: str) -> str:
    """Accept aware ISO 8601 timestamps and serialize them in UTC."""
    if not isinstance(value, str):
        raise ValueError("Expected an ISO 8601 timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include a UTC offset")
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _strings(values: list[str]) -> list[str]:
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError("Expected a list of strings")
    return values


def normalize_record(record: SourceRecord) -> SourceRecord:
    """Copy and validate contract data without changing version expressions."""
    result = deepcopy(record)
    if result["source"] not in SOURCES:
        raise ValueError("Unknown source")
    result["source_id"] = normalize_identifier(result["source_id"])
    result["aliases"] = sorted({normalize_identifier(value) for value in _strings(result["aliases"])})
    result["references"] = sorted(set(_strings(result["references"])))
    if "fix_references" in result:
        fixes = set(_strings(result.pop("fix_references")))
        if not fixes.issubset(result["references"]):
            raise ValueError("Fix references must also appear in references")
        if fixes:
            result["fix_references"] = sorted(fixes)
    for field in ("updated_at", "withdrawn_at"):
        if result[field] is not None:
            result[field] = utc_timestamp(result[field])
    for field in ("affected", "cvss"):
        if not isinstance(result[field], list):
            raise ValueError(f"Expected a list for {field}")
    for entry in result["affected"]:
        entry["ecosystem"] = normalize_ecosystem(entry["ecosystem"])
        entry["package"] = normalize_package(entry["package"], entry["ecosystem"])
        entry["fixed_versions"] = sorted(set(_strings(entry["fixed_versions"])))
        if not isinstance(entry["ranges"], list):
            raise ValueError("Expected version ranges")
        for version_range in entry["ranges"]:
            if version_range["kind"] == "expression":
                if not isinstance(version_range["expression"], str):
                    raise ValueError("Expected a version expression")
            elif version_range["kind"] == "events":
                events = version_range["events"]
                if not isinstance(events, list):
                    raise ValueError("Expected version events")
                for event in events:
                    if not isinstance(event, dict) or len(event) != 1:
                        raise ValueError("Expected a single version event")
                    key, value = next(iter(event.items()))
                    if key not in {"introduced", "fixed", "last_affected", "limit"} or not isinstance(value, str):
                        raise ValueError("Invalid version event")
            else:
                raise ValueError("Unknown version range kind")
    for metric in result["cvss"]:
        for field in ("version", "vector"):
            if metric[field] is not None and not isinstance(metric[field], str):
                raise ValueError(f"Expected CVSS {field} text")
        number = metric["score"]
        if number is not None and (type(number) not in (int, float) or not math.isfinite(number) or not 0 <= number <= 10):
            raise ValueError("CVSS score must be between 0 and 10")
    return result
