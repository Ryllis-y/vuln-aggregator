"""JSON-compatible records and interfaces shared by the three modules."""

from typing import Literal, Protocol, TypedDict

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
