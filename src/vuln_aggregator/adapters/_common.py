"""Validation and transport shared by advisory feed adapters."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from ..models import Source, SourceBatch, SourceFetchError, SourceRecord, SyncScope, normalize_package

PACKAGE_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm"}


class JsonRequest(Protocol):
    def __call__(
        self, url: str, *, body: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[Any, Mapping[str, str]]: ...


class JsonClient:
    def __init__(self, source: Source, timeout: float = 10):
        self.source = source
        self.timeout = timeout

    def __call__(
        self, url: str, *, body: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[Any, Mapping[str, str]]:
        data = json.dumps(body).encode() if body is not None else None
        request = Request(url, data=data, headers={"Accept": "application/json"})
        if body is not None:
            request.add_header("Content-Type", "application/json")
        for name, value in (headers or {}).items():
            request.add_unredirected_header(name, value)
        for attempt in range(2):
            try:
                with urlopen(request, timeout=self.timeout) as response:
                    return json.load(response), dict(response.headers.items())
            except HTTPError as error:
                code = error.code
                rate_limited = code == 429 or (
                    code == 403 and (error.headers.get("X-RateLimit-Remaining") == "0" or error.headers.get("Retry-After"))
                )
                error.close()
                if rate_limited:
                    raise SourceFetchError(self.source, "rate_limited", True, f"HTTP {code}") from error
                if code >= 500 and attempt == 0:
                    continue
                kind = "auth" if code in (401, 403) else "unavailable"
                raise SourceFetchError(self.source, kind, code >= 500, f"HTTP {code}") from error
            except (URLError, OSError) as error:
                reason = error.reason if isinstance(error, URLError) else error
                if isinstance(reason, TimeoutError):
                    if attempt == 0:
                        continue
                    raise SourceFetchError(self.source, "timeout", True, "Request timed out") from error
                raise SourceFetchError(self.source, "unavailable", True, "Request failed") from error
            except (ValueError, UnicodeError) as error:
                raise SourceFetchError(self.source, "invalid_response", False, "Expected JSON") from error
        raise AssertionError("Request retry loop must return or raise")


def invalid(source: Source, message: str) -> SourceFetchError:
    return SourceFetchError(source, "invalid_response", False, message)


def package_ecosystem(value: str) -> str | None:
    return PACKAGE_ECOSYSTEMS.get(value.strip().casefold())


def package_targets(source: Source, scope: SyncScope) -> tuple[str, list[str]]:
    ecosystem = package_ecosystem(scope["ecosystem"])
    if ecosystem is None:
        raise SourceFetchError(source, "unavailable", False, "Supported package ecosystems are PyPI and npm")
    packages = sorted({normalize_package(package, ecosystem) for package in scope["packages"] if package.strip()})
    if not packages:
        raise SourceFetchError(source, "unavailable", False, "Configure at least one package")
    return ecosystem, packages


def snapshot(source: Source, scope: SyncScope, records: dict[str, SourceRecord]) -> SourceBatch:
    return {
        "source": source, "scope_key": scope["scope_key"], "mode": "snapshot",
        "through": scope["until"], "records": [records[key] for key in sorted(records)],
    }


def incremental(source: Source, scope: SyncScope, records: dict[str, SourceRecord]) -> SourceBatch:
    return {
        "source": source, "scope_key": scope["scope_key"], "mode": "incremental",
        "through": scope["until"], "records": [records[key] for key in sorted(records)],
    }


def utc_text(value: Any) -> str:
    """Normalize an upstream timestamp to the contract's UTC ``...Z`` form.

    Feeds differ: NVD sends naive fractions (``2024-05-01T00:00:00.000``), KEV
    sends plain dates (``2021-11-03``), CNNVD sends local-looking text with a
    space separator.  The shared contract only accepts aware timestamps, so the
    adapter normalizes here instead of rejecting the record.
    """
    text = required_text(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"Invalid timestamp: {text}") from error
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def optional_utc(value: Any) -> str | None:
    return None if value is None or value == "" else utc_text(value)


def add_record(source: Source, records: dict[str, SourceRecord], record: SourceRecord) -> None:
    previous = records.get(record["source_id"])
    if previous is not None and previous != record:
        # An upstream revision between requests can invalidate a multi-package snapshot.
        raise SourceFetchError(source, "unavailable", True, "The same advisory changed during collection")
    records[record["source_id"]] = record


def object_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("Expected an array of objects")
    return value


def strings(value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("Expected an array of strings")
    return value


def optional_text(value: Any) -> str | None:
    if value is not None and not isinstance(value, str):
        raise ValueError("Expected a string")
    return value


def required_text(value: Any) -> str:
    result = optional_text(value)
    if result is None or not result.strip():
        raise ValueError("Missing required string")
    return result
