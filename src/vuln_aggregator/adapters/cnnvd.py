"""CNNVD adapter over the site's guest-signed API.

CNNVD serves an unsigned SPA shell and puts every ``/cnnvdweb/**`` call behind a
signature gateway: the client asks ``/tourist/sign`` for a short-lived token, then
repeats the same app id, timestamp and nonce with an ``X-Sign`` header.  The
signing string is ``POST + "/cnnvdweb" + path + timestamp + nonce`` and the POST
body is *not* part of it; ``Referer`` is mandatory.

Anonymous access is limited by the site itself: ``hotVulNewList`` returns the
latest 20 advisories without pagination, ``searchVulByCnnvdCode`` returns one
detail by CNNVD code, and the paged search answers ``4030`` without a login.
The adapter therefore treats CNNVD as an incremental "latest advisories" feed.
"""

from __future__ import annotations

import random
import string
import time
from typing import Any, Callable

from ..models import SourceBatch, SourceFetchError, SourceRecord, SyncScope
from ._common import (
    JsonClient,
    JsonRequest,
    add_record,
    incremental,
    invalid,
    object_list,
    optional_utc,
    required_text,
    utc_text,
)

BASE_URL = "https://www.cnnvd.org.cn/cnnvdweb"
APP_ID = "6i8417579268034679HXvp0Kb6r1C2A9"
REFERER = "https://www.cnnvd.org.cn/frontend/childHome"
LATEST_PATH = "/homePage/hotVulNewList"
DETAIL_PATH = "/homePage/searchVulByCnnvdCode"
MAX_LATEST = 20
AUTH_CODES = (401, 4030, 5101, 5104, 5111)
ALPHABET = string.ascii_letters + string.digits


def _timestamp() -> str:
    return str(int(time.time() * 1000))


def _nonce() -> str:
    return "".join(random.choices(ALPHABET, k=32))


class CnnvdAdapter:
    def __init__(
        self,
        request: JsonRequest | None = None,
        *,
        limit: int = MAX_LATEST,
        details: bool = True,
        delay: float = 0.2,
        clock: Callable[[], str] = _timestamp,
        nonce: Callable[[], str] = _nonce,
        sleep=time.sleep,
    ):
        self._request = request if request is not None else JsonClient("cnnvd", timeout=30)
        self._limit = max(1, min(limit, MAX_LATEST))
        self._details = details
        self._delay = delay
        self._clock = clock
        self._nonce = nonce
        self._sleep = sleep

    def fetch(self, scope: SyncScope) -> SourceBatch:
        try:
            items = object_list(self._call(LATEST_PATH, {}))
        except (ValueError, TypeError) as error:
            raise invalid("cnnvd", str(error)) from error

        records: dict[str, SourceRecord] = {}
        for index, item in enumerate(items[: self._limit]):
            detail: dict[str, Any] = {}
            try:
                code = required_text(item.get("cnnvdCode"))
                if self._details:
                    if index and self._delay:
                        self._sleep(self._delay)
                    fetched = self._call(DETAIL_PATH, {"cnnvdCode": code})
                    if isinstance(fetched, dict):
                        detail = fetched
                add_record("cnnvd", records, _normalize(item, detail))
            except (ValueError, TypeError) as error:
                raise invalid("cnnvd", str(error)) from error
        return incremental("cnnvd", scope, records)

    def _call(self, path: str, body: dict[str, Any]) -> Any:
        timestamp, nonce = self._clock(), self._nonce()
        headers = {
            "X-Appid": APP_ID,
            "X-Timestamp": timestamp,
            "X-Nonce": nonce,
            "Referer": REFERER,
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json;charset=UTF-8",
        }
        signed, _ = self._request(
            f"{BASE_URL}/tourist/sign",
            body={"signStr": f"POST/cnnvdweb{path}{timestamp}{nonce}"},
            headers=headers,
        )
        sign = required_text(signed.get("data")) if isinstance(signed, dict) else None
        if sign is None:
            raise invalid("cnnvd", "Signature service returned no token")

        payload, _ = self._request(
            f"{BASE_URL}{path}",
            body=body,
            headers={**headers, "X-Sign": sign},
        )
        if not isinstance(payload, dict):
            raise invalid("cnnvd", "Unexpected response shape")
        code = payload.get("code")
        if code != 200:
            kind = "auth" if code in AUTH_CODES else "invalid_response"
            message = payload.get("message") or payload.get("msg") or "unexpected response"
            raise SourceFetchError("cnnvd", kind, False, f"{path}: {message} (code {code})")
        return payload.get("data")


def _normalize(item: dict[str, Any], detail: dict[str, Any]) -> SourceRecord:
    identifier = detail.get("cnnvdId") or item.get("cnnvdCode")
    cve = detail.get("cveId")
    aliases = (
        [cve.strip().upper()]
        if isinstance(cve, str) and cve.strip().upper().startswith("CVE-")
        else []
    )
    updated = detail.get("updateTime") or detail.get("publishDate") or item.get("publishTime")
    record: SourceRecord = {
        "source": "cnnvd",
        "source_id": required_text(identifier),
        "aliases": aliases,
        "affected": [],
        "cvss": [],
        "references": [],
        "updated_at": optional_utc(updated) if updated else None,
        "withdrawn_at": None,
    }
    patch = detail.get("officialPatchLink")
    if isinstance(patch, str) and patch.startswith("http"):
        record["references"].append(patch)
        record["fix_references"] = [patch]
    return record


__all__ = ["CnnvdAdapter", "BASE_URL", "APP_ID", "LATEST_PATH", "DETAIL_PATH"]
