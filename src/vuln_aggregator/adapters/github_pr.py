"""Optional, bounded lookup of GitHub PRs for explicitly identified fixes."""

from collections.abc import Iterable
from http.client import HTTPException

from ..fix_links import github_fix_url
from ..models import SourceFetchError
from ._common import JsonClient, JsonRequest

MAX_LOOKUPS = 20


def _lookup(commit: str, request: JsonRequest) -> str | None:
    # Construct a fixed-host API URL. Never request a URL supplied in a feed.
    link = github_fix_url(commit)
    if not link:
        return None
    owner, repo, kind, sha = link.removeprefix("https://github.com/").split("/")
    if kind != "commit":
        return None
    rows, _ = request(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}/pulls")
    if not isinstance(rows, list):
        raise SourceFetchError("ghsa", "invalid_response", False, "Expected GitHub PR list")
    matches = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("merge_commit_sha") != sha:
            continue
        if not isinstance(row.get("merged_at"), str) or not row["merged_at"].strip():
            continue
        number = row.get("number")
        if type(number) is not int or number <= 0 or not isinstance(row.get("html_url"), str):
            continue
        url = f"https://github.com/{owner}/{repo}/pull/{number}"
        if github_fix_url(row["html_url"]) == url:
            matches.add(url)
    return matches.pop() if len(matches) == 1 else None


def resolve_fix_prs(
    commits: Iterable[str], *, request: JsonRequest | None = None
) -> tuple[dict[str, str | None], str | None]:
    """Keep the caller's retry order. Never cache transport failures as misses."""
    client = request if request is not None else JsonClient("ghsa", timeout=5)
    found = {}
    for index, commit in enumerate(dict.fromkeys(commits)):
        if index >= MAX_LOOKUPS:
            return found, f"lookup limit reached ({MAX_LOOKUPS})"
        try:
            found[commit] = _lookup(commit, client)
        except SourceFetchError as exc:
            if exc.message in {"HTTP 404", "HTTP 422"}:
                found[commit] = None
                continue
            return found, exc.kind
        except (HTTPException, OSError):
            return found, "unavailable"
    return found, None
