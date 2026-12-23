"""Recognize GitHub code fixes only inside explicitly tagged references."""

import re


_GITHUB_LINK = re.compile(
    r"https://github\.com/([a-z0-9][a-z0-9-]*)/([a-z0-9_.-]+)/"
    r"(pull/[1-9][0-9]*|commit/[a-f0-9]{40})/?(?:[?#][^\s]*)?",
    re.ASCII | re.IGNORECASE,
)


def github_fix_url(url: str) -> str | None:
    """Drop fragments, query strings and case differences, reject unrelated paths."""
    match = _GITHUB_LINK.fullmatch(url)
    if not match:
        return None
    owner, repo, path = (part.lower() for part in match.groups())
    if repo in {".", ".."} or (owner, repo) == ("github", "advisory-database"):
        return None
    return f"https://github.com/{owner}/{repo}/{path}"
