"""Private GitHub Releases transport, approved pilot only.

No SQL, no Git commits of data, no public repository fallback.
Only ciphertext travels as a release asset. Never forward a bearer token
to the signed binary-download redirect. One publisher at a time.
"""
import json
import re
from urllib.parse import quote, urlsplit, urljoin
from urllib.request import build_opener, HTTPRedirectHandler, Request
from urllib.error import HTTPError

try:
    from .portal_online_bundle import MAX_BYTES
except ImportError:
    from portal_online_bundle import MAX_BYTES

TAG = "aluclad-portal-approved"
ASSET = re.compile(r"aluclad-approved-r([0-9]{9})\.enc")
API = "https://api.github.com"
UPLOAD = "https://uploads.github.com"
JSON_LIMIT = 2_000_000


class GitHubError(Exception):
    """Sanitized errors only: stage + HTTP response or fixed message."""
    def __init__(self, stage, status=None):
        self.status = status
        super().__init__(stage + (f": HTTP {status}" if status is not None else ""))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _positive_id(value):
    if type(value) is not int or value < 1:
        raise GitHubError("Unexpected GitHub identifier")
    return value


def validate_repo(repo):
    if not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}/aluclad-portal-sync", repo, re.I):
        raise GitHubError("Select the dedicated aluclad-portal-sync repository")
    return repo


def _check_download_url(url):
    p = urlsplit(url)
    host = p.hostname or ""
    if (p.scheme != "https" or p.username or p.password or p.fragment
        or p.port not in (None, 443) or not host.endswith(".githubusercontent.com")):
        raise GitHubError("Unexpected asset redirect")
    return url


def asset_revision(asset):
    if not isinstance(asset, dict):
        return None
    match = ASSET.fullmatch(asset.get("name", "") if isinstance(asset.get("name"), str) else "")
    if match is None or asset.get("state") != "uploaded":
        return None
    rev = int(match.group(1))
    if rev < 1:
        raise GitHubError("Invalid asset revision")
    _positive_id(asset.get("id"))
    size = asset.get("size")
    if type(size) is not int or not 1 <= size <= MAX_BYTES:
        raise GitHubError("Invalid asset size")
    return rev


def latest_asset(assets):
    matches = [(r, a) for a in assets if (r := asset_revision(a)) is not None]
    if not matches:
        return None
    if len({r for r, _ in matches}) != len(matches):
        raise GitHubError("Duplicate asset revision")
    return max(matches, key=lambda x: x[0])[1]


class GitHub:
    def __init__(self, repo, token, opener=None):
        self.repo = validate_repo(repo)
        if not isinstance(token, str) or not re.fullmatch(r"github_pat_[A-Za-z0-9_]{20,250}", token):
            raise GitHubError("A fine-grained GitHub token is required")
        self.token = token
        self.opener = opener or build_opener(NoRedirect())
        self.base = API + "/repos/" + self.repo
        self.checked = False

    def _send(self, url, method, stage, *, data=None, accept="application/vnd.github+json",
              content_type=None, auth=True, limit=JSON_LIMIT, redirect=False):
        headers = {"Accept": accept, "User-Agent": "Aluclad-Portal-Approved-Pilot",
                   "Cache-Control": "no-cache"}
        if auth:
            # Authorization may be sent to these two exact API origins only.
            parsed = urlsplit(url)
            if (parsed.scheme != "https" or parsed.netloc not in ("api.github.com", "uploads.github.com")):
                raise GitHubError("Unexpected authenticated request destination")
            headers["Authorization"] = "Bearer " + self.token
            headers["X-GitHub-Api-Version"] = "2026-03-10"
        if content_type:
            headers["Content-Type"] = content_type
        try:
            request = Request(url, data=data, method=method, headers=headers)
            with self.opener.open(request, timeout=30) as response:
                status = response.status
                if status in (301, 302, 303, 307, 308) and redirect:
                    return status, response.headers.get("Location")
                if status not in (200, 201, 204):
                    raise GitHubError(stage, status)
                if "text/html" in response.headers.get("Content-Type", "").lower():
                    raise GitHubError(stage + ": unexpected HTML response")
                raw = response.read(limit + 1)
                if len(raw) > limit:
                    raise GitHubError(stage + ": response too large")
                return status, raw
        except HTTPError as exc:
            with exc:
                if redirect and exc.code in (301, 302, 303, 307, 308):
                    return exc.code, exc.headers.get("Location")
                raise GitHubError(stage, exc.code) from None
        except GitHubError:
            raise
        except Exception:
            raise GitHubError(stage + ": network error") from None

    def _json(self, url, method, stage, payload=None):
        raw = None if payload is None else json.dumps(payload).encode("utf-8")
        _, data = self._send(url, method, stage, data=raw, content_type="application/json" if raw is not None else None)
        try:
            return json.loads(data)
        except Exception:
            raise GitHubError(stage + ": unexpected response") from None

    def verify_private(self):
        info = self._json(self.base, "GET", "Private repository access")
        if (not isinstance(info, dict) or info.get("private") is not True
            or info.get("full_name", "").casefold() != self.repo.casefold()):
            raise GitHubError("Repository is not confirmed private; stopped")
        self.checked = True

    def _require_private(self):
        if not self.checked:
            self.verify_private()

    def release(self, create=False):
        self._require_private()
        try:
            release = self._json(self.base + "/releases/tags/" + TAG, "GET", "approved pilot release access")
        except GitHubError as exc:
            if not create or exc.status != 404:
                raise
            release = self._json(self.base + "/releases", "POST", "Create approved pilot release",
                                 {"tag_name": TAG, "target_commitish": "main",
                                  "name": "Aluclad Portal approved pilot sync", "body": "Encrypted approved pilot assets only.",
                                  "draft": False, "prerelease": True, "generate_release_notes": False})
        if (not isinstance(release, dict) or release.get("tag_name") != TAG
            or release.get("draft") is not False or release.get("prerelease") is not True):
            raise GitHubError("Unexpected approved pilot release")
        _positive_id(release.get("id"))
        if create and release.get("immutable") is True:
            raise GitHubError("approved pilot release is immutable; updates cannot be made")
        return release

    def assets(self, release):
        self._require_private()
        release_id = _positive_id(release.get("id"))
        values = self._json(self.base + f"/releases/{release_id}/assets?per_page=100", "GET", "List approved pilot assets")
        if not isinstance(values, list) or len(values) >= 100:
            raise GitHubError("Too many or invalid assets; manual review required")
        return values

    def download(self, asset):
        self._require_private()
        if asset_revision(asset) is None:
            raise GitHubError("Unexpected approved pilot asset")
        asset_id = _positive_id(asset["id"])
        status, content = self._send(self.base + f"/releases/assets/{asset_id}", "GET", "Read approved pilot asset",
                                     accept="application/octet-stream", limit=MAX_BYTES, redirect=True)
        for _ in range(5):
            if status == 200:
                if len(content) != asset["size"]:
                    raise GitHubError("approved pilot download size mismatch")
                return content
            if not isinstance(content, str):
                raise GitHubError("Missing asset redirect")
            _check_download_url(content)
            # Signed GitHub CDN URL; explicitly no Authorization/API key.
            status, new = self._send(content, "GET", "Download approved pilot asset",
                                     accept="application/octet-stream", limit=MAX_BYTES, auth=False, redirect=True)
            content = urljoin(content, new) if isinstance(new, str) else new
        raise GitHubError("Too many asset redirects")

    def get_current(self):
        release = self.release()
        asset = latest_asset(self.assets(release))
        if asset is None:
            raise GitHubError("No current approved pilot asset")
        return asset_revision(asset), self.download(asset)

    def upload(self, release, revision, raw):
        self._require_private()
        if (type(revision) is not int or not 1 <= revision <= 999999999
            or not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_BYTES
            or not re.fullmatch(rb"gAAAA[A-Za-z0-9_-]+=*", raw)):
            raise GitHubError("Encrypted approved pilot data required")
        release_id = _positive_id(release["id"])
        name = f"aluclad-approved-r{revision:09d}.enc"
        expected = UPLOAD + f"/repos/{self.repo}/releases/{release_id}/assets"
        upload_url = release.get("upload_url", "")
        if not isinstance(upload_url, str) or upload_url.split("{", 1)[0].casefold() != expected.casefold():
            raise GitHubError("Unexpected upload endpoint")
        # A GitHub upstream 502 can leave an empty "starter" asset with the
        # requested name. Remove only that exact unfinished approved pilot upload.
        for item in self.assets(release):
            if isinstance(item, dict) and item.get("name") == name:
                if item.get("state") != "starter" or item.get("size") != 0:
                    raise GitHubError("approved pilot revision name already in use; stopped")
                orphan_id = _positive_id(item.get("id"))
                self._send(self.base + f"/releases/assets/{orphan_id}", "DELETE", "Remove unfinished approved pilot upload")
        _, data = self._send(expected + "?name=" + quote(name), "POST", "Upload approved pilot asset",
                             data=raw, content_type="application/octet-stream")
        try:
            uploaded = json.loads(data)
        except Exception:
            raise GitHubError("Invalid upload response") from None
        if asset_revision(uploaded) != revision or uploaded["size"] != len(raw):
            raise GitHubError("Upload not confirmed")
        actual = latest_asset(self.assets(release))
        if (actual is None or actual["id"] != uploaded["id"] or self.download(actual) != raw):
            raise GitHubError("Remote approved pilot validation failed; previous assets not removed")
        return actual

    def remove_previous(self, release, current):
        # Called only after byte-for-byte readback of current has succeeded.
        assets = self.assets(release)
        latest = latest_asset(assets)
        if latest is None or latest["id"] != current["id"]:
            raise GitHubError("Current asset changed; cleanup stopped")
        failed = 0
        for older in assets:
            rev = asset_revision(older)
            if rev is not None and rev < asset_revision(current):
                try:
                    self._send(self.base + f"/releases/assets/{older['id']}", "DELETE", "Remove previous approved pilot asset")
                except GitHubError:
                    failed += 1
        return failed
