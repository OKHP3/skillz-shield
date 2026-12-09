"""Resolve official stable releases to immutable source, wheel and dependency pins."""
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

# Scanner runtime minor. Kept equal to action.yml by contract test and runtime policy.
SCANNER_PYTHON = "3.14"
VENDORS = {"cisco": "cisco-ai-defense/skill-scanner", "nvidia": "NVIDIA/SkillSpector"}
SHA = re.compile(r"^[a-f0-9]{40}$")
HEX = re.compile(r"^[a-f0-9]{64}$")
VERSION = re.compile(r"^v?(\d+\.\d+\.\d+)$")
MAX_DOWNLOAD = 64 * 1024 * 1024
HOSTS = {"api.github.com", "raw.githubusercontent.com", "pypi.org",
         "files.pythonhosted.org", "github.com", "release-assets.githubusercontent.com"}
ENGINE_FIELDS = {"repository", "version", "source_sha", "wheel_url", "wheel_sha256",
                 "lock_sha256", "project_sha256"}


def _url(url: str):
    if not isinstance(url, str) or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise ValueError("unsafe-download-url")
    parsed = urlparse(url)
    if (parsed.scheme != "https" or parsed.hostname not in HOSTS
            or parsed.netloc != parsed.hostname or parsed.fragment):
        raise ValueError("untrusted-download-host")
    return parsed


class _SafeRedirect(HTTPRedirectHandler):
    """Only GitHub release assets may redirect; never forward credentials."""

    def redirect_request(self, request, response, code, message, headers, newurl):
        origin, destination = _url(request.full_url), _url(newurl)
        if (origin.hostname not in {"github.com", "release-assets.githubusercontent.com"}
                or destination.hostname != "release-assets.githubusercontent.com"):
            raise ValueError("untrusted-download-redirect")
        redirected = super().redirect_request(request, response, code, message, headers, newurl)
        if redirected is not None:
            redirected.remove_header("Authorization")
            redirected.remove_header("Proxy-authorization")
        return redirected


def fetch(url: str, *, token: str | None = None) -> bytes:
    host = _url(url).hostname
    headers = {"User-Agent": "OKHP3-skillz-shield", "Accept": "application/vnd.github+json"}
    if token and host == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    with build_opener(_SafeRedirect()).open(Request(url, headers=headers), timeout=60) as response:
        data = response.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("download-size-limit")
    return data


def api(path: str) -> dict:
    return json.loads(fetch("https://api.github.com/" + path, token=os.environ.get("GH_TOKEN")))


_CPYTHON = "cp" + SCANNER_PYTHON.replace(".", "")


def _cisco_wheel(filename: str, version: str) -> bool:
    if not isinstance(filename, str) or not filename.endswith(".whl"):
        return False
    parts = filename[:-4].split("-")
    if len(parts) != 5 or parts[:2] != ["cisco_ai_skill_scanner", version]:
        return False
    python_tags, abi_tags, platforms = (value.split(".") for value in parts[2:])
    return (all(re.fullmatch(r"[A-Za-z0-9_]+", tag) for tags in (python_tags, abi_tags, platforms) for tag in tags)
            and _CPYTHON in python_tags and bool({"none", _CPYTHON}.intersection(abi_tags))
            and any(re.fullmatch(r"manylinux[0-9_]*x86_64", platform) for platform in platforms))


def _wheel_url(name: str, engine: dict) -> None:
    url = _url(engine["wheel_url"])
    if url.query or url.params:
        raise ValueError("untrusted-wheel-url")
    version = engine["version"]
    filename = url.path.rsplit("/", 1)[-1]
    pypi_path = (url.hostname == "files.pythonhosted.org" and url.path.startswith("/packages/")
                 and re.fullmatch(r"/[A-Za-z0-9_./-]+", url.path) is not None
                 and ".." not in url.path.split("/"))
    if name == "nvidia":
        expected = {f"/NVIDIA/SkillSpector/releases/download/{tag}/skillspector-{version}-py3-none-any.whl"
                    for tag in (version, "v" + version)}
        valid = ((url.hostname == "github.com" and url.path in expected)
                 or (pypi_path and filename == f"skillspector-{version}-py3-none-any.whl"))
    else:
        valid = pypi_path and _cisco_wheel(filename, version)
    if not valid:
        raise ValueError("untrusted-wheel-url")


def _validate(pins: dict) -> None:
    if (not isinstance(pins, dict) or type(pins.get("schema")) is not int or pins["schema"] != 1
            or not isinstance(pins.get("engines"), dict) or set(pins["engines"]) != set(VENDORS)):
        raise ValueError("invalid-vendor-pins")
    for name, engine in pins["engines"].items():
        if not isinstance(engine, dict) or set(engine) != ENGINE_FIELDS or not all(isinstance(v, str) for v in engine.values()):
            raise ValueError("invalid-engine-pins")
        if VENDORS[name] != engine["repository"] or not SHA.fullmatch(engine["source_sha"]):
            raise ValueError("untrusted-engine")
        if not re.fullmatch(r"\d+\.\d+\.\d+", engine["version"]):
            raise ValueError("unsupported-release")
        if any(not HEX.fullmatch(engine[key]) for key in ("wheel_sha256", "lock_sha256", "project_sha256")):
            raise ValueError("invalid-vendor-digest")
        _wheel_url(name, engine)
    actual = hashlib.sha256(json.dumps(pins["engines"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    fingerprint = pins.get("fingerprint")
    if not isinstance(fingerprint, str) or not HEX.fullmatch(fingerprint) or not hmac.compare_digest(actual, fingerprint):
        raise ValueError("vendor-fingerprint-mismatch")


FALLBACK_RELEASES = 5


class WheelUnavailable(ValueError):
    """A stable release exists but its verified wheel has not been published."""


def _stable(release: dict) -> str:
    match = VERSION.fullmatch(release.get("tag_name", ""))
    if not match or release.get("draft") or release.get("prerelease"):
        raise ValueError("unsupported-release")
    return match[1]


def _nvidia_pypi_wheel(version: str):
    """NVIDIA's README (in the pinned source) names pypi.org/project/skillspector as its
    install channel. Return its exact wheel, or None when PyPI does not have it."""
    try:
        metadata = json.loads(fetch(f"https://pypi.org/pypi/skillspector/{version}/json"))
    except HTTPError as error:
        # Only "not found" means PyPI lacks this version. Anything else (403, 5xx)
        # is a failed lookup, never proof of absence: fail closed.
        if error.code == 404:
            return None
        raise ValueError("nvidia-pypi-unavailable") from None
    except OSError:  # timeouts and connection failures are failed lookups too
        raise ValueError("nvidia-pypi-unavailable") from None
    name = f"skillspector-{version}-py3-none-any.whl"
    wheels = [f for f in metadata.get("urls", []) if f.get("filename") == name and not f.get("yanked")]
    if len(wheels) != 1:
        return None
    return wheels[0]["url"], wheels[0].get("digests", {}).get("sha256", "")


def _nvidia_wheel(release: dict, version: str):
    """Prefer the GitHub release asset; fall back to NVIDIA's PyPI wheel. When both
    exist they must be the same bytes, so neither channel can silently diverge."""
    name = f"skillspector-{version}-py3-none-any.whl"
    assets = [f for f in release.get("assets", []) if f.get("name") == name]
    pypi = _nvidia_pypi_wheel(version)
    if len(assets) == 1:
        wheel_url = assets[0]["browser_download_url"]
        wheel_hash = assets[0].get("digest", "").removeprefix("sha256:")
        if pypi and HEX.fullmatch(wheel_hash) and pypi[1] != wheel_hash:
            raise ValueError("nvidia-wheel-digest-conflict")
        return wheel_url, wheel_hash
    if pypi:
        return pypi
    raise WheelUnavailable("nvidia-wheel-unavailable")


def _engine(name: str, repo: str, release: dict) -> dict:
    version = _stable(release)
    if name == "cisco":
        metadata = json.loads(fetch(f"https://pypi.org/pypi/cisco-ai-skill-scanner/{version}/json"))
        wheels = [f for f in metadata["urls"] if _cisco_wheel(f["filename"], version) and not f["yanked"]]
        if len(wheels) != 1:
            raise WheelUnavailable("cisco-wheel-unavailable")
        wheel_url, wheel_hash = wheels[0]["url"], wheels[0]["digests"]["sha256"]
    else:
        wheel_url, wheel_hash = _nvidia_wheel(release, version)
    if not HEX.fullmatch(wheel_hash):
        raise ValueError("missing-wheel-digest")
    commit = api(f"repos/{repo}/commits/{quote(release['tag_name'], safe='')}")["sha"]
    if not SHA.fullmatch(commit):
        raise ValueError("invalid-source-sha")
    source = f"https://raw.githubusercontent.com/{repo}/{commit}"
    lock = fetch(source + "/uv.lock")
    project = fetch(source + "/pyproject.toml")
    return {"repository": repo, "version": version, "source_sha": commit,
            "wheel_url": wheel_url, "wheel_sha256": wheel_hash,
            "lock_sha256": hashlib.sha256(lock).hexdigest(),
            "project_sha256": hashlib.sha256(project).hexdigest()}


def _resolve_engine(name: str, repo: str) -> dict:
    """Pin the latest stable release; if its wheel is not published yet, fall back to
    the newest of the few preceding stable releases that has one. Every other
    provenance failure stays fatal."""
    latest = api(f"repos/{repo}/releases/latest")
    try:
        return _engine(name, repo, latest)
    except WheelUnavailable:
        pass
    releases = api(f"repos/{repo}/releases?per_page=20")
    if not isinstance(releases, list):
        raise ValueError("unsupported-release")
    tried = 0
    for release in releases:
        if release.get("tag_name") == latest.get("tag_name") or release.get("draft") or release.get("prerelease"):
            continue
        if not VERSION.fullmatch(release.get("tag_name", "")):
            continue
        tried += 1
        if tried > FALLBACK_RELEASES:
            break
        try:
            return _engine(name, repo, release)
        except WheelUnavailable:
            continue
    raise ValueError(f"{name}-wheel-unavailable")


def resolve() -> dict:
    engines = {name: _resolve_engine(name, repo) for name, repo in VENDORS.items()}
    identity = json.dumps(engines, sort_keys=True, separators=(",", ":")).encode()
    pins = {"schema": 1, "engines": engines, "fingerprint": hashlib.sha256(identity).hexdigest()}
    _validate(pins)
    return pins


def _plain_path(path: Path) -> None:
    for candidate in (path, *path.parents):
        if candidate.is_symlink() or getattr(candidate, "is_junction", lambda: False)():
            raise ValueError("linked-vendor-destination")


def materialize(pins: dict, destination: Path) -> None:
    """Only fixed official repositories and hash-verified files can be installed."""
    _validate(pins)
    destination = Path(destination).absolute()
    _plain_path(destination)
    for name, engine in pins["engines"].items():
        target = destination / name
        _plain_path(target)
        target.mkdir(parents=True, exist_ok=True)
        prefix = f"https://raw.githubusercontent.com/{engine['repository']}/{engine['source_sha']}"
        for filename, hash_key in (("uv.lock", "lock_sha256"), ("pyproject.toml", "project_sha256")):
            data = fetch(prefix + "/" + filename)
            if hashlib.sha256(data).hexdigest() != engine[hash_key]:
                raise ValueError("vendor-file-digest-mismatch")
            _plain_path(target / filename)
            (target / filename).write_bytes(data)
        _plain_path(target / "wheel.txt")
        (target / "wheel.txt").write_text(f"{engine['wheel_url']} --hash=sha256:{engine['wheel_sha256']}\n", encoding="utf-8")
