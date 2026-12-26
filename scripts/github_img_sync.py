#!/usr/bin/env python3
"""GitHub Actions driver: patch hosted RapidFi images from the latest .rfu."""
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# GitHub Actions ubuntu-latest has no IPv6 route. Prefer IPv4 so AAAA records
# (Hostinger hCDN) do not fail with Errno 101 Network is unreachable.
_orig_getaddrinfo = socket.getaddrinfo

def _ipv4_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if family in (0, socket.AF_UNSPEC, socket.AF_INET6):
        family = socket.AF_INET
    return _orig_getaddrinfo(host, port, family, type, proto, flags)

socket.getaddrinfo = _ipv4_getaddrinfo
from datetime import datetime, timedelta, timezone
from pathlib import Path

API = os.environ.get("API", "https://rapidfi-system.com/img-sync-api.php")
SECRET = os.environ.get("RAPIDFI_SYNC_SECRET", "")
DRY = str(os.environ.get("DRY_RUN", "false")).lower() == "true"
FORCE = str(os.environ.get("FORCE", "false")).lower() == "true"
RUN_URL = os.environ.get("RUN_URL", "")
ROOT = Path(__file__).resolve().parents[1]
PATCHER = ROOT / "scripts" / "patch_img_from_rfu.py"
CHUNK = 8 * 1024 * 1024
RAW = "https://raw.githubusercontent.com/johnnygempero04-sketch/RapidFi/main/"

logs = []
state = {
    "status": "running",
    "target_version": "",
    "done": 0,
    "total": 0,
    "current_file": "",
    "updated_count": 0,
    "skipped_count": 0,
    "failed_count": 0,
    "log_lines": logs,
    "run_url": RUN_URL,
    "dry_run": DRY,
}


def log(msg):
    line = str(msg)
    print(line, flush=True)
    logs.append(line)
    del logs[:-200]


RETRY_DELAYS = (2, 4, 8)  # 4 attempts total


def _transient_http(code):
    return code == 429 or code >= 500


def _sleep_retry(attempt, why):
    delay = RETRY_DELAYS[attempt]
    print("retry %d/%d in %ss: %s" % (attempt + 1, len(RETRY_DELAYS), delay, why), flush=True)
    time.sleep(delay)


def api(action, method="GET", data=None, query=None, raw=None, timeout=120):
    if not SECRET:
        raise RuntimeError("RAPIDFI_SYNC_SECRET is not set")
    q = {"a": action}
    if query:
        q.update(query)
    url = API + "?" + urllib.parse.urlencode(q)
    headers = {
        "Authorization": "Bearer " + SECRET,
        "User-Agent": "RapidFi-Image-Sync",
        "Accept": "application/json",
    }
    body = None
    if raw is not None:
        body = raw
        headers["Content-Type"] = "application/octet-stream"
    elif data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    last_err = None
    attempts = len(RETRY_DELAYS) + 1
    for attempt in range(attempts):
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = resp.read()
                code = resp.status
        except urllib.error.HTTPError as e:
            payload = e.read()
            code = e.code
            if _transient_http(code) and attempt < len(RETRY_DELAYS):
                _sleep_retry(attempt, "API %s HTTP %s" % (action, code))
                continue
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt < len(RETRY_DELAYS):
                _sleep_retry(attempt, "API %s network error: %s" % (action, e))
                continue
            raise
        try:
            parsed = json.loads(payload.decode("utf-8", "replace"))
        except Exception:
            parsed = {"ok": False, "error": payload[:200].decode("utf-8", "replace")}
        if _transient_http(code) and attempt < len(RETRY_DELAYS):
            _sleep_retry(attempt, "API %s HTTP %s" % (action, code))
            continue
        if code >= 400 or not parsed.get("ok", False):
            raise RuntimeError("API %s failed HTTP %s: %s" % (action, code, parsed.get("error", parsed)))
        return parsed
    if last_err is not None:
        raise last_err
    raise RuntimeError("API %s failed after retries" % action)


def progress(**kw):
    state.update(kw)
    state["log_lines"] = list(logs)
    try:
        api("progress", method="POST", data=state, timeout=30)
    except Exception as e:
        print("progress report failed: %s" % e, flush=True)


def download(url, dest):
    last_err = None
    attempts = len(RETRY_DELAYS) + 1
    for attempt in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": "RapidFi-Image-Sync"})
        try:
            with urllib.request.urlopen(req, timeout=180) as resp, open(dest, "wb") as out:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            return
        except urllib.error.HTTPError as e:
            last_err = e
            if _transient_http(e.code) and attempt < len(RETRY_DELAYS):
                _sleep_retry(attempt, "download HTTP %s" % e.code)
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt < len(RETRY_DELAYS):
                _sleep_retry(attempt, "download network error: %s" % e)
                continue
            raise
    if last_err is not None:
        raise last_err
    raise RuntimeError("download failed after retries")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def load_manifest(channel):
    path = ROOT / "rapidfi-updates" / channel / "manifest.json"
    return json.loads(path.read_text())


def arch_of_name(name):
    n = name.lower()
    if "gb31" in n:
        return "gb31"
    if "x86_64" in n or "x86-64" in n:
        return "x86_64"
    if "orangepi5" in n or "raspberrypi4" in n or "raspberrypi-4" in n or "aarch64" in n or "arm64" in n:
        return "aarch64"
    if "orangepione" in n or "orangepizero" in n or "orangepipc" in n:
        return "arm"
    return "unknown"


def new_name(orig, version, stamp):
    name = orig
    ext = ""
    for e in (".img.gz", ".img"):
        if name.lower().endswith(e):
            ext = name[-len(e):]
            base = name[: -len(e)]
            break
    else:
        base = name
    import re
    if re.search(r"\d{8}-\d{4}", base):
        base = re.sub(r"\d{8}-\d{4}", stamp, base, count=1)
    else:
        base += "-" + stamp
    if re.search(r"\d+\.\d+\.\d+(?:-opi-isp|-gb31)?", base):
        base = re.sub(r"\d+\.\d+\.\d+(?:-opi-isp|-gb31)?", version, base, count=1)
    elif stamp in base:
        base = base.replace("-" + stamp, "-" + version + "-" + stamp, 1)
    else:
        base += "-" + version
    return base + ext


def upload_and_commit(row, path, orig_name, version, changelog):
    size = os.path.getsize(path)
    sha = sha256_file(path)
    upload_id = hashlib.sha256(("%s-%s-%s" % (row["id"], sha, time.time())).encode()).hexdigest()[:32]
    offset = 0
    with open(path, "rb") as f:
        while offset < size:
            chunk = f.read(CHUNK)
            api(
                "upload_chunk",
                method="POST",
                raw=chunk,
                query={"upload_id": upload_id, "offset": str(offset), "total_size": str(size)},
                timeout=180,
            )
            offset += len(chunk)
    api(
        "commit",
        method="POST",
        data={
            "id": int(row["id"]),
            "upload_id": upload_id,
            "orig_name": orig_name,
            "version": version,
            "changelog": changelog,
            "sha256": sha,
            "size_bytes": size,
        },
        timeout=120,
    )
    return sha, size


def main():
    work = Path("/tmp/rapidfi-img-sync")
    work.mkdir(parents=True, exist_ok=True)
    stable = load_manifest("stable")
    latest = stable["latest"]
    version = latest["version"]
    changelog = latest.get("changelog_en", "")
    state["target_version"] = version
    log("Latest GitHub version: %s" % version)
    log("Mode: %s" % ("dry run" if DRY else "replace hosted images"))
    progress(status="running")

    listing = api("list")
    files = listing.get("files") or []
    state["total"] = len(files)
    log("Hosted image rows: %d" % len(files))
    progress()

    stamp = datetime.now(timezone(timedelta(hours=8))).strftime("%Y%m%d-%H%M")
    rfu_cache = {}

    def rfu_for(kind):
        if kind in rfu_cache:
            return rfu_cache[kind]
        if kind == "gb31":
            man = load_manifest("gb31")
            info = man["latest"]["x86_64"]
            channel = "gb31"
            if man["latest"]["version"] != version:
                raise RuntimeError("gb31 manifest version %s != stable %s" % (man["latest"]["version"], version))
        elif kind in ("arm", "x86_64"):
            info = latest[kind]
            channel = "stable"
        else:
            raise RuntimeError("no .rfu for " + kind)
        dest = work / Path(info["url"]).name
        if not dest.exists():
            download(RAW + "rapidfi-updates/%s/%s" % (channel, info["url"]), dest)
        got = sha256_file(dest)
        if got != info["sha256"]:
            raise RuntimeError("downloaded .rfu sha256 mismatch for " + kind)
        rfu_cache[kind] = dest
        return dest

    for idx, row in enumerate(files, 1):
        name = row["orig_name"]
        state["current_file"] = name
        state["done"] = idx - 1
        progress()
        kind = arch_of_name(name)
        try:
            if not FORCE and str(row.get("version") or "") == version:
                state["skipped_count"] += 1
                log("SKIP %s: already %s" % (name, version))
                continue
            if kind == "aarch64":
                state["skipped_count"] += 1
                log("SKIP %s: aarch64 image, and GitHub publishes only arm and x86_64 .rfu packages" % name)
                continue
            if kind == "unknown":
                raise RuntimeError("cannot determine architecture from filename")
            rfu = rfu_for(kind)
            src = work / ("src-%s.img.gz" % row["id"])
            out = work / ("out-%s.img.gz" % row["id"])
            log("DOWNLOAD %s" % name)
            download(row["download_url"], src)
            if row.get("sha256"):
                got = sha256_file(src)
                if got != row["sha256"]:
                    raise RuntimeError("downloaded image sha256 mismatch")
            expect = "x86_64" if kind in ("x86_64", "gb31") else "arm"
            log("PATCH %s with %s" % (name, rfu.name))
            p = subprocess.run(
                [sys.executable, str(PATCHER), "--image", str(src), "--rfu", str(rfu), "--out", str(out), "--expect-arch", expect],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if p.returncode != 0:
                raise RuntimeError((p.stderr or p.stdout)[-800:])
            result = json.loads(p.stdout[p.stdout.find("{") :])
            if result.get("version_after") != version:
                raise RuntimeError("patched version mismatch")
            new = new_name(name, version, stamp)
            log("OK %s -> %s (%s, %s bytes, sha256 %s)" % (name, new, result.get("arch"), result.get("size_bytes"), result.get("sha256")))
            if DRY:
                state["updated_count"] += 1
                log("DRY RUN: not uploading %s" % new)
            else:
                upload_and_commit(row, out, new, version, changelog)
                state["updated_count"] += 1
                log("UPLOADED %s" % new)
        except Exception as e:
            state["failed_count"] += 1
            log("FAIL %s: %s" % (name, e))
        finally:
            state["done"] = idx
            progress()
            for leftover in work.glob("src-%s*" % row["id"]):
                leftover.unlink(missing_ok=True)
            for leftover in work.glob("out-%s*" % row["id"]):
                leftover.unlink(missing_ok=True)

    if state["failed_count"]:
        state["status"] = "failed"
        log("Finished with %d failure(s)." % state["failed_count"])
        progress(status="failed")
        return 1
    state["status"] = "dry_run_success" if DRY else "success"
    log("Finished cleanly. updated=%d skipped=%d failed=%d" % (state["updated_count"], state["skipped_count"], state["failed_count"]))
    progress(status=state["status"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
