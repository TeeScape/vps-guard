"""smoke_check / smoke_accept: screenshot every site with local headless Chrome and compare
each one with its accepted baseline, to catch a page that broke after a deploy.

Runs on this machine, not on the server: the pages are fetched over the public internet the way a
visitor sees them. Stdlib only — PNGs are decoded and written here with zlib.
"""
import concurrent.futures
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zlib

DEFAULTS = {
    "dir": "~/.vps-guard/smoke",
    "chrome": None,
    "width": 1280,
    "height": 800,
    "scale": 0.5,          # screenshots are taken at half size: plenty to see a broken page, 4x faster to compare
    "wait_ms": 6000,       # virtual time Chrome lets the page run before the shot
    "timeout": 60,
    "parallel": 4,
    "threshold": 0.10,     # share of the page that must change before it is reported as CHANGED
    "keep_runs": 10,
    "exclude": [],
    "urls": [],            # extra full URLs, e.g. an app under a path
}
CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome",
]
RUN_RE = re.compile(r"^\d{8}-\d{6}(-\d+)?$")


def run_order(name):
    base, _, suf = name[:15], None, name[16:]
    return (base, int(suf) if suf else 0)
CELL = 20          # grid cell size in screenshot pixels
CELL_DELTA = 24    # mean channel difference that makes a cell count as changed
BLANK_SPREAD = 8   # a page whose cells all sit within this of each other is blank


def settings(cfg):
    s = dict(DEFAULTS)
    s.update((cfg or {}))
    s["dir"] = os.path.expanduser(s["dir"])
    return s


def find_chrome(s):
    for c in ([s["chrome"]] if s.get("chrome") else CHROME_CANDIDATES):
        p = os.path.expanduser(c)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
        w = shutil.which(c)
        if w:
            return w
    raise RuntimeError("no Chrome/Chromium found; set \"smoke\": {\"chrome\": \"/path/to/chrome\"} in the config")


def norm(u):
    """Canonical page id: scheme dropped, trailing slash dropped, host lower-cased."""
    u = re.sub(r"^https?://", "", u.strip())
    if "?" not in u and "#" not in u:
        u = u.rstrip("/")
    m = re.match(r"^([^/?#]*)(.*)$", u)
    return m.group(1).lower() + m.group(2)


def key_for(url):
    """Readable file stem that cannot collide: a plain domain stays as-is, anything else gets a hash."""
    n = norm(url)
    if re.match(r"^[a-z0-9.-]+$", n) and len(n) <= 120:
        return n
    k = re.sub(r"[^A-Za-z0-9._-]+", "_", n).strip("_")[:80]
    return "%s-%s" % (k, hashlib.sha1(n.encode("utf-8")).hexdigest()[:10])


# --------------------------------------------------------------------------- PNG

def read_png(path):
    """(width, height, rows) with rows a list of bytes, 3 bytes per pixel (RGB)."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        return _read_png(data)
    except (struct.error, IndexError, zlib.error) as exc:
        raise ValueError("corrupt PNG: %s" % exc)


def _read_png(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    pos, idat, hdr = 8, [], None
    while pos + 8 <= len(data):
        n, typ = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + n]
        if len(body) != n:
            raise ValueError("truncated PNG chunk")
        if typ == b"IHDR":
            if n != 13:
                raise ValueError("bad PNG header")
            hdr = struct.unpack(">IIBBBBB", body)
        elif typ == b"IDAT":
            idat.append(body)
        elif typ == b"IEND":
            break
        pos += 12 + n
    if not hdr:
        raise ValueError("PNG has no header")
    w, h, depth, ctype, _, _, interlace = hdr
    if w == 0 or h == 0:
        raise ValueError("empty PNG")
    ch = {0: 1, 2: 3, 4: 2, 6: 4}.get(ctype)
    if depth != 8 or ch is None or interlace:
        raise ValueError("unsupported PNG (depth %d, colour type %d, interlace %d)" % (depth, ctype, interlace))
    raw = zlib.decompress(b"".join(idat))
    stride = w * ch
    if len(raw) < h * (stride + 1):
        raise ValueError("truncated PNG")
    prev = bytearray(stride)
    rows = []
    for y in range(h):
        off = y * (stride + 1)
        ft = raw[off]
        line = bytearray(raw[off + 1:off + 1 + stride])
        if ft == 1:
            for i in range(ch, stride):
                line[i] = (line[i] + line[i - ch]) & 255
        elif ft == 2:
            line = bytearray((a + b) & 255 for a, b in zip(line, prev))
        elif ft == 3:
            for i in range(stride):
                left = line[i - ch] if i >= ch else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 255
        elif ft == 4:
            for i in range(stride):
                a = line[i - ch] if i >= ch else 0
                b = prev[i]
                c = prev[i - ch] if i >= ch else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        elif ft != 0:
            raise ValueError("bad PNG filter %d" % ft)
        prev = line
        if ch == 3:
            rows.append(bytes(line))
        elif ch == 4:
            rgb = bytearray(w * 3)
            rgb[0::3], rgb[1::3], rgb[2::3] = line[0::4], line[1::4], line[2::4]
            rows.append(bytes(rgb))
        else:
            g = line[0::ch]
            rgb = bytearray(w * 3)
            rgb[0::3] = rgb[1::3] = rgb[2::3] = g
            rows.append(bytes(rgb))
    return w, h, rows


def write_png(path, w, h, rows):
    raw = b"".join(b"\x00" + bytes(r) for r in rows)

    def chunk(t, b):
        return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", suffix=".tmp")
    with os.fdopen(fd, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))
    os.replace(tmp, path)


def grid(img):
    """Mean RGB of every CELL x CELL block: [[(r, g, b), ...], ...]."""
    w, h, rows = img
    cols, nrows = (w + CELL - 1) // CELL, (h + CELL - 1) // CELL
    out = []
    for gy in range(nrows):
        sums = [[0, 0, 0, 0] for _ in range(cols)]
        for y in range(gy * CELL, min(h, (gy + 1) * CELL)):
            r = rows[y]
            for gx in range(cols):
                x0, x1 = gx * CELL * 3, min(w, (gx + 1) * CELL) * 3
                s = sums[gx]
                s[0] += sum(r[x0:x1:3])
                s[1] += sum(r[x0 + 1:x1:3])
                s[2] += sum(r[x0 + 2:x1:3])
                s[3] += (x1 - x0) // 3
        out.append([(s[0] / s[3], s[1] / s[3], s[2] / s[3]) for s in sums])
    return out


def is_blank(g):
    cells = [c for row in g for c in row]
    return all(max(c[i] for c in cells) - min(c[i] for c in cells) <= BLANK_SPREAD for i in range(3))


def compare(g1, g2):
    """(share of cells changed, set of changed (gx, gy)). Different grid sizes count as fully changed."""
    if len(g1) != len(g2) or any(len(a) != len(b) for a, b in zip(g1, g2)):
        return 1.0, None
    changed = set()
    for gy, (ra, rb) in enumerate(zip(g1, g2)):
        for gx, (a, b) in enumerate(zip(ra, rb)):
            if max(abs(a[0] - b[0]), abs(a[1] - b[1]), abs(a[2] - b[2])) > CELL_DELTA:
                changed.add((gx, gy))
    total = sum(len(r) for r in g1)
    return (len(changed) / total if total else 0.0), changed


def write_diff(path, img, changed):
    """The new screenshot, faded, with every changed cell tinted red."""
    w, h, rows = img
    out = []
    for y, r in enumerate(rows):
        line = bytearray(r)
        gy = y // CELL
        for x in range(w):
            i = x * 3
            if (x // CELL, gy) in changed:
                line[i] = min(255, (line[i] + 255) // 2)
                line[i + 1] = line[i + 1] // 2
                line[i + 2] = line[i + 2] // 2
            else:
                line[i] = (line[i] + 510) // 3
                line[i + 1] = (line[i + 1] + 510) // 3
                line[i + 2] = (line[i + 2] + 510) // 3
        out.append(line)
    write_png(path, w, h, out)


# --------------------------------------------------------------------------- screenshots

def shoot(chrome, url, path, s):
    prof = tempfile.mkdtemp(prefix="vg-smoke-")
    argv = [chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--mute-audio",
            "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--user-data-dir=" + prof,
            "--window-size=%d,%d" % (s["width"], s["height"]),
            "--force-device-scale-factor=%s" % s["scale"],
            "--virtual-time-budget=%d" % s["wait_ms"],
            "--screenshot=" + path, url]
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                start_new_session=True)
        try:
            _, err = proc.communicate(timeout=s["timeout"])
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                proc.kill()
            proc.communicate()
            return "Chrome timed out after %ss" % s["timeout"]
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            tail = (err or b"").decode("utf-8", "replace").strip().splitlines()[-1:] or ["no output"]
            return "no screenshot (exit %s): %s" % (proc.returncode, tail[0][:200])
        return None
    finally:
        shutil.rmtree(prof, ignore_errors=True)


def targets(states, s, skip, only):
    """[(key, url, http_code)] from the server's domain list plus configured URLs."""
    doms = set(states)
    out = []
    seen = set()
    for d in sorted(doms):
        if d in skip or d in s["exclude"]:
            continue
        if d.startswith("www.") and d[4:] in doms:
            continue
        out.append((key_for(d), "https://%s/" % d, states[d]))
        seen.add(norm(d))
    for u in s["urls"]:
        if norm(u) not in seen:
            seen.add(norm(u))
            out.append((key_for(u), u, None))
    if only:
        want = {norm(w) for w in only}
        out = [t for t in out if norm(t[1]) in want]
        known = {norm(t[1]) for t in out}
        for w in only:
            if norm(w) not in known and w.startswith(("http://", "https://")):
                known.add(norm(w))
                out.append((key_for(w), w, None))
    return out


def new_run_dir(root):
    base = os.path.join(root, "runs", time.strftime("%Y%m%d-%H%M%S"))
    for n in range(100):
        d = base if n == 0 else "%s-%02d" % (base, n)
        try:
            os.makedirs(d)
            return d
        except FileExistsError:
            continue
    raise RuntimeError("could not create a run directory under %s" % root)


def prune(root, keep):
    rd = os.path.join(root, "runs")
    runs = sorted((d for d in os.listdir(rd) if RUN_RE.match(d) and os.path.isdir(os.path.join(rd, d))), key=run_order)
    for d in runs[:max(0, len(runs) - keep)]:
        shutil.rmtree(os.path.join(rd, d), ignore_errors=True)


def load_json(path, default):
    """default only when the file does not exist; a damaged file is an error, never an empty baseline."""
    if not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
    except (OSError, ValueError) as exc:
        raise RuntimeError("%s is unreadable (%s); fix or move it aside — refusing to treat it as empty" % (path, exc))
    if not isinstance(obj, type(default)) and default is not None:
        raise RuntimeError("%s has unexpected content; refusing to treat it as empty" % path)
    return obj


def save_json(path, obj):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def copy_atomic(src, dst):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), suffix=".tmp")
    os.close(fd)
    shutil.copyfile(src, tmp)
    os.replace(tmp, dst)


@contextlib.contextmanager
def baseline_lock(base_dir):
    """One writer at a time across MCP processes; baseline.json is re-read under the lock."""
    with open(os.path.join(base_dir, ".lock"), "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def check_one(chrome, t, run, base_dir, baseline, s):
    key, url, code = t
    r = {"key": key, "url": url, "code": code}
    shot = os.path.join(run, key + ".png")
    err = shoot(chrome, url, shot, s)
    if err:
        r.update(state="FAILED", error=err)
        return r
    r["shot"] = shot
    try:
        img = read_png(shot)
        g = grid(img)
    except (ValueError, zlib.error, OSError) as exc:
        r.update(state="FAILED", error="unreadable screenshot: %s" % exc)
        return r
    blank = is_blank(g)
    b = baseline.get(key) or {}
    bpng = os.path.join(base_dir, key + ".png")
    if not os.path.isfile(bpng):
        r.update(state="BLANK" if blank else "NEW", change=None)
        if key in baseline:
            r["note"] = "baseline image was missing"
        return r
    try:
        share, changed = compare(grid(read_png(bpng)), g)
    except (ValueError, zlib.error, OSError) as exc:
        r.update(state="BLANK" if blank else "CHANGED", change=None,
                 note="baseline image unreadable (%s); smoke_accept this site to replace it" % exc)
        return r
    r["change"] = round(share, 4)
    r["baseline_code"] = b.get("code")
    r["baseline_taken"] = b.get("taken")
    if blank:
        r["state"] = "BLANK"
    elif share >= s["threshold"]:
        r["state"] = "CHANGED"
    else:
        r["state"] = "SAME"
    if code and b.get("code") and code != b.get("code"):
        r["code_changed"] = True
        if r["state"] == "SAME":
            r["state"] = "CHANGED"
    if share > 0 and r["state"] in ("CHANGED", "BLANK"):
        diff = os.path.join(run, key + ".diff.png")
        if changed is None:
            shutil.copyfile(shot, diff)
        else:
            write_diff(diff, img, changed)
        r["diff"] = diff
        r["baseline"] = bpng
    return r


def safe_check(chrome, t, run, base_dir, baseline, s):
    """One site's failure never loses the others' results."""
    try:
        return check_one(chrome, t, run, base_dir, baseline, s)
    except Exception as exc:  # noqa: BLE001
        return {"key": t[0], "url": t[1], "code": t[2], "state": "FAILED", "error": "check failed: %r" % exc}


ORDER = {"FAILED": 0, "BLANK": 1, "CHANGED": 2, "NEW": 3, "SAME": 4}


def tool_smoke_check(health_fn, args, cfg, skip_domains):
    s = settings(cfg)
    if args.get("threshold") is not None:
        s["threshold"] = float(args["threshold"])
    accept_new = args.get("accept_new", True)
    chrome = find_chrome(s)
    states = health_fn()
    tg = targets(states, s, set(skip_domains or []), args.get("sites"))
    if not tg:
        raise RuntimeError("no sites to check")
    root, base_dir = s["dir"], os.path.join(s["dir"], "baseline")
    os.makedirs(base_dir, exist_ok=True)
    bfile = os.path.join(base_dir, "baseline.json")
    baseline = load_json(bfile, {})
    run = new_run_dir(root)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(s["parallel"]))) as ex:
        res = list(ex.map(lambda t: safe_check(chrome, t, run, base_dir, baseline, s), tg))
    taken = time.strftime("%Y-%m-%d %H:%M")
    accepted = []
    if accept_new and any(r["state"] == "NEW" for r in res):
        with baseline_lock(base_dir):
            baseline = load_json(bfile, {})
            for r in res:
                if r["state"] == "NEW" and not os.path.isfile(os.path.join(base_dir, r["key"] + ".png")):
                    copy_atomic(r["shot"], os.path.join(base_dir, r["key"] + ".png"))
                    baseline[r["key"]] = {"url": r["url"], "code": r["code"], "taken": taken}
                    accepted.append(r["key"])
            if accepted:
                save_json(bfile, baseline)
    save_json(os.path.join(run, "run.json"), {"taken": taken, "results": res})
    prune(root, int(s["keep_runs"]))
    res.sort(key=lambda r: (ORDER[r["state"]], -(r.get("change") or 0), r["key"]))
    return {"content": [{"type": "text", "text": format_check(res, os.path.basename(run), s, accepted)}],
            "structuredContent": {"run": os.path.basename(run), "run_dir": run, "results": res,
                                  "accepted_as_baseline": accepted}}


def format_check(res, run_id, s, accepted):
    n = {k: sum(1 for r in res if r["state"] == k) for k in ORDER}
    L = ["Run %s: %d page(s) — %d same, %d changed, %d blank, %d failed, %d new."
         % (run_id, len(res), n["SAME"], n["CHANGED"], n["BLANK"], n["FAILED"], n["NEW"]),
         "(changed = at least %d%% of the visible page differs from the accepted baseline)" % round(s["threshold"] * 100)]
    for r in res:
        code = r.get("code") or "-"
        if r.get("code_changed"):
            code = "%s (was %s)" % (code, r.get("baseline_code"))
        pct = "" if r.get("change") is None else "%5.1f%%" % (r["change"] * 100)
        line = "  %-7s %6s  %-40s HTTP %s" % (r["state"], pct, r["url"], code)
        if r.get("error"):
            line += "  — " + r["error"]
        if r.get("note"):
            line += "  — " + r["note"]
        L.append(line)
        if r.get("diff"):
            L.append("           diff: %s" % r["diff"])
            L.append("           now:  %s   baseline: %s" % (r["shot"], r["baseline"]))
    if accepted:
        L += ["", "First screenshot of %d page(s) saved as their baseline." % len(accepted)]
    if n["BLANK"]:
        L += ["", "BLANK = the page shows one flat colour (stuck loader, white screen); it is never saved as a baseline."]
    if any(r.get("diff") for r in res):
        L += ["", "Look at the diff images (red = changed). If a change was intended, smoke_accept "
                  "with those sites makes this run their new baseline."]
    return "\n".join(L)


def tool_smoke_accept(args, cfg):
    s = settings(cfg)
    root, base_dir = s["dir"], os.path.join(s["dir"], "baseline")
    rd = os.path.join(root, "runs")
    runs = sorted((d for d in (os.listdir(rd) if os.path.isdir(rd) else []) if RUN_RE.match(d)), key=run_order)
    run_id = args.get("run") or (runs[-1] if runs else None)
    if not run_id or run_id not in runs:
        raise RuntimeError("no such run: %s" % run_id if run_id else "no smoke_check run yet")
    meta = load_json(os.path.join(rd, run_id, "run.json"), None)
    if not meta:
        raise RuntimeError("run %s has no results" % run_id)
    sites = args.get("sites")
    if not sites:
        raise RuntimeError("name the sites to accept, or pass sites=[\"all\"]")
    if isinstance(sites, str):
        sites = [sites]
    want = None if sites == ["all"] else {norm(x) for x in sites}
    os.makedirs(base_dir, exist_ok=True)
    bfile = os.path.join(base_dir, "baseline.json")
    done, skipped, found = [], [], set()
    with baseline_lock(base_dir):
        baseline = load_json(bfile, {})
        for r in meta["results"]:
            if want is not None and norm(r["url"]) not in want and r["key"] not in sites:
                continue
            found.add(norm(r["url"]))
            found.add(r["key"])
            if r["state"] in ("FAILED", "BLANK") or not r.get("shot") or not os.path.isfile(r["shot"]):
                skipped.append(r["key"])
                continue
            copy_atomic(r["shot"], os.path.join(base_dir, r["key"] + ".png"))
            baseline[r["key"]] = {"url": r["url"], "code": r.get("code"), "taken": meta["taken"]}
            done.append(r["key"])
        if done:
            save_json(bfile, baseline)
    missing = [] if want is None else sorted(w for w in sites if norm(w) not in found and w not in found)
    L = ["Accepted %d page(s) from run %s as the new baseline." % (len(done), run_id)]
    if done:
        L.append("  " + ", ".join(done))
    if skipped:
        L.append("Skipped (failed or blank in that run): " + ", ".join(skipped))
    if missing:
        L.append("Not in that run: " + ", ".join(missing))
    return {"content": [{"type": "text", "text": "\n".join(L)}],
            "structuredContent": {"run": run_id, "accepted": done, "skipped": skipped, "missing": missing}}


TOOLS = [
    {
        "name": "smoke_check",
        "description": (
            "Screenshot every site on the server with local headless Chrome and compare each with its "
            "accepted baseline, to catch a page that broke after a deploy (blank page, missing CSS, error "
            "page, layout gone). Reports SAME / CHANGED (share of the page that differs, with a diff image "
            "and the HTTP code now vs then) / BLANK / FAILED / NEW. A page's first screenshot becomes its "
            "baseline. Changes nothing on the server; screenshots stay in ~/.vps-guard/smoke."),
        "inputSchema": {"type": "object", "properties": {
            "sites": {"type": "array", "items": {"type": "string"},
                      "description": "Only these domains or full URLs. Default: every site nginx serves, plus configured urls."},
            "threshold": {"type": "number", "description": "Share of the page (0-1) that must differ to count as CHANGED. Default 0.10."},
            "accept_new": {"type": "boolean", "description": "Save the first screenshot of a page as its baseline (default true)."},
        }},
    },
    {
        "name": "smoke_accept",
        "description": (
            "Make a smoke_check run's screenshots the new baseline for the named sites — after the user "
            "confirms a change was intended. Only touches local files."),
        "inputSchema": {"type": "object", "properties": {
            "sites": {"type": "array", "items": {"type": "string"},
                      "description": "Domains, URLs or keys to accept, or [\"all\"]."},
            "run": {"type": "string", "description": "Run id from smoke_check. Default: the latest run."},
        }, "required": ["sites"]},
    },
]
