#!/usr/bin/env python3
"""
Generic image/media scraper for any site, including JS/SPA galleries that show images as blob: URLs.

How: drive obscura (headless browser) over its MCP HTTP server, load the page, scroll until nothing
new loads, read the list of network requests the page made, keep the media ones, then download those
URLs directly with browser-like headers and the page as Referer (obscura --dump original as fallback).
Works no matter how the page displays the image afterwards (img, lazy-load, blob:, canvas).

CLI:  python scrape_any.py URL [outdir] [--kind image|audio|video|all] [--max N] [--scrolls N] [--zip]
Lib:  scrape_any(url, outdir, kind="image", cap=500, scrolls=30, log=print) -> dict
"""
import json, os, re, subprocess, sys, time, zipfile, argparse
import urllib.request
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, unquote

OBSCURA = r"D:\AI\obscura\obscura.exe"
PORT = 8765
EP = "http://127.0.0.1:%d/mcp" % PORT
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
EXT = {
    "image": (".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".bmp", ".svg", ".jxl", ".heic"),
    "video": (".mp4", ".webm", ".mov", ".mkv", ".m4v", ".avi", ".ts"),
    "audio": (".mp3", ".wav", ".ogg", ".m4a", ".flac", ".aac", ".opus"),
}
SKIP_EXT = (".js", ".mjs", ".css", ".json", ".html", ".htm", ".woff", ".woff2", ".ttf", ".otf", ".map", ".ico", ".txt", ".xml")
CT_EXT = {"image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif", "image/webp": ".webp", "image/avif": ".avif",
          "image/svg+xml": ".svg", "video/mp4": ".mp4", "video/webm": ".webm", "audio/mpeg": ".mp3", "audio/ogg": ".ogg",
          "audio/wav": ".wav", "audio/mp4": ".m4a"}


class MCP:
    """Minimal MCP (streamable HTTP) client: JSON or SSE replies, session header handled."""
    def __init__(self):
        self.sid, self.n = None, 0

    def _post(self, payload, notify=False):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.sid:
            h["Mcp-Session-Id"] = self.sid
        r = urllib.request.urlopen(urllib.request.Request(EP, data=json.dumps(payload).encode(), headers=h), timeout=180)
        if r.headers.get("Mcp-Session-Id"):
            self.sid = r.headers.get("Mcp-Session-Id")
        body = r.read().decode("utf-8", "replace")
        if notify or not body.strip():
            return None
        if body.lstrip().startswith(("event:", "data:")) or "event-stream" in (r.headers.get("Content-Type") or ""):
            msgs = []
            for line in body.splitlines():
                if line.startswith("data:") and line[5:].strip():
                    try:
                        msgs.append(json.loads(line[5:].strip()))
                    except ValueError:
                        pass
            for m in msgs:
                if m.get("id") == payload.get("id"):
                    return m
            return msgs[-1] if msgs else None
        return json.loads(body)

    def call(self, method, params=None):
        self.n += 1
        m = self._post({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}})
        if m and m.get("error"):
            raise RuntimeError("%s: %s" % (method, m["error"]))
        return (m or {}).get("result") or {}

    def notify(self, method):
        try:
            self._post({"jsonrpc": "2.0", "method": method}, notify=True)
        except Exception:
            pass

    def tool(self, name, args):
        res = self.call("tools/call", {"name": name, "arguments": args})
        return "\n".join(c.get("text", "") for c in (res.get("content") or []) if isinstance(c, dict))


def _start_server(log):
    p = subprocess.Popen([OBSCURA, "mcp", "--http", "--port", str(PORT)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    m = MCP()
    for _ in range(40):
        try:
            m.call("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                  "clientInfo": {"name": "scrape_any", "version": "1"}})
            m.notify("notifications/initialized")
            return p, m
        except Exception:
            time.sleep(0.5)
    p.kill()
    raise RuntimeError("obscura MCP server did not come up on port %d" % PORT)


def _eval_arg(schema_props):
    for k in ("function", "expression", "script", "code", "js"):
        if k in schema_props:
            return k
    return next(iter(schema_props), "expression")


def _classify(line, url, kind):
    """True if this request looks like the wanted media kind."""
    low = line.lower()
    path = urlparse(url).path.lower()
    kinds = ("image", "video", "audio") if kind == "all" else (kind,)
    for k in kinds:
        if path.endswith(EXT[k]):
            return True
        if (k + "/") in low or ("resourcetype" in low and k in low) or re.search(r"\b%s\b" % k, low):
            return True
    return False


def _probe_type(url, referer):
    """For a request with no clear type, peek at the first bytes and read Content-Type."""
    try:
        h = {"User-Agent": UA, "Referer": referer, "Range": "bytes=0-31", "Accept": "*/*"}
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=15) as r:
            return (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    except Exception:
        return ""


def _download(url, dest_dir, referer, used, log, retries=4):
    hdr = {"User-Agent": UA, "Accept": "image/avif,image/webp,image/apng,image/*,video/*,audio/*,*/*;q=0.8",
           "Accept-Language": "en-US,en;q=0.9", "Referer": referer,
           "Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "same-origin"}
    name = re.sub(r"[^\w.-]", "_", unquote(urlparse(url).path.rstrip("/").split("/")[-1]) or "file")[:90] or "file"
    data, ctype = None, ""
    for a in range(retries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=40) as r:
                data = r.read()
                ctype = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            break
        except HTTPError as e:
            if e.code == 429:
                time.sleep(20 * (a + 1)); continue
            if e.code in (403, 503) and a < retries - 1:
                time.sleep(4 * (a + 1)); continue
            break
        except (URLError, TimeoutError, OSError):
            time.sleep(2 * (a + 1))
    if (not data or len(data) < 100) and os.path.exists(OBSCURA):
        tmp = os.path.join(dest_dir, "_tmp_dl")
        subprocess.run([OBSCURA, "fetch", url, "--dump", "original", "--stealth", "--quiet", "--timeout", "45",
                        "--output", tmp], capture_output=True, timeout=90,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if os.path.exists(tmp) and os.path.getsize(tmp) >= 100:
            data = open(tmp, "rb").read()
        try:
            os.remove(tmp)
        except OSError:
            pass
    if not data or len(data) < 100 or ctype.startswith("text/"):
        return None
    if "." not in name and ctype in CT_EXT:
        name += CT_EXT[ctype]
    base, ext = os.path.splitext(name)
    final, i = name, 1
    while final.lower() in used:
        final = "%s_%d%s" % (base, i, ext); i += 1
    used.add(final.lower())
    path = os.path.join(dest_dir, final)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def scrape_any(url, outdir, kind="image", cap=500, scrolls=30, log=print):
    if not url.startswith("http"):
        url = "https://" + url
    os.makedirs(outdir, exist_ok=True)
    proc, m = _start_server(log)
    try:
        tools = {t["name"]: t for t in (m.call("tools/list").get("tools") or [])}
        ev = tools.get("browser_evaluate", {})
        ev_arg = _eval_arg(((ev.get("inputSchema") or {}).get("properties") or {}))
        scroll_js = ("() => { window.scrollTo(0, document.body.scrollHeight); return document.body.scrollHeight; }"
                     if ev_arg == "function" else
                     "(() => { window.scrollTo(0, document.body.scrollHeight); return document.body.scrollHeight; })()")
        log("navigate %s" % url)
        m.tool("browser_navigate", {"url": url})
        time.sleep(2.5)
        last, same = None, 0
        for i in range(scrolls):
            h = m.tool("browser_evaluate", {ev_arg: scroll_js}).strip()
            time.sleep(1.6)
            if h == last:
                same += 1
                if same >= 3:
                    break
            else:
                same = 0
            last = h
        log("scrolled %d rounds" % (i + 1))
        net = m.tool("browser_network_requests", {})
    finally:
        try:
            m.tool("browser_close", {})
        except Exception:
            pass
        proc.kill()

    seen, wanted, unknown = set(), [], []
    for line in net.splitlines():
        for u in re.findall(r"https?://[^\s\"'<>\]\)]+", line):
            u = u.rstrip(".,;")
            if u in seen:
                continue
            seen.add(u)
            path = urlparse(u).path.lower()
            if path.endswith(SKIP_EXT) or u.split("?")[0] == url.split("?")[0]:
                continue
            if _classify(line, u, kind):
                wanted.append(u)
            elif "." not in path.rsplit("/", 1)[-1]:
                unknown.append(u)          # no extension, no type info: check its Content-Type
    for u in unknown[:300]:
        ct = _probe_type(u, url)
        if (kind == "all" and ct.split("/")[0] in ("image", "video", "audio")) or ct.startswith(kind + "/"):
            wanted.append(u)
    log("network requests: %d urls, %d media candidates" % (len(seen), len(wanted)))

    saved, used = [], set()
    for u in wanted[:cap]:
        p = _download(u, outdir, url, used, log)
        if p:
            saved.append(p)
            if len(saved) % 25 == 0:
                log("downloaded %d ..." % len(saved))
    log("saved %d of %d" % (len(saved), len(wanted)))
    return {"saved": saved, "found": len(wanted), "requests": len(seen)}


def main():
    ap = argparse.ArgumentParser(description="Generic network-capture media scraper (obscura)")
    ap.add_argument("url")
    ap.add_argument("outdir", nargs="?", default=r"D:\Gemma\agent-files\netscrape")
    ap.add_argument("--kind", default="image", choices=["image", "audio", "video", "all"])
    ap.add_argument("--max", type=int, default=500)
    ap.add_argument("--scrolls", type=int, default=30)
    ap.add_argument("--zip", action="store_true")
    a = ap.parse_args()
    r = scrape_any(a.url, a.outdir, a.kind, a.max, a.scrolls)
    if a.zip and r["saved"]:
        z = os.path.join(a.outdir, "scrape-%s.zip" % time.strftime("%Y%m%d-%H%M%S"))
        with zipfile.ZipFile(z, "w", zipfile.ZIP_STORED) as zf:
            for p in r["saved"]:
                zf.write(p, os.path.basename(p))
        print("zip:", z)
    print("DONE")


if __name__ == "__main__":
    main()
