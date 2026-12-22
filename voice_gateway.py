"""Phone gateway for the local Strata server: web tools, speech in, speech out.

Listens on 0.0.0.0:9932 (Tailscale https proxies to it). Every route except the
page needs the key from D:\\Gemma\\api-key.txt (Authorization: Bearer <key>).

  /                     chat page
  /v1/chat/completions  to Strata (127.0.0.1:8091); adds the system prompt and the
                        web tools when the client sends none, and runs tool calls here
  /v1/*                 other routes passed to Strata unchanged
  /tts, /v1/audio/speech  {"text"|"input": "...", "voice": "..."} -> audio/wav (Kokoro, Piper fallback)
  /stt                  16 kHz WAV -> {"text": "..."} (whisper.cpp on 127.0.0.1:8093)
  /status, /start, /stop  state of the model, speech recognizer and voice; start or shut them down
  /chats                saved chats: GET list; GET, PUT, DELETE /chats/<id> (AES-GCM encrypted files in D:\\Gemma\\chats)
"""
import datetime
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
KEY = open(os.path.join(HERE, "api-key.txt"), encoding="utf-8").read().strip()
UPSTREAM = ("127.0.0.1", 8091)
WHISPER = ("127.0.0.1", 8093)
KOKORO = ("127.0.0.1", 8094)
POCKET = ("127.0.0.1", 8095)
PIPER = r"D:\AI\piper\piper\piper.exe"
PIPER_VOICE = r"D:\AI\piper\voices\en_US-norman-medium.onnx"
PORT = int(os.environ.get("GATEWAY_PORT", "9932"))
PAGE = os.path.join(HERE, "voice_chat.html")
PROMPT_FILE = os.path.join(HERE, "system-prompt.txt")
PROMPTS_DIR = os.path.join(HERE, "prompts")   # per-engine overrides: prompts/<engine>.txt
CHATS = os.path.join(HERE, "chats")
os.makedirs(CHATS, exist_ok=True)
CHAT_ID = re.compile(r"^/chats/([a-z0-9]{4,40})$")

# ---- saved chats are encrypted at rest: AES-256-GCM, one random key in chat-key.bin ----
# File format: b"GLC1" + 12-byte nonce + ciphertext+tag. The chat id is bound in as associated
# data, so a file can't be renamed into another chat. Plaintext files from before are converted
# at startup and only removed once their encrypted copy decrypts back to the same bytes.
# The key normally lives outside this folder; chat-key.path holds its full path.
CHAT_KEY_POINTER = os.path.join(HERE, "chat-key.path")
CHAT_KEY_FILE = (open(CHAT_KEY_POINTER, encoding="utf-8").read().strip()
                 if os.path.exists(CHAT_KEY_POINTER) else os.path.join(HERE, "chat-key.bin"))
CHAT_MAGIC = b"GLC1"
CHAT_LOG = os.path.join(HERE, "tools", "chat-crypto.log")
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    AESGCM = None


def _chat_key() -> bytes:
    if not os.path.exists(CHAT_KEY_FILE):
        # Never mint a new key while encrypted chats exist: they would all become unreadable.
        if os.path.exists(CHAT_KEY_POINTER) or any(f.endswith(".enc") for f in os.listdir(CHATS)):
            raise RuntimeError("chat key not found at %s; refusing to start so no chat is lost" % CHAT_KEY_FILE)
        tmp = CHAT_KEY_FILE + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(os.urandom(32))
        os.replace(tmp, CHAT_KEY_FILE)
    with open(CHAT_KEY_FILE, "rb") as fh:
        k = fh.read()
    if len(k) != 32:
        raise RuntimeError("chat-key.bin is damaged; refusing to start so no chat is lost")
    return k


CHAT_AEAD = AESGCM(_chat_key()) if AESGCM else None


def _chat_note(msg: str):
    try:
        with open(CHAT_LOG, "a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def _enc_path(cid): return os.path.join(CHATS, cid + ".enc")
def _old_path(cid): return os.path.join(CHATS, cid + ".json")


def chat_seal(cid: str, raw: bytes) -> bytes:
    n = os.urandom(12)
    return CHAT_MAGIC + n + CHAT_AEAD.encrypt(n, raw, cid.encode())


def chat_open(cid: str, blob: bytes) -> bytes:
    if blob[:4] != CHAT_MAGIC:
        raise ValueError("not an encrypted chat")
    return CHAT_AEAD.decrypt(blob[4:16], blob[16:], cid.encode())


def chat_ids():
    out = set()
    for f in os.listdir(CHATS):
        stem, ext = os.path.splitext(f)
        if ext in (".enc", ".json") and re.fullmatch(r"[a-z0-9]{4,40}", stem):
            out.add(stem)
    return out


def chat_read(cid: str):
    p = _enc_path(cid)
    if os.path.exists(p):
        with open(p, "rb") as fh:
            return chat_open(cid, fh.read())
    p = _old_path(cid)
    if os.path.exists(p):
        with open(p, "rb") as fh:
            return fh.read()
    return None


def chat_write(cid: str, raw: bytes):
    tmp = os.path.join(CHATS, cid + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(chat_seal(cid, raw))
    os.replace(tmp, _enc_path(cid))
    try:
        os.remove(_old_path(cid))
    except OSError:
        pass


def migrate_chats():
    if CHAT_AEAD is None:
        _chat_note("cryptography not installed: chats NOT encrypted, saving disabled")
        return
    done = kept = 0
    for cid in sorted(chat_ids()):
        old, enc = _old_path(cid), _enc_path(cid)
        if not os.path.exists(old):
            continue
        try:
            if os.path.exists(enc):          # interrupted earlier save: the encrypted copy is newer
                chat_open(cid, open(enc, "rb").read())
            else:
                raw = open(old, "rb").read()
                tmp = os.path.join(CHATS, cid + ".tmp")
                with open(tmp, "wb") as fh:
                    fh.write(chat_seal(cid, raw))
                if chat_open(cid, open(tmp, "rb").read()) != raw:
                    os.remove(tmp)
                    raise ValueError("round trip mismatch")
                os.replace(tmp, enc)
            os.remove(old)
            done += 1
        except Exception as e:   # leave the plaintext in place, never lose a chat
            kept += 1
            _chat_note("kept plaintext %s: %s" % (cid, type(e).__name__))
    _chat_note("startup: %d encrypted chats, %d converted, %d left as plaintext"
               % (sum(1 for f in os.listdir(CHATS) if f.endswith(".enc")), done, kept))
TTS_LOCK = threading.Semaphore(2)
HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
       "proxy-authorization", "proxy-authenticate", "host", "content-length",
       "origin", "referer", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"}

# ---------- X / Twitter posts through the public FxTwitter API (no key, no login)
X_URL = re.compile(r"https?://(?:www\.|mobile\.)?(?:x|twitter|fxtwitter|vxtwitter|fixupx|fixvx|twittpr)\.com/(?:i/(?:web/)?|\w{1,15}/)status(?:es)?/(\d{1,20})", re.I)
X_PROFILE = re.compile(r"(?:https?://(?:www\.|mobile\.)?(?:x|twitter|fxtwitter)\.com/|@|^)(\w{1,15})/?(?:\?\S*)?$", re.I)


def _fx(path):
    import urllib.request
    import urllib.error
    q = urllib.request.Request("https://api.fxtwitter.com/2/" + path, headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(q, timeout=12) as r:
            return json.loads(r.read(3_000_000))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read(100_000))
        except ValueError:
            return {"code": e.code}


def _fx_post(p, quoted=False):
    a = p.get("author") or {}
    out = ["%s%s (@%s), %s" % ("Quoted post by " if quoted else "", a.get("name"), a.get("screen_name"), p.get("created_at")), p.get("text") or "(no text)"]
    art = p.get("article") or {}
    if art.get("title"):
        out.append("Article: %s. %s" % (art["title"], art.get("preview_text") or ""))
    for m in ((p.get("media") or {}).get("all") or [])[:6]:
        out.append("[%s%s] %s" % (m.get("type") or "media", ": " + m["altText"] if m.get("altText") else "", m.get("url") or ""))
    for c in (p.get("poll") or {}).get("choices") or []:
        out.append("Poll: %s, %s%%" % (c.get("label"), c.get("percentage")))
    note = p.get("community_note")
    if note:
        out.append("Community note: " + str(note.get("text") if isinstance(note, dict) else note))
    if not quoted:
        n = [(k, p.get(k)) for k in ("replies", "reposts", "likes", "views")]
        out.append(", ".join("{:,} {}".format(v, k) for k, v in n if isinstance(v, int)))
        if p.get("quote"):
            out.append(_fx_post(p["quote"], True))
    return "\n".join(out)


def tool_x_post(url="", replies=False, **k):
    """Read one X post (with its thread and, on request, top replies) or a profile."""
    u = str(url).strip()
    m = X_URL.search(u) or re.fullmatch(r"(\d{5,20})", u)
    try:
        if m:
            d = _fx(("conversation/" if replies in (True, "true", 1) else "thread/") + m.group(1))
            post = d.get("status")
            if not post:
                return "X post not available (%s). It may be deleted, private or age-restricted." % (d.get("message") or d.get("code"))
            out = [_fx_post(post), "Link: " + str(post.get("url"))]
            rest = [t for t in d.get("thread") or [] if t.get("id") != post.get("id")]
            if rest:
                out.append("Rest of the thread:\n" + "\n---\n".join("@%s: %s" % ((t.get("author") or {}).get("screen_name"), t.get("text")) for t in rest[:15]))
            if d.get("replies"):
                out.append("Replies:\n" + "\n".join("@%s: %s" % ((t.get("author") or {}).get("screen_name"), str(t.get("text"))[:280]) for t in d["replies"][:10]))
            return "\n\n".join(out)
        m = X_PROFILE.search(u)
        if not m:
            return "Give the link to an X post, or a @handle."
        a = None
        for _ in range(2):              # the profile lookup is hit and miss, so try twice
            d = _fx("profile/" + m.group(1))
            a = d.get("user")
            if a:
                break
        if not a:
            return "X profile not available (%s)." % (d.get("message") or d.get("code"))
        return "%s (@%s)\n%s\n%s followers, %s following, %s posts. Joined %s.\nThis tool cannot list a profile's posts; it needs the link to a post." % (
            a.get("name"), a.get("screen_name"), a.get("description") or "", a.get("followers"), a.get("following"), a.get("statuses"), a.get("joined"))
    except Exception as e:
        return "X lookup failed: %s" % e


try:
    import websearch_mcp as web
    WEB_FUNCS = {"web_search": web.search, "web_news": web.news, "web_fetch": web.fetch, "web_weather": web.weather}
except Exception as e:  # tools off, chat still works
    sys.stderr.write("web tools unavailable: %s\n" % e)
    WEB_FUNCS = {}
if WEB_FUNCS:
    WEB_FUNCS["x_post"] = tool_x_post


def _fn(name, desc, props, required):
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {
        "type": "object", "properties": props, "required": required}}}


WEB_TOOLS = [
    _fn("web_search", "Search the web. Returns title, URL and snippet per result. If the snippets answer the "
        "question, answer at once; otherwise call web_fetch on the one best URL.",
        {"query": {"type": "string"}}, ["query"]),
    _fn("web_news", "Recent news articles with dates. Use for current events, sports results, recent releases. "
        "Do not put dates in the query.", {"query": {"type": "string"}}, ["query"]),
    _fn("web_fetch", "Main text of one web page.", {"url": {"type": "string"}}, ["url"]),
    _fn("web_weather", "Current weather and 7-day forecast for a place name. Always use this for weather.",
        {"location": {"type": "string"}}, ["location"]),
    _fn("x_post", "Read an X (Twitter) post from its link: text, media, quoted post, thread and counts. Use this, not web_fetch, "
        "for x.com and twitter.com links. A @handle returns the profile only.",
        {"url": {"type": "string", "description": "post link or @handle"},
         "replies": {"type": "boolean", "description": "also return top replies, default false"}}, ["url"]),
] if WEB_FUNCS else []

# ---------- agent tools (always available) + obscura browser fallback ----------
OBSCURA = r"D:\AI\obscura\obscura.exe"
AGENT_ROOT = os.path.join(HERE, "agent-files")     # sandbox the agent can read; also where /save and /scrape write


def _nowin():
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def obscura_ok():
    return os.path.exists(OBSCURA)


def obscura_run(args, timeout=75):
    try:
        p = subprocess.run([OBSCURA] + args, capture_output=True, text=True, timeout=timeout, creationflags=_nowin())
        return p.stdout or ""
    except Exception:
        return ""


def obscura_fetch(url, dump="markdown", timeout=75):
    if not (url or "").startswith("http"):
        url = "https://" + (url or "")
    return obscura_run(["fetch", url, "--dump", dump, "--stealth", "--quiet", "--timeout", "45"], timeout)


_FAIL = re.compile(r"(enable javascript|access denied|forbidden|captcha|are you a robot|just a moment|"
                   r"cloudflare|too many requests|\b403\b|\b429\b|\b503\b)", re.I)


def looks_failed(text):
    t = (text or "").strip()
    return (not t) or len(t) < 80 or t.lower().startswith("tool failed") or bool(_FAIL.search(t[:600]))


def tool_get_datetime(**k):
    return datetime.datetime.now().strftime("%A, %B %d, %Y  %H:%M:%S") + " local time"


import ast as _ast, operator as _oper
_OPS = {_ast.Add: _oper.add, _ast.Sub: _oper.sub, _ast.Mult: _oper.mul, _ast.Div: _oper.truediv,
        _ast.Pow: _oper.pow, _ast.Mod: _oper.mod, _ast.FloorDiv: _oper.floordiv,
        _ast.USub: _oper.neg, _ast.UAdd: _oper.pos}


def _ceval(node):
    if isinstance(node, _ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, _ast.BinOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_ceval(node.left), _ceval(node.right))
    if isinstance(node, _ast.UnaryOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_ceval(node.operand))
    raise ValueError("unsupported expression")


_OPSYM = {_ast.Add: "+", _ast.Sub: "-", _ast.Mult: "*", _ast.Div: "/", _ast.Pow: "**", _ast.Mod: "%", _ast.FloorDiv: "//"}


def _cfmt(v):
    if isinstance(v, float) and v.is_integer() and abs(v) < 1e15:
        v = int(v)
    return "{:,}".format(v) if isinstance(v, int) else repr(v)


def tool_calculator(expression="", **k):
    """Exact result plus each step, so the model can quote steps instead of redoing them."""
    try:
        body = _ast.parse(str(expression), mode="eval").body
        val = _ceval(body)
    except Exception:
        return "Could not evaluate: %r" % expression
    steps = []

    def walk(n):
        if isinstance(n, _ast.BinOp) and type(n.op) in _OPSYM:
            a, b = walk(n.left), walk(n.right)
            v = _OPS[type(n.op)](a, b)
            steps.append("%s %s %s = %s" % (_cfmt(a), _OPSYM[type(n.op)], _cfmt(b), _cfmt(v)))
            return v
        return _ceval(n)
    try:
        walk(body)
    except Exception:
        steps = []
    out = "Result: %s" % _cfmt(val)
    if len(steps) > 1:
        out += "\nSteps (exact; quote these, do not recompute): " + "; ".join(steps[:8])
    return out


def _safe_under_root(path):
    base = os.path.realpath(AGENT_ROOT)
    try:
        os.makedirs(base, exist_ok=True)
    except OSError:
        pass
    full = os.path.realpath(os.path.join(base, str(path or "").lstrip("/\\")))
    if full != base and not full.startswith(base + os.sep):
        return None, base
    return full, base


def tool_read_file(path="", offset=0, **k):
    full, base = _safe_under_root(path)
    if full is None:
        return "Path is outside the allowed folder (%s)." % AGENT_ROOT
    if os.path.isdir(full):
        try:
            return "Folder '%s' contains:\n%s" % (path or ".", "\n".join(sorted(os.listdir(full))[:200]) or "(empty)")
        except OSError as e:
            return "List error: %s" % e
    if not os.path.isfile(full):
        return "No such file under the allowed folder: %s" % path
    try:
        txt = open(full, encoding="utf-8", errors="replace").read()
        o = max(0, int(offset or 0)); part = txt[o:o + 6000]
        if o + 6000 < len(txt):
            part += "\n[...%d more characters. Call read_file again with offset=%d]" % (len(txt) - o - 6000, o + 6000)
        return part
    except OSError as e:
        return "Read error: %s" % e


def _docx_bytes(text):
    """Markdown-ish text -> minimal .docx (headings, bullets, numbered lines, bold). No extra packages."""
    import io, zipfile
    from xml.sax.saxutils import escape as X
    def runs(t):
        out = []
        for i, part in enumerate(re.split(r"\*\*(.+?)\*\*", t)):
            if part:
                b = "<w:rPr><w:b/></w:rPr>" if i % 2 else ""
                out.append('<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>' % (b, X(part)))
        return "".join(out)
    paras = []
    for line in text.replace("\r", "").split("\n"):
        m = re.match(r"^(#{1,3})\s+(.*)", line)
        if m:
            paras.append('<w:p><w:pPr><w:pStyle w:val="Heading%d"/></w:pPr>%s</w:p>' % (len(m.group(1)), runs(m.group(2))))
        elif re.match(r"^\s*[-*]\s+", line):
            paras.append('<w:p><w:pPr><w:ind w:left="360" w:hanging="240"/></w:pPr>%s</w:p>' % runs("\u2022 " + re.sub(r"^\s*[-*]\s+", "", line)))
        else:
            paras.append("<w:p>%s</w:p>" % runs(line))
    W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document %s><w:body>%s'
           '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" '
           'w:header="720" w:footer="720" w:gutter="0"/></w:sectPr></w:body></w:document>') % (W, "".join(paras))
    hs = "".join('<w:style w:type="paragraph" w:styleId="Heading%d"><w:name w:val="heading %d"/><w:basedOn w:val="Normal"/>'
                 '<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="80"/></w:pPr><w:rPr><w:b/><w:sz w:val="%d"/></w:rPr></w:style>'
                 % (i, i, sz) for i, sz in ((1, 36), (2, 30), (3, 26)))
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles %s><w:docDefaults><w:rPrDefault><w:rPr>'
              '<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault>'
              '<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>'
              '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>%s</w:styles>') % (W, hs)
    R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                   '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="%s/officeDocument" Target="word/document.xml"/></Relationships>' % R)
        z.writestr("word/_rels/document.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="%s/styles" Target="styles.xml"/></Relationships>' % R)
        z.writestr("word/document.xml", doc)
        z.writestr("word/styles.xml", styles)
    return buf.getvalue()


IMG_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")
TEXT_EXT = (".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".log", ".py", ".js", ".ts",
            ".html", ".htm", ".css", ".c", ".cpp", ".h", ".java", ".rs", ".go", ".sh", ".bat", ".ps1", ".sql", ".srt", ".toml")


def _xml_text(xml, para_tag):
    xml = re.sub(r"<%s[ >/]" % para_tag, "\n\\g<0>", xml)
    xml = re.sub(r"<w:tab/>|<a:tab/>", "\t", xml)
    t = re.sub(r"<[^>]+>", "", xml)
    import html as _h
    return _h.unescape(re.sub(r"\n{3,}", "\n\n", t)).strip()


def extract_text(path):
    """Readable text from an uploaded document. Returns (text, note)."""
    import zipfile
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext in TEXT_EXT:
            t = open(path, encoding="utf-8", errors="replace").read()
            if ext in (".html", ".htm"):
                import html as _h
                t = _h.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"(?is)<(script|style).*?</\1>", "", t)))
                t = re.sub(r"[ \t]+", " ", re.sub(r"\n\s*\n+", "\n\n", t))
            return t, ""
        if ext == ".docx":
            with zipfile.ZipFile(path) as z:
                return _xml_text(z.read("word/document.xml").decode("utf-8", "replace"), "w:p"), ""
        if ext == ".pptx":
            with zipfile.ZipFile(path) as z:
                names = sorted((n for n in z.namelist() if re.match(r"ppt/slides/slide\d+\.xml$", n)),
                               key=lambda n: int(re.findall(r"\d+", n)[-1]))
                return "\n\n".join("[Slide %d]\n%s" % (i + 1, _xml_text(z.read(n).decode("utf-8", "replace"), "a:p"))
                                   for i, n in enumerate(names)), ""
        if ext == ".xlsx":
            with zipfile.ZipFile(path) as z:
                ss = []
                if "xl/sharedStrings.xml" in z.namelist():
                    ss = [_xml_text(si, "w:none") for si in re.findall(r"<si>(.*?)</si>",
                          z.read("xl/sharedStrings.xml").decode("utf-8", "replace"), re.S)]
                out = []
                sheets = sorted(n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
                for n in sheets:
                    out.append("[%s]" % os.path.basename(n)[:-4])
                    for row in re.findall(r"<row[^>]*>(.*?)</row>", z.read(n).decode("utf-8", "replace"), re.S):
                        cells = []
                        for attrs, body in re.findall(r"<c([^>]*?)(?:/>|>(.*?)</c>)", row, re.S):
                            v = re.search(r"<v>(.*?)</v>", body or "") or re.search(r"<t[^>]*>(.*?)</t>", body or "")
                            v = v.group(1) if v else ""
                            if 't="s"' in attrs and v.isdigit() and int(v) < len(ss):
                                v = ss[int(v)]
                            cells.append(v)
                        out.append(",".join(cells))
                return "\n".join(out), ""
        if ext == ".pdf":
            try:
                from pypdf import PdfReader
            except ImportError:
                return "", "PDF reading needs pypdf on the PC (pip install pypdf)."
            r = PdfReader(path)
            t = "\n\n".join("[Page %d]\n%s" % (i + 1, (pg.extract_text() or "").strip()) for i, pg in enumerate(r.pages))
            return t, ("" if re.sub(r"\[Page \d+\]|\s", "", t) else "No text layer found (scanned PDF?).")
        if ext == ".epub":
            with zipfile.ZipFile(path) as z:
                parts = [n for n in z.namelist() if n.lower().endswith((".xhtml", ".html", ".htm"))]
                import html as _h
                return "\n\n".join(_h.unescape(re.sub(r"<[^>]+>", "", re.sub(r"(?i)</p>|<br\s*/?>", "\n", z.read(n).decode("utf-8", "replace"))))
                                   for n in sorted(parts)).strip(), ""
    except Exception as e:
        return "", "Could not read this file: %s" % e
    return "", "This file type is stored but not read as text."


def save_upload(name, data):
    name = re.sub(r"[^\w.-]+", "-", os.path.basename(name or "file")).strip("-.") or "file"
    full, base = _safe_under_root("uploads")
    os.makedirs(full, exist_ok=True)
    stem, ext = os.path.splitext(name)
    final, i = name, 2
    while os.path.exists(os.path.join(full, final)):
        final = "%s-%d%s" % (stem, i, ext); i += 1
    path = os.path.join(full, final)
    with open(path, "wb") as fh:
        fh.write(data)
    rel = "uploads/" + final
    if ext.lower() in IMG_EXT:
        return {"name": final, "rel": rel, "kind": "image", "bytes": len(data)}
    text, note = extract_text(path)
    resp = {"name": final, "rel": rel, "kind": "doc", "bytes": len(data), "chars": len(text), "note": note}
    if text:
        with open(path + ".txt", "w", encoding="utf-8") as fh:
            fh.write(text)
        resp["text"] = text[:24000]
        resp["truncated"] = len(text) > 24000
        resp["textrel"] = rel + ".txt"
    return resp


def tool_create_document(filename="", content="", format="", **k):
    fmt = (format or os.path.splitext(str(filename))[1].lstrip(".") or "md").lower()
    if fmt == "markdown":
        fmt = "md"
    if fmt not in ("md", "txt", "html", "csv", "json", "docx"):
        return "Unsupported format %r. Use md, txt, html, csv, json or docx." % fmt
    stem = re.sub(r"[^\w.-]+", "-", os.path.splitext(os.path.basename(str(filename)))[0]).strip() or "document"
    full, base = _safe_under_root("docs")
    os.makedirs(full, exist_ok=True)
    name, i = "%s.%s" % (stem, fmt), 2
    while os.path.exists(os.path.join(full, name)):
        name = "%s-%d.%s" % (stem, i, fmt); i += 1
    path = os.path.join(full, name)
    data = _docx_bytes(content) if fmt == "docx" else str(content).encode("utf-8")
    with open(path, "wb") as fh:
        fh.write(data)
    rel = "docs/" + name
    return ("Saved %s (%d bytes). The page shows the user a download card for it. Tell them it is ready by name; if you give a link, "
            "copy this exactly: [%s](/file?p=%s)" % (name, len(data), name, rel.replace(" ", "%20")))


def ascii_lookup(subject, pick=1):
    """Hand-drawn ASCII art for a subject from the asciiart.eu archive (online search)."""
    import urllib.request, urllib.parse, html as _h
    url = "https://www.asciiart.eu/search?q=" + urllib.parse.quote(str(subject)[:60])
    page = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120 Safari/537.36"}),
                                  timeout=25).read().decode("utf-8", "replace")
    words = [w for w in re.findall(r"[a-z0-9]+", str(subject).lower()) if len(w) > 2]
    found = []
    for c in page.split('<div class="card art-card')[1:]:
        t = re.search(r'data-title="([^"]*)"', c); a = re.search(r'data-artist="([^"]*)"', c)
        v = re.search(r'data-views="(\d+)"', c); w = re.search(r'data-width="(\d+)"', c)
        b = re.search(r'class="[^"]*art-card__ascii[^"]*"[^>]*>(.*?)</div>', c, re.S)
        if not (t and b):
            continue
        art = _h.unescape(re.sub(r"<[^>]+>", "", b.group(1))).rstrip()
        if not art.strip() or (w and int(w.group(1)) > 100):
            continue
        title = _h.unescape(t.group(1)).lower()
        extra = len(re.findall(r"[a-z0-9]+", title)) - sum(wd in title for wd in words)   # fewer unrelated words = closer match
        score = sum(wd in title for wd in words) * 1000 - extra * 200 + min(int(v.group(1)) if v else 0, 999) // 10
        found.append((score, _h.unescape(t.group(1)), _h.unescape(a.group(1)) if a else "unknown", art))
    found.sort(key=lambda x: -x[0])
    return found, len(found)


def tool_ascii_art(subject="", pick=1, text="", image="", font="Standard", width=80, background="light", **k):
    if subject and not text and not image:
        try:
            found, n = ascii_lookup(subject)
        except Exception as e:
            return "ASCII archive search failed: %s" % e
        if not found:
            return "No hand-drawn ASCII art found for %r. Try a simpler or more common word." % subject
        i = max(1, min(int(pick or 1), len(found))) - 1
        sc, title, artist, art = found[i]
        return ("Show this to the user exactly, inside a code block, then one line naming it: \"%s\" by %s (asciiart.eu). "
                "%d matches; pick=%d for another.\n```\n%s\n```" % (title, artist, n, i + 2 if i + 1 < n else 1, art))
    return _ascii_generate(text, image, font, width, background)


def _ascii_generate(text="", image="", font="Standard", width=80, background="light", **k):
    """Online ASCII art via YourASCII (free, no key): banner from text, or picture from an image URL / uploaded file."""
    import urllib.request, uuid
    api = "https://yourascii.vercel.app/api/"
    try:
        if text and not image:
            body = json.dumps({"text": str(text)[:100], "font": font or "Standard", "format": "text"}).encode()
            req = urllib.request.Request(api + "text", data=body, headers={"Content-Type": "application/json"})
        else:
            src = str(image or "")
            if src.startswith("http"):
                r = urllib.request.urlopen(urllib.request.Request(src, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120 Safari/537.36"}), timeout=20)
                data, ctype = r.read(), (r.headers.get("Content-Type") or "image/png").split(";")[0]
                if not ctype.startswith("image/"):
                    return "That URL is not an image (%s). Give a direct image link." % ctype
            else:
                full, base = _safe_under_root(src)
                if not full or not os.path.isfile(full):
                    return "No such image under the agent files folder: %s" % src
                data, ctype = open(full, "rb").read(), "image/" + (os.path.splitext(full)[1].lstrip(".").lower().replace("jpg", "jpeg") or "png")
            b = uuid.uuid4().hex
            fields = {"resolution": str(max(20, min(160, int(width or 80)))), "format": "text",
                      "background": "dark" if str(background).lower() == "dark" else "light"}
            parts = [("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (b, kk, vv)).encode() for kk, vv in fields.items()]
            parts.append(("--%s\r\nContent-Disposition: form-data; name=\"image\"; filename=\"img\"\r\nContent-Type: %s\r\n\r\n" % (b, ctype)).encode() + data + b"\r\n")
            parts.append(("--%s--\r\n" % b).encode())
            req = urllib.request.Request(api + "convert", data=b"".join(parts), headers={"Content-Type": "multipart/form-data; boundary=" + b})
        out = urllib.request.urlopen(req, timeout=40).read().decode("utf-8", "replace")
        if out.lstrip().startswith("{"):
            return "ASCII service error: " + out[:300]
        return "Show this to the user exactly, inside a code block:\n```\n" + out.rstrip() + "\n```"
    except Exception as e:
        return "ASCII service failed: %s" % e


# ---- book search: Anna's Archive catalog (Swarmholler) on the Linux box, downloads go to qBittorrent ----
BOOKS_URL = os.environ.get("BOOKS_URL", "https://books.ghostifylab.com")
BOOKS_TOKEN_FILE = os.path.join(HERE, "books-token.json")


def _books(method, path, body=None, timeout=30):
    import urllib.request, urllib.error
    with open(BOOKS_TOKEN_FILE, encoding="utf-8") as fh:
        tok = json.load(fh)
    req = urllib.request.Request(BOOKS_URL + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"CF-Access-Client-Id": tok["client_id"], "CF-Access-Client-Secret": tok["client_secret"],
                                          "Content-Type": "application/json", "User-Agent": "ghostifylab-gateway"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"null")
        except ValueError:
            return e.code, {"error": "HTTP %s" % e.code}


def _mb(n):
    try:
        return "%.1f MB" % (int(n) / 1048576)
    except (TypeError, ValueError):
        return "?"


def tool_book_search(query="", title="", author="", limit=8, lang="", format="", **k):
    from urllib.parse import urlencode
    if not (query or title or author):
        return "Give a query, title or author."
    code, rows = _books("GET", "/search?" + urlencode({"q": query, "title": title, "author": author, "lang": lang,
                                                       "format": format, "limit": max(1, min(int(limit or 8), 20))}))
    if code != 200:
        return "Book search unavailable: %s" % ((rows or {}).get("error") if isinstance(rows, dict) else code)
    if not rows:
        return "No matches in the local catalog. Try fewer or different words, or the author's surname."
    out = []
    for i, r in enumerate(rows, 1):
        bits = [str(r[k]) for k in ("year", "lang", "format") if r.get(k)]
        out.append("%d. %s%s%s | md5=%s source_id=%s %s" % (
            i, r.get("title", "?"), (" / " + r["author"]) if r.get("author") else "",
            (" (" + ", ".join(bits) + ")") if bits else "", r.get("md5", "?"), r.get("source_id", "?"),
            "[can download]" if r.get("downloadable") else "[no torrent mapped]"))
    return "\n".join(out)


def tool_book_get(md5="", source_id="", **k):
    code, r = _books("POST", "/grab", {"md5": md5, "source_id": source_id})
    if code != 202:
        return "Could not queue that book: %s" % ((r or {}).get("error") if isinstance(r, dict) else code)
    job = r["job"]
    for _ in range(20):
        time.sleep(2)
        code, j = _books("GET", "/job?id=" + job)
        if code == 200 and j.get("state") == "done":
            x = j["result"]
            return ("Sent to qBittorrent (%s). Only that file is selected; when it finishes it is checked and copied "
                    "into the Unsorted books folder on the Linux box with a readable name." % _mb(x.get("size")))
        if code == 200 and j.get("state") == "error":
            return "That book could not be added: %s" % j.get("error")
    return "Still finding the torrent for that book (job %s). Check again in a minute with book_status job=%s." % (job, job)


def tool_book_status(job="", **k):
    if job:
        code, j = _books("GET", "/job?id=" + job)
        if code != 200:
            return "No such job."
        if j.get("state") == "done":
            return "Done: sent %s to qBittorrent." % j["result"].get("file")
        return "Job is %s%s." % (j.get("state"), (": " + j["error"]) if j.get("error") else "")
    code, st = _books("GET", "/status")
    if code != 200 or not isinstance(st, dict):
        return "Status unavailable: %s" % ((st or {}).get("error") if isinstance(st, dict) else code)
    prog = {f["name"]: f.get("progress") for t in st.get("torrents", []) for f in t.get("files", [])}
    lines = []
    for b in reversed(st.get("books", [])[-15:]):
        name = " - ".join(x for x in (b.get("author"), b.get("title")) if x) or b.get("md5")
        if b.get("state") == "delivered":
            lines.append("%s: done, in %s" % (name, b.get("path")))
        elif b.get("state") == "downloading":
            lines.append("%s: downloading %s%%" % (name, prog.get(b.get("file"), 0)))
        else:
            lines.append("%s: %s" % (name, b.get("state")))
    return ("Finished books go to %s on the Linux box.\n" % st.get("folder")) + ("\n".join(lines) or "No books yet.")


AGENT_FUNCS = {"get_datetime": tool_get_datetime, "calculator": tool_calculator, "read_file": tool_read_file,
               "create_document": tool_create_document, "ascii_art": tool_ascii_art,
               "book_search": tool_book_search, "book_get": tool_book_get, "book_status": tool_book_status}
AGENT_TOOLS = [
    _fn("get_datetime", "The current local date and time.", {}, []),
    _fn("calculator", "Evaluate an arithmetic expression exactly (+ - * / ** % //). Use for any math.",
        {"expression": {"type": "string"}}, ["expression"]),
    _fn("read_file", "Read a text file, or list a folder, inside the agent files folder. Give a path relative to it. "
        "Long files come 6000 characters at a time; pass offset to read on. Uploaded documents are in uploads/ (their text in the .txt next to them).",
        {"path": {"type": "string"}, "offset": {"type": "integer"}}, ["path"]),
    _fn("create_document", "Create a document file the user can download: a report, letter, notes, list, table, page. "
        "Write the full content. Formats: docx (Word), md, txt, html, csv, json. Markdown headings, bullets and **bold** "
        "carry into docx. Reply with the download link the tool returns.",
        {"filename": {"type": "string", "description": "file name without folder"},
         "content": {"type": "string", "description": "the full document text"},
         "format": {"type": "string", "enum": ["docx", "md", "txt", "html", "csv", "json"]}}, ["filename", "content"]),
    _fn("ascii_art", "ASCII art. ALWAYS use this for any request to draw, show or make ASCII art of something; do not draw it yourself. "
        "subject: a short noun (knight, dragon, cat) finds hand-drawn art in the online asciiart.eu archive; pick=2,3... gives another one. "
        "text: makes a big-letter banner. image: converts an image URL or uploads/ path.",
        {"subject": {"type": "string", "description": "what to draw, one or two words"},
         "pick": {"type": "integer", "description": "1 = best match, 2 = next, ..."},
         "text": {"type": "string", "description": "banner text, max 100 chars"},
         "image": {"type": "string", "description": "image URL or uploads/ path"},
         "font": {"type": "string", "enum": ["Standard", "Banner", "Big", "Block", "Doom", "Lean", "Mini", "Script", "Shadow", "Slant", "Small", "Speed"]},
         "width": {"type": "integer", "description": "columns, 40-100 is best"},
         "background": {"type": "string", "enum": ["light", "dark"], "description": "the image's background"}}, []),
    _fn("book_search", "Search the local Anna's Archive book catalog by words, title or author. Show the user the numbered "
        "results (title, author, year, format) and let them pick. Keep md5 and source_id for book_get.",
        {"query": {"type": "string", "description": "free words, or a 32-character MD5"},
         "title": {"type": "string"}, "author": {"type": "string"},
         "lang": {"type": "string", "description": "optional language code, e.g. en"},
         "format": {"type": "string", "description": "optional file format, e.g. epub or pdf"},
         "limit": {"type": "integer", "description": "results to return, default 8, max 20"}}, []),
    _fn("book_get", "Download one book the user picked from book_search: sends just that file to qBittorrent on the Linux box. "
        "Only call after the user chooses. Pass the md5 and source_id from the chosen result.",
        {"md5": {"type": "string"}, "source_id": {"type": "string"}}, ["md5"]),
    _fn("book_status", "Progress of books sent to qBittorrent, or the result of a book_get job that was still running.",
        {"job": {"type": "string", "description": "job id from book_get, optional"}}, []),
]
TOOL_FUNCS = {**WEB_FUNCS, **AGENT_FUNCS}
TOOLS = WEB_TOOLS + AGENT_TOOLS


def prompt_raw(engine) -> str:
    """The prompt that belongs to this engine and to no other. A missing file is created once from the
    shared starter text, so later edits to one engine never reach another."""
    if engine not in MODEL_BACKENDS:
        return ""
    p = os.path.join(PROMPTS_DIR, engine + ".txt")
    try:
        return open(p, encoding="utf-8").read()
    except OSError:
        pass
    try:
        text = open(PROMPT_FILE, encoding="utf-8").read()
        os.makedirs(PROMPTS_DIR, exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return text
    except OSError:
        return ""


def prompt_save(engine, text):
    """Save one engine's prompt and keep the version it replaces in prompts/history."""
    old = prompt_raw(engine)
    if old == text:
        return
    hist = os.path.join(PROMPTS_DIR, "history")
    os.makedirs(hist, exist_ok=True)
    if old:
        with open(os.path.join(hist, "%s-%s.txt" % (engine, time.strftime("%Y%m%d-%H%M%S"))), "w", encoding="utf-8") as fh:
            fh.write(old)
    p = os.path.join(PROMPTS_DIR, engine + ".txt")
    with open(p + ".tmp", "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(p + ".tmp", p)


def system_prompt(engine) -> str:
    return prompt_raw(engine).strip().replace("{date}", datetime.date.today().strftime("%A, %B %d, %Y"))


def tools_for(web_on):
    return (WEB_TOOLS if web_on else []) + AGENT_TOOLS


# ---------- the package: model, speech recognizer, voice

STATIC = {"favicon.ico": ("ai.ico", "image/x-icon"), "icon.svg": ("icon.svg", "image/svg+xml"),
          "icon-180.png": ("icon-180.png", "image/png"), "icon-192.png": ("icon-192.png", "image/png"),
          "icon-512.png": ("icon-512.png", "image/png"), "manifest.json": ("manifest.json", "application/manifest+json")}
for _f in ("source-serif-4-latin-400-normal", "source-serif-4-latin-400-italic", "source-serif-4-latin-600-normal",
           "ibm-plex-sans-latin-400-normal", "ibm-plex-sans-latin-500-normal", "ibm-plex-sans-latin-600-normal"):
    STATIC["fonts/%s.woff2" % _f] = ("fonts/%s.woff2" % _f, "font/woff2")   # local fonts: no Google round trip
LOGS = os.path.join(HERE, "tools")
PY315 = r"C:\Users\ghost\AppData\Local\Python\pythoncore-3.15-64\python.exe"
STRATA_BIN = r"C:\Users\ghost\AppData\Local\Strata\terminal\current\bin\strata.cmd"
LLAMA_SERVER = r"D:\AI\llama-cuda\llama-server.exe"
CAND = r"D:\Gemma\candidates"
# llama.cpp speed/behaviour tuning (flag names checked against this build's --help)
TUNE_FLAGS = ["--flash-attn", "on", "--reasoning-format", "none", "--chat-template-kwargs", "{\"enable_thinking\": false}"]
# Uncensored and Narrative share ONE running process (same Unbound gguf + vision mmproj).
# They differ only gateway-side: system prompt and web-tool gating. So switching between
# them is instant (no model reload). Only crossing to/from Vanilla (a different engine) reloads.
UNBOUND_CMD = [LLAMA_SERVER, "-m", os.path.join(CAND, "unbound", "Qwen4-35B-A3B-Unbound-IQ3_XXS-00001-of-00002.gguf"),
               "--mmproj", os.path.join(CAND, "unbound", "mmproj-BF16.gguf"), "--host", "127.0.0.1", "--port", "8091",
               "--ctx-size", "32768", "--n-gpu-layers", "99", "--n-cpu-moe", "34", "-ot", "per_layer_token_embd=CPU",
               "--cache-type-k", "q8_0", "--cache-type-v", "q8_0", "--jinja",
               "--alias", "qwen4-35b-a3b-unbound", "--no-warmup",
               # measured 2026-12-21 (q2/effbench.log): 1024 chunks read prompts 29% faster; ngram-mod writes repeated text 46% faster
               "--ubatch-size", "1024", "--spec-type", "ngram-mod", *TUNE_FLAGS]
MODEL_BACKENDS = {
    "vanilla": {"alias": "qwen4-35b-a3b-stock", "group": "strata", "log": "strata-stock.log",
                "cmd": ["cmd", "/c", STRATA_BIN, "serve", "--profile",
                        os.path.join(HERE, "tools", "strata-stock.json"), "--host", "127.0.0.1", "--port", "8091"]},
    "uncensored": {"alias": "qwen4-35b-a3b-unbound", "group": "unbound", "log": "llama-unbound.log", "cmd": UNBOUND_CMD},
    "narrative":  {"alias": "qwen4-35b-a3b-unbound", "group": "unbound", "log": "llama-unbound.log", "cmd": UNBOUND_CMD},
    "sc117": {"alias": "qwen4-35b-a3b-custom-sc117-compact", "group": "sc117", "log": "strata-sc117.log",
              "cmd": ["cmd", "/c", r"C:\Users\ghost\AppData\Local\Strata\terminal\current\bin\strata.cmd", "serve",
                      "--profile", r"C:\Users\ghost\AppData\Local\Strata\launch\compact-32k.json",
                      "--host", "127.0.0.1", "--port", "8091"]},
}
GROUP = {k: b["group"] for k, b in MODEL_BACKENDS.items()}      # engine -> model-process group
GROUP_ALIAS = {b["group"]: b["alias"] for b in MODEL_BACKENDS.values()}  # group -> alias it reports
GROUP_DEFAULT = {"strata": "vanilla", "unbound": "uncensored", "sc117": "sc117"}  # logical engine to assume for a live group
PARTS = {
    "model": {"port": 8091, "probe": "/v1/models",
              "cmd": ["cmd", "/c", r"C:\Users\ghost\AppData\Local\Strata\terminal\current\bin\strata.cmd", "serve", "--profile",
                      os.path.join(HERE, "tools", "strata-disciplined.json"), "--host", "127.0.0.1", "--port", "8091"],
              "log": "strata-voice.log"},
    "speech": {"port": 8093, "probe": "/",
               "cmd": [r"D:\AI\whisper-cuda\Release\whisper-server.exe", "-m", r"D:\AI\whisper\ggml-large-v3-turbo-q5_0.bin",
                       "--host", "127.0.0.1", "--port", "8093", "-t", "4", "-ng", "-l", "en", "-sns", "--vad",
                       "--vad-model", r"D:\AI\whisper\ggml-silero-v5.1.2.bin"],
               "log": "whisper.log"},
    "voice": {"port": 8095, "probe": "/",
              "cmd": [r"D:\AI\pocket\venv\Scripts\python.exe", "-u", os.path.join(HERE, "pocket_server.py")],
              "log": "pocket.log"},
}
STATE = {"busy": "", "model_busy": "", "engine": "", "want_model": False}   # want_model: watchdog should keep a model up
COMPONENTS_FILE = os.path.join(HERE, "components.txt")   # launcher writes which parts this profile runs


def enabled_parts() -> set:
    """Parts this profile is meant to run (launcher writes them). Default: all."""
    try:
        want = {x for x in open(COMPONENTS_FILE, encoding="utf-8").read().split() if x in PARTS}
        return want or set(PARTS)
    except OSError:
        return set(PARTS)


def start_part(name):
    p = PARTS[name]
    log = open(os.path.join(LOGS, p["log"]), "ab")
    subprocess.Popen(p["cmd"], stdout=log, stderr=log, stdin=subprocess.DEVNULL, creationflags=NOWIN, cwd=HERE)


def stop_part(name):
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if name == "speech":
        subprocess.run(["taskkill", "/im", "whisper-server.exe", "/f"], capture_output=True, creationflags=cf)
    elif name == "voice":
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*pocket_server.py*' "
              "-or $_.CommandLine -like '*kokoro_server.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
        subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, creationflags=cf)
NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def part_up(name) -> bool:
    p = PARTS[name]
    try:
        conn = http.client.HTTPConnection("127.0.0.1", p["port"], timeout=2)
        conn.request("GET", p["probe"])
        ok = conn.getresponse().status < 500
        conn.close()
        return ok
    except OSError:
        return False


def status() -> dict:
    up = {n: part_up(n) for n in PARTS}
    en = enabled_parts()
    return {"parts": up, "enabled": sorted(en), "busy": STATE["busy"], "model_busy": STATE["model_busy"],
            "engine": current_engine(), "all": all(up[n] for n in en)}


def unthrottle(pids):
    """Windows slows background programs (EcoQoS). Turn that off and raise priority a step."""
    try:
        import ctypes
        import ctypes.wintypes as wt

        class PPTS(ctypes.Structure):
            _fields_ = [("Version", wt.ULONG), ("ControlMask", wt.ULONG), ("StateMask", wt.ULONG)]
        k = ctypes.WinDLL("kernel32")
        for pid in pids:
            h = k.OpenProcess(0x0200 | 0x0400, False, int(pid))
            if h:
                st = PPTS(1, 1 | 4, 0)
                k.SetProcessInformation(h, 4, ctypes.byref(st), ctypes.sizeof(st))
                k.SetPriorityClass(h, 0x8000)
                k.CloseHandle(h)
    except Exception as e:
        sys.stderr.write("unthrottle: %s\n" % e)


def find_pids() -> list:
    """Process ids of the package (not this gateway)."""
    ps = ("Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'strata.exe','strata-vision.exe','whisper-server.exe','llama-server.exe' "
          "-or $_.CommandLine -like '*kokoro_server.py*' -or $_.CommandLine -like '*pocket_server.py*' -or ($_.Name -eq 'python.exe' -and $_.ExecutablePath -like '*\\Strata\\*') } "
          "| ForEach-Object ProcessId")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    return [int(x) for x in out.split() if x.isdigit()]


def start_package():
    """Bring up the enabled speech/voice services. The model backend is owned by the
    launcher (stock via Strata, uncensored via llama-server); this never starts or kills it."""
    if STATE["busy"]:
        return
    STATE["busy"] = "starting"
    try:
        import time
        en = enabled_parts()
        for name in ("speech", "voice"):
            if name in en and not part_up(name):
                start_part(name)
        for _ in range(60):
            if all(part_up(n) for n in en):
                break
            time.sleep(2)
        unthrottle(find_pids())
        warm()
        if "speech" in en:                    # the first GPU run of the speech recognizer is slow; do it now
            try:
                sample = os.path.join(LOGS, "stt-16k.wav")
                if os.path.exists(sample):
                    transcribe(open(sample, "rb").read())
            except OSError:
                pass
    finally:
        STATE["busy"] = ""


def stop_package():
    if STATE["busy"]:
        return
    STATE["busy"] = "stopping"
    STATE["want_model"] = False     # a manual shutdown: the watchdog must not relaunch the model
    STATE["engine"] = ""
    try:
        subprocess.run(["taskkill", "/im", "llama-server.exe", "/f"], capture_output=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for pid in find_pids():
            subprocess.run(["taskkill", "/pid", str(pid), "/t", "/f"], capture_output=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    finally:
        STATE["busy"] = ""


LAST_USE = [0.0]        # when the model last got a request; its memory goes cold after a while


def warm_if_idle():
    """The page calls this when it opens, so the slow first read happens while the person is still typing."""
    if time.time() - LAST_USE[0] < 240 or STATE["model_busy"] or live_group() is None:
        return False
    if any(not j.done for j in list(JOBS.values())):
        return False
    LAST_USE[0] = time.time()
    threading.Thread(target=warm, daemon=True).start()
    return True


def warm():
    """Fill the model's prompt cache with the system prompt and tool list so the first question is fast."""
    import time
    for _ in range(60):
        try:
            eng = current_engine()      # must match what _chat sends word for word, or the cache is useless
            body = {"model": "x", "max_tokens": 1, "tools": tools_for(eng != "narrative"),
                    "messages": [{"role": "system", "content": system_prompt(eng) + TOOL_NOTE}, {"role": "user", "content": "hi"}]}
            conn, r = upstream(body)
            r.read()
            conn.close()
            if r.status == 200:
                return
        except OSError:
            pass
        time.sleep(5)


# ---------- model engine: censored (Strata stock) or regular (llama.cpp uncensored)

def live_group():
    """Which model-process group is live on 8091, by the model id it reports. None if down."""
    try:
        conn = http.client.HTTPConnection(*UPSTREAM, timeout=3)
        conn.request("GET", "/v1/models")
        d = json.loads(conn.getresponse().read())
        conn.close()
        mid = ((d.get("data") or [{}])[0] or {}).get("id", "")
    except (OSError, ValueError, IndexError):
        return None
    for grp, alias in GROUP_ALIAS.items():
        if alias == mid:
            return grp
    return None


def current_engine():
    """The live logical engine. Uncensored and Narrative share one process, so the live
    group plus the last-selected engine (STATE['engine']) decides which of the two is active."""
    grp = live_group()
    if grp is None:
        return None
    want = STATE.get("engine")
    if want and GROUP.get(want) == grp:
        return want
    return GROUP_DEFAULT.get(grp)


def kill_model():
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.run(["taskkill", "/im", "llama-server.exe", "/f"], capture_output=True, creationflags=cf)
    ps = ("Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'strata.exe','strata-vision.exe' "
          "-or ($_.Name -eq 'python.exe' -and $_.ExecutablePath -like '*\\Strata\\*') } "
          "| ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, creationflags=cf)


def switch_engine(which):
    if which not in MODEL_BACKENDS or STATE["model_busy"]:
        return
    target = GROUP[which]
    STATE["want_model"] = True
    # Same process already up (e.g. Uncensored <-> Narrative): just flip the logical engine, no reload.
    if live_group() == target:
        if STATE["engine"] != which:
            STATE["engine"] = which
            threading.Thread(target=warm, daemon=True).start()   # same model, different prompt
        return
    STATE["model_busy"] = "starting"
    try:
        import time
        kill_model()
        time.sleep(3)
        b = MODEL_BACKENDS[which]
        log = open(os.path.join(LOGS, b["log"]), "ab")
        subprocess.Popen(b["cmd"], stdout=log, stderr=log, stdin=subprocess.DEVNULL, creationflags=NOWIN, cwd=HERE)
        for _ in range(150):
            if live_group() == target:
                break
            time.sleep(2)
        STATE["engine"] = which
        unthrottle(find_pids())
        warm()
    finally:
        STATE["model_busy"] = ""


# ---------- self-heal watchdog + diagnosis + obscura commands

def _watch_note(msg):
    try:
        with open(os.path.join(LOGS, "watchdog.log"), "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg))
    except OSError:
        pass


def watchdog():
    """Autonomous self-heal, bounded to a known-good action: if a model was wanted and the
    backend has gone unreachable (crash/OOM) while not mid-switch, relaunch the last engine."""
    import time as _wt
    while True:
        _wt.sleep(15)
        try:
            if STATE.get("want_model") and not STATE["model_busy"] and live_group() is None:
                eng = STATE.get("engine") or "uncensored"
                _watch_note("model unreachable -> relaunching %s" % eng)
                switch_engine(eng)
                _watch_note("relaunch finished; live_group=%s" % live_group())
        except Exception as e:
            _watch_note("error %r" % e)


def diagnose_text():
    """A plain diagnostic snapshot for /diagnose: status, GPU, and the tail of the key logs."""
    out = ["STATUS: " + json.dumps(status())]
    try:
        smi = subprocess.run(["nvidia-smi", "--query-gpu=memory.used,memory.total,utilization.gpu",
                              "--format=csv,noheader"], capture_output=True, text=True, creationflags=_nowin()).stdout.strip()
        out.append("GPU: " + (smi or "n/a"))
    except Exception as e:
        out.append("GPU: err %r" % e)
    out.append("obscura installed: %s" % obscura_ok())
    for lg in ("gateway.log", "llama-unbound.log", "whisper.log", "watchdog.log"):
        p = os.path.join(LOGS, lg)
        try:
            tail = open(p, encoding="utf-8", errors="replace").read().splitlines()[-12:]
            if tail:
                out.append("--- %s (tail) ---\n%s" % (lg, "\n".join(tail)))
        except OSError:
            pass
    return "\n".join(out)


_MEDIA_EXT = {
    "image": (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".bmp", ".avif"),
    "audio": (".mp3", ".wav", ".ogg", ".m4a", ".flac", ".aac", ".opus"),
    "video": (".mp4", ".webm", ".mov", ".mkv", ".avi", ".m4v", ".ts"),
}


def obscura_command(what):
    """Backs the /fetch, /scrape and /save slash commands. Returns a JSON-able dict."""
    if not obscura_ok():
        return {"error": "obscura is not installed."}
    cmd = (what.get("cmd") or "fetch").lower()
    url = what.get("url") or ""
    if not url:
        return {"error": "no url"}
    if cmd == "fetch":
        return {"text": (obscura_fetch(url, "markdown") or "(nothing returned)")[:8000]}
    if cmd == "save":
        html = obscura_fetch(url, "html")
        full, base = _safe_under_root("saved")
        os.makedirs(full, exist_ok=True)
        slug = re.sub(r"[^\w.-]", "_", re.sub(r"^https?://(www\.)?", "", url).split("/")[0])[:60] or "page"
        dest = os.path.join(full, slug + ".html")
        try:
            open(dest, "w", encoding="utf-8").write(html or "")
        except OSError as e:
            return {"error": "write failed: %s" % e}
        return {"saved": dest, "rel": "saved/" + slug + ".html", "chars": len(html or "")}
    if cmd == "scrape":
        kind = (what.get("kind") or "all").lower()
        u = url if url.startswith("http") else "https://" + url
        buckets = obscura_media(u)      # real rendered-DOM media, typed by kind
        sel = (buckets["image"] + buckets["audio"] + buckets["video"]) if kind == "all" else buckets.get(kind, [])
        seen = set(); sel = [x for x in sel if not (x in seen or seen.add(x))]
        cap = 500 if what.get("full") else 50      # "full" modifier pulls every match (up to a safety ceiling)
        full, base = _safe_under_root("media")
        os.makedirs(full, exist_ok=True)
        saved, rel = [], []
        for u2 in sel[:cap]:
            fn = re.sub(r"[^\w.-]", "_", u2.split("?")[0].split("/")[-1] or "file")[:80]
            if "." not in fn:
                fn += ".bin"
            dest = os.path.join(full, fn)
            obscura_run(["fetch", u2, "--dump", "original", "--stealth", "--quiet", "--timeout", "45", "--output", dest])
            if os.path.exists(dest) and os.path.getsize(dest) > 0:
                saved.append(dest); rel.append("media/" + fn)
        found, via = len(sel), "dom"
        if not saved:      # nothing usable in the rendered DOM (blob:/canvas/SPA) -> capture the page's network traffic
            try:
                tdir = os.path.join(HERE, "tools")
                if tdir not in sys.path:
                    sys.path.insert(0, tdir)
                import scrape_any as _sa
                r = _sa.scrape_any(u, full, kind, cap, log=lambda *_a: None)
                saved = r["saved"]; rel = ["media/" + os.path.basename(p) for p in saved]
                found, via = r["found"], "network"
            except Exception as e:
                sys.stderr.write("network scrape failed: %r\n" % (e,))
        resp = {"saved": saved, "rel": rel, "count": len(saved), "found": found, "via": via}
        if what.get("zip") and saved:      # bundle into one download instead of a file-at-a-time
            import zipfile, time as _zt
            zname = "scrape-%s.zip" % _zt.strftime("%Y%m%d-%H%M%S")
            try:
                with zipfile.ZipFile(os.path.join(full, zname), "w", zipfile.ZIP_STORED) as zf:
                    for p in saved:
                        zf.write(p, os.path.basename(p))
                resp["zip"] = "media/" + zname
            except OSError:
                pass
        return resp
    return {"error": "unknown command %s" % cmd}


_MEDIA_JS = (
    "JSON.stringify((function(){var o={image:new Set(),audio:new Set(),video:new Set()};"
    "function abs(x){try{return x?new URL(x,location.href).href:''}catch(e){return ''}}"
    "function ss(s){(s||'').split(',').forEach(function(p){var u=abs(p.trim().split(/\\s+/)[0]);if(u)o.image.add(u)})}"
    "document.querySelectorAll('img').forEach(function(i){var u=abs(i.currentSrc||i.src);if(u)o.image.add(u);ss(i.getAttribute('srcset'))});"
    "document.querySelectorAll('picture source').forEach(function(s){ss(s.getAttribute('srcset'));var u=abs(s.getAttribute('src'));if(u)o.image.add(u)});"
    "document.querySelectorAll('video').forEach(function(v){var u=abs(v.currentSrc||v.src);if(u)o.video.add(u);var p=abs(v.getAttribute('poster'));if(p)o.image.add(p);v.querySelectorAll('source').forEach(function(s){var su=abs(s.src);if(su)o.video.add(su)})});"
    "document.querySelectorAll('audio').forEach(function(a){var u=abs(a.currentSrc||a.src);if(u)o.audio.add(u);a.querySelectorAll('source').forEach(function(s){var su=abs(s.src);if(su)o.audio.add(su)})});"
    "document.querySelectorAll('*').forEach(function(e){var b;try{b=getComputedStyle(e).backgroundImage}catch(x){return}if(b&&b!=='none'){(b.match(/url\\([^)]+\\)/g)||[]).forEach(function(m){var mm=m.replace(/^url\\((['\\\"]?)/,'').replace(/(['\\\"]?)\\)$/,'');var u=abs(mm);if(u&&u.indexOf('data:')!==0)o.image.add(u)})}});"
    "return {image:[].concat([...o.image]),audio:[...o.audio],video:[...o.video]};})())"
)


def obscura_media(url):
    """Collect real media URLs from the rendered DOM (runs the page's JS), typed by kind.
    Falls back to the static asset list only if the eval fails."""
    raw = obscura_run(["fetch", url, "--eval", _MEDIA_JS, "--stealth", "--quiet",
                       "--timeout", "60", "--wait-until", "networkidle0"])
    out = {"image": [], "audio": [], "video": []}
    try:
        j = json.loads(raw.strip())
        if isinstance(j, str):
            j = json.loads(j)
        for k in out:
            out[k] = [x for x in (j.get(k) or []) if isinstance(x, str) and x.startswith("http")]
        if out["image"] or out["audio"] or out["video"]:
            return out
    except Exception:
        pass
    raw2 = obscura_run(["fetch", url, "--dump", "assets", "--stealth", "--quiet", "--timeout", "45"])
    allu = []
    for line in raw2.splitlines():
        x = ""
        try:
            o = json.loads(line); x = o.get("url") or o.get("href") or ""
        except ValueError:
            x = line.strip()
        if x.startswith("http"):
            allu.append(x)
    for k, exts in _MEDIA_EXT.items():
        out[k] = [x for x in allu if x.split("?")[0].lower().endswith(exts)]
    return out


# ---------- speech out

EMOJI = re.compile("[\U0001F000-\U0001FAFF\U00002600-\U000027BF\U0001F1E6-\U0001F1FF\u2B00-\u2BFF\uFE0F\u200D\u20E3]")


UNITS = {"h": "hour", "hr": "hour", "hour": "hour", "d": "day", "day": "day", "wk": "week", "week": "week",
         "mo": "month", "month": "month", "yr": "year", "year": "year", "min": "minute", "minute": "minute",
         "s": "second", "sec": "second", "second": "second", "night": "night", "person": "person", "unit": "unit",
         "kg": "kilogram", "lb": "pound", "gal": "gallon", "mile": "mile", "mi": "mile", "km": "kilometer", "l": "liter"}
FRACTIONS = {"1/2": "one half", "1/3": "one third", "2/3": "two thirds", "1/4": "one quarter", "3/4": "three quarters",
             "1/8": "one eighth", "24/7": "twenty four seven", "50/50": "fifty fifty"}


SAY_AS_WORD = {"RAM", "ROM", "NASA", "RISC", "NATO", "LAN", "WAN", "PIN", "SIM", "RAID", "ASCII", "UNIX", "GIF", "JPEG",
               "DOS", "CAN", "UART", "LASER", "RADAR", "SCUBA", "AIDS", "FIFA", "OPEC", "WAV", "MIDI", "SONAR", "CAPTCHA", "NAND", "NOR"}
SAY_AS = {"PSRAM": "P S RAM", "SRAM": "S RAM", "DRAM": "D RAM", "SDRAM": "S D RAM", "EEPROM": "E E PROM",
          "NVRAM": "N V RAM", "VRAM": "V RAM", "LPDDR": "L P D D R", "I2C": "I squared C", "I2S": "I two S", "Wi-Fi": "Wi-Fi", "SQL": "sequel", "GUI": "gooey", "MHz": "megahertz",
          "GHz": "gigahertz", "kHz": "kilohertz", "GB": "gigabytes", "MB": "megabytes", "KB": "kilobytes", "TB": "terabytes",
          "mAh": "milliamp hours", "mA": "milliamps"}
ABBREV = [(r"\bvs\.?(?=\s)", "versus"), (r"\be\.g\.", "for example"), (r"\bi\.e\.", "that is"), (r"\betc\.", "et cetera"),
          (r"\bapprox\.", "approximately"), (r"\bca\.(?=\s*\d)", "about"), (r"\bno\.(?=\s*\d)", "number")]


def acronyms(t: str) -> str:
    """Spell out letter abbreviations (BLE, ESP, USB) the way people say them; keep ones said as words (RAM, NASA)."""
    for k, v in SAY_AS.items():
        t = re.sub(r"(?<![\w-])" + re.escape(k) + r"(?![\w-])", v, t)
    for pat, rep in ABBREV:
        t = re.sub(pat, rep, t, flags=re.I)

    def spell(m):
        w = m.group(0)
        return w if w in SAY_AS_WORD else " ".join("eigh" if ch == "A" else ch for ch in w)
    t = re.sub(r"(?<![A-Za-z])([A-Z]{2,5})s\b", lambda m: " ".join("eigh" if c == "A" else c for c in m.group(1)) + "'s" if m.group(1) not in SAY_AS_WORD else m.group(0), t)  # GPIOs
    t = re.sub(r"(?<![A-Za-z])[A-Z]{2,5}(?![a-z])", spell, t)          # BLE -> B L E, ESP32 -> E S P32
    t = re.sub(r"(?<=[A-Z])(\d)", r" \1", t)                              # E S P32 -> E S P 32
    t = re.sub(r"\b([A-Z])(\d+)\b", r"\1 \2", t)                          # C6 -> C 6
    t = re.sub(r"(?<=[A-Z0-9])-(?=[A-Z0-9])", " ", t)                    # 32-C 6 -> 32 C 6, E S P-I D F
    return t


def slashes(t: str) -> str:
    """Say each kind of slash the way a person would."""
    t = re.sub(r"\bw/o\b", "without", t, flags=re.I)
    t = re.sub(r"\bw/(?=\s)", "with", t, flags=re.I)
    t = re.sub(r"\bn/a\b", "not applicable", t, flags=re.I)
    t = re.sub(r"\band/or\b", "and or", t, flags=re.I)
    t = re.sub(r"\b(km|mi|m|ft)/(h|hr|s)\b", lambda m: {"km": "kilometers", "mi": "miles", "m": "meters", "ft": "feet"}[m.group(1)]
               + " per " + ("hour" if m.group(2) != "s" else "second"), t)
    t = re.sub(r"\b(\d{1,4})/(\d{1,2})/(\d{2,4})\b", r"\1 \2 \3", t)                       # dates: 18/12/2026
    t = re.sub(r"(?<![\w/])(\d+/\d+)(?![\w/])", lambda m: FRACTIONS.get(m.group(1), m.group(1).replace("/", " over ")), t)
    t = re.sub(r"(\d[\d.,]*\s*%?)\s*/\s*([A-Za-z]+)\b",                                      # $5/month, 3/day
               lambda m: m.group(1) + " per " + UNITS[m.group(2).lower()] if m.group(2).lower() in UNITS else m.group(0), t)
    t = re.sub(r"\b[a-z](?:/[a-z])+\b", lambda m: ", ".join(m.group(0).split("/")), t)          # b/g/n -> b, g, n
    t = re.sub(r"\b([A-Z0-9][A-Z0-9-]{0,7})/(?=[A-Z0-9][A-Z0-9-]{0,7}\b)", r"\1 ", t)          # I/O, SD/MMC, TCP/IP
    t = re.sub(r"\b([A-Za-z][a-z]*)/([A-Za-z][a-z]*)\b", r"\1 or \2", t)                     # news/weather
    return t.replace("/", " ")


def speakable(t: str) -> str:
    t = re.sub(r"<think>.*?</think>", " ", t, flags=re.S)
    t = re.sub(r"```.*?```", " ", t, flags=re.S)
    t = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t)
    t = re.sub(r"https?://\S+|www\.\S+", " ", t)
    t = EMOJI.sub(" ", t)
    t = re.sub(r"(\d)\s*[-\u2013]\s*(\d)", r"\1 to \2", t)
    t = re.sub(r"(\d)\s*%", r"\1 percent", t)
    t = re.sub(r"(\d)\s*\u00b0\s*F\b", r"\1 degrees", t)
    t = re.sub(r"(\d)\s*\u00b0\s*C\b", r"\1 degrees Celsius", t)
    t = t.replace("\u00b0", " degrees").replace("&", " and ").replace("~", "about ")
    t = re.sub(r"\*+|_{2,}", "", t)
    t = slashes(t)
    t = acronyms(t)
    t = re.sub(r"\s*\(\s*", ", ", t)
    t = re.sub(r"\s*\)\s*([.,;:!?])", r"\1", t)
    t = re.sub(r"\s*\)\s*", ", ", t)
    t = re.sub(r"[*_#>`|/\\\[\]{}<>^=+]", " ", t)
    t = re.sub(r"^\s*[-\u2022]\s+", "", t, flags=re.M)
    t = t.replace("\u2014", ", ").replace(" - ", ", ")
    return " ".join(t.split())[:4000]


def synth(text: str, voice: str = "") -> bytes:
    text = speakable(text)
    if not text:
        return b""
    for host in (POCKET, KOKORO):
        try:
            conn = http.client.HTTPConnection(*host, timeout=120)
            conn.request("POST", "/tts", body=json.dumps({"text": text, "voice": voice}),
                         headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            data = r.read()
            conn.close()
            if r.status == 200 and len(data) > 44:
                return data
        except OSError:
            pass
    fd, path = tempfile.mkstemp(suffix=".wav")
    os.close(fd)
    try:
        with TTS_LOCK:
            subprocess.run([PIPER, "-m", PIPER_VOICE, "-f", path, "-q"], input=text.encode("utf-8"),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        with open(path, "rb") as f:
            return f.read()
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


# ---------- speech in

def transcribe(wav: bytes) -> bytes:
    b = "----gw%d" % threading.get_ident()
    parts = []
    for name, val in (("response_format", "json"), ("temperature", "0.0")):
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (b, name, val)).encode())
    parts.append(("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n"
                  "Content-Type: audio/wav\r\n\r\n" % b).encode() + wav + b"\r\n")
    parts.append(("--%s--\r\n" % b).encode())
    conn = http.client.HTTPConnection(*WHISPER, timeout=120)
    try:
        conn.request("POST", "/inference", body=b"".join(parts),
                     headers={"Content-Type": "multipart/form-data; boundary=" + b})
        data = conn.getresponse().read()
    finally:
        conn.close()
    try:
        text = json.loads(data).get("text", "")
    except ValueError:
        text = ""
    text = re.sub(r"\[[A-Z _]+\]|\([a-z ]+\)", " ", text)
    return json.dumps({"text": " ".join(text.split())}).encode()


# ---------- tools

def run_tool(name: str, args_json: str) -> str:
    try:
        args = json.loads(args_json or "{}")
    except ValueError:
        return "The tool arguments were not valid JSON."
    if name == "web_fetch" and X_URL.search(str(args.get("url", ""))):
        name = "x_post"                 # x.com pages have no readable text
    f = TOOL_FUNCS.get(name)
    if not f:
        return "Unknown tool %s." % name
    try:
        result = str(f(**args))[:6000]
    except Exception as e:
        result = "Tool failed: %s" % e
    # Automatic fallback: if a normal web fetch failed/was blocked, retry the page through obscura.
    if name == "web_fetch" and obscura_ok() and looks_failed(result):
        alt = obscura_fetch(args.get("url", ""), "markdown")
        if alt and len(alt.strip()) > len((result or "").strip()):
            return ("[fetched via obscura]\n" + alt)[:6000]
    return result


# When a request plainly needs a tool, the first round offers only that tool and requires a call,
# because the model otherwise answers from memory (made-up weather, a file link with no file, sums done in its head).
_URL = re.compile(r"https?://\S+")
INTENTS = [
    ("x_post", X_URL),
    ("create_document", re.compile(r"\b(make|create|write|generate|save|export|draft|turn|put|give)\b.{0,80}(\b(docx|word doc(ument)?|document|markdown file|text file|csv|spreadsheet|html (page|file)|json file|pdf)\b|\.(md|txt|csv|json|html|docx)\b|\b(as|to|into) a (downloadable )?file\b|\bdownloadable\b)", re.I | re.S)),
    ("ascii_art", re.compile(r"\bascii\b", re.I)),
    ("web_weather", re.compile(r"\b(weather|forecast|temperature outside|is it (going to )?(rain|snow)|how (hot|cold) is it)\b", re.I)),
    ("web_news", re.compile(r"\b(news|headlines?|what happened (today|this week|yesterday))\b", re.I)),
    ("web_fetch", re.compile(r"\b(fetch|open|read|summari[sz]e|look at|check|what does|what's on|go to|visit)\b.{0,60}https?://", re.I | re.S)),
    ("read_file", re.compile(r"\b(read|open|show|summari[sz]e|look at|check|what('s| is| does)|quote)\b.{0,60}(\b(file|document|checklist)\b.{0,40}\b(you|i|we) (just )?(made|created|saved|wrote|uploaded)|[\w-]+\.(md|txt|csv|json|docx|pdf|xlsx|pptx|epub)\b)", re.I | re.S)),
    ("book_status", re.compile(r"\bbook(s)?\b.{0,30}\b(status|progress|downloads?)\b|\b(status|progress)\b.{0,30}\bbook", re.I)),
    ("book_search", re.compile(r"\b(book catalog|search (the )?(catalog|archive)|find (me )?(the |a )?book|anna'?s archive)\b", re.I)),
    ("calculator", re.compile(r"(\d[\d,.]*\s*(\*\*|[*x×/^+\-−%])\s*\(?\d)|\b(calculate|compute|square root|percent of|\d+\s*% of)\b", re.I)),
    ("get_datetime", re.compile(r"\bwhat('s| is)? (the )?(date|time|day)\b|\btoday'?s date\b|\bwhat time is it\b", re.I)),
]


def with_hint(msgs, tool):
    """A copy of the messages with "use this tool" added to the last user message."""
    out = list(msgs)
    note = "\n\n(Call the %s tool for this.)" % tool
    for i in range(len(out) - 1, -1, -1):
        if out[i].get("role") == "user":
            c = out[i].get("content")
            out[i] = dict(out[i], content=(c + [{"type": "text", "text": note}]) if isinstance(c, list) else str(c or "") + note)
            break
    return out


def forced_tool(text, offered):
    names = {t["function"]["name"] for t in offered}
    t = str(text or "")
    if t.startswith("/"):
        return None
    for name, rx in INTENTS:
        if name in names and rx.search(t):
            if name == "calculator" and len(re.findall(r"\d", t)) < 3:
                continue
            return name
    if "web_fetch" in names and _URL.search(t) and len(t) < 400:
        return "web_fetch"
    return None


TOOL_NOTE = ("\n\nTools: a tool result exists only when you call the tool in this turn. Never invent a file link, a download, "
             "weather, news, the contents of a web page, a book result, or the result of a calculation: call the tool. "
             "Earlier replies in this chat are not tool results. When a document is made, the page shows its download card; "
             "say it is ready by name. When a tool returns a number, give that number; do not redo or show the math yourself.")


TEXT_CALL = re.compile(r"<tool_call>\s*(.*?)\s*(?:</tool_call>|$)", re.S)


def calls_in_text(text: str) -> dict:
    """The model sometimes writes a tool call as plain text, which the engine passes on as the answer.
    Read both forms it uses: <function=name><parameter=key>value</parameter></function> and JSON."""
    found = {}
    for i, block in enumerate(TEXT_CALL.findall(text)):
        m = re.search(r"<function=([\w.-]+)>(.*?)(?:</function>|$)", block, re.S)
        if m:
            args = {k: v.strip() for k, v in re.findall(r"<parameter=([\w.-]+)>(.*?)(?:</parameter>|$)", m.group(2), re.S)}
            found[i] = {"id": "", "name": m.group(1), "args": json.dumps(args)}
            continue
        try:
            j = json.loads(block)
            found[i] = {"id": "", "name": j["name"], "args": json.dumps(j.get("arguments") or {})}
        except (ValueError, KeyError, TypeError):
            pass
    return {k: v for k, v in found.items() if v["name"] in TOOL_FUNCS}


def upstream(body: dict):
    LAST_USE[0] = time.time()
    conn = http.client.HTTPConnection(*UPSTREAM, timeout=600)
    conn.request("POST", "/v1/chat/completions", body=json.dumps(body),
                 headers={"Content-Type": "application/json"})
    return conn, conn.getresponse()



# ---------- /home: live readouts for the ghostifylab.com home page ----------
# The browser on ghostifylab.com calls chat.ghostifylab.com/home with its Cloudflare Access sign-in.
# Full readouts and controls only for the site admin arriving through the tunnel; everyone else gets the engine.
def _admins():
    # who gets the full home page, search and controls: one email per line in home-admins.txt (kept out of the repo)
    try:
        return {x.strip().lower() for x in open(os.path.join(HERE, "home-admins.txt"), encoding="utf-8") if "@" in x}
    except OSError:
        return set()


HOME_ADMINS = _admins()
HOME_ORIGIN = "https://ghostifylab.com"


def home_origin_ok(o):
    """The site and every ghostifylab subdomain (chat page, service bars) may use /home."""
    return o == HOME_ORIGIN or bool(o and o.startswith("https://") and o.endswith(".ghostifylab.com") and "/" not in o[8:])


# What the site tab is playing on its own device, so other ghostifylab pages can show and control it.
DEVICE = {}   # email -> {"np": {...}, "t": time, "cmds": [..]}
MBX = ("127.0.0.1", 1422)


def _local(method, host, port, path, body=None, headers=None, timeout=2.0):
    try:
        c = http.client.HTTPConnection(host, port, timeout=timeout)
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse(); data = r.read(); c.close()
        return r.status, data
    except OSError:
        return 0, b""


def _music():
    st, d = _local("GET", *MBX, "/nowplaying")
    if st != 200:
        return {"up": False}
    try:
        n = (json.loads(d) or {}).get("data") or {}
    except ValueError:
        return {"up": False}
    st2, d2 = _local("GET", *MBX, "/player/status")
    state = ""
    try:
        state = ((json.loads(d2) or {}).get("data") or {}).get("state", "") if st2 == 200 else ""
    except ValueError:
        pass
    return {"up": True, "state": state or ("playing" if n.get("playing") else "paused"), "title": n.get("title") or "", "artist": n.get("artist") or "",
            "album": n.get("album") or "", "duration": int(n.get("duration") or 0), "position": int(n.get("position") or 0), "at": int(time.time() * 1000),
            "url": n.get("url") or ""}


def _abs():
    tf = os.path.join(HERE, "abs-token.txt")
    if not os.path.exists(tf):
        return {"up": _local("GET", "127.0.0.1", 13378, "/status")[0] == 200, "token": False}
    tok = open(tf, encoding="utf-8").read().strip()
    h = {"Authorization": "Bearer " + tok}
    st, d = _local("GET", "127.0.0.1", 13378, "/api/me", headers=h, timeout=3)
    if st != 200:
        return {"up": st != 0, "token": True, "error": st}
    try:
        prog = [p for p in (json.loads(d).get("mediaProgress") or []) if not p.get("isFinished") and not p.get("hideFromContinueListening")]
    except ValueError:
        return {"up": True, "token": True}
    if not prog:
        return {"up": True, "token": True, "book": None}
    p = max(prog, key=lambda x: x.get("lastUpdate") or 0)
    st, d = _local("GET", "127.0.0.1", 13378, "/api/items/" + str(p.get("libraryItemId")), headers=h, timeout=3)
    meta = {}
    try:
        meta = (json.loads(d).get("media") or {}).get("metadata") or {} if st == 200 else {}
    except ValueError:
        pass
    dur, cur = float(p.get("duration") or 0), float(p.get("currentTime") or 0)
    return {"up": True, "token": True, "book": {"title": meta.get("title") or "", "author": meta.get("authorName") or "",
            "progress": float(p.get("progress") or 0), "left": max(0, int(dur - cur))}}


def _disk():
    import shutil
    try:
        u = shutil.disk_usage("D:\\")
        return {"used": u.used, "total": u.total}
    except OSError:
        return None


# Calibre's content server is on this PC at 1421 (the calibre.ghostifylab.com tunnel route) and can take
# several seconds to answer, so it is checked in the background and /home reports the last result.
CALIBRE = ("127.0.0.1", 1421)
_cal = {"st": None, "t": 0.0, "busy": False}


def _calibre_check(timeout=8):
    st = _local("GET", *CALIBRE, "/", timeout=timeout)[0]
    _cal.update(st="up" if 0 < st < 500 else "down", t=time.time(), busy=False)


def _calibre(now=False):
    if now:
        _calibre_check()
    elif not _cal["busy"] and time.time() - _cal["t"] > 30:
        _cal["busy"] = True
        threading.Thread(target=_calibre_check, daemon=True).start()
    return _cal["st"] or "unknown"


def _calibre_book():
    """Book last opened in a Calibre viewer, from the library's own last_read_positions table (read-only)."""
    import sqlite3
    try:
        cfg = os.path.join(os.environ.get("APPDATA", ""), "calibre", "global.py.json")
        lib = json.load(open(cfg, encoding="utf-8")).get("library_path") or ""
        db = sqlite3.connect("file:" + os.path.join(lib, "metadata.db").replace("\\", "/") + "?mode=ro", uri=True, timeout=2)
        try:
            r = db.execute("select l.book, l.format, l.pos_frac, l.epoch, b.title from last_read_positions l join books b on b.id = l.book "
                           "order by l.epoch desc limit 1").fetchone()
            if not r:
                return None
            au = [a for (a,) in db.execute("select a.name from books_authors_link x join authors a on a.id = x.author where x.book = ? order by x.id", (r[0],))]
        finally:
            db.close()
        return {"id": r[0], "format": r[1], "progress": float(r[2] or 0), "at": int((r[3] or 0) * 1000), "title": r[4],
                "author": " & ".join(au), "library": os.path.basename(lib.rstrip("\\/"))}
    except Exception:
        return None


def _cfg(name):
    try:
        return json.load(open(os.path.join(HERE, name), encoding="utf-8"))
    except Exception:
        return None


def _get_json(url, headers=None, timeout=4):
    import urllib.request
    r = urllib.request.Request(url, headers={"Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(r, timeout=timeout) as f:
        return json.load(f)


# ---- Plex (status only: up, what's playing, newest addition). Settings in plex.json {url, token}.
def _plex_label(m):
    if m.get("type") == "episode":
        return m.get("grandparentTitle") or m.get("title"), "S%sE%s · %s" % (m.get("parentIndex"), m.get("index"), m.get("title"))
    if m.get("type") == "season":
        return m.get("parentTitle") or m.get("title"), m.get("title")
    return m.get("title"), str(m.get("year") or "")


def _plex():
    c = _cfg("plex.json")
    if not c:
        return None
    h = {"X-Plex-Token": c["token"]}
    try:
        idn = _get_json(c["url"] + "/identity", h, 3)["MediaContainer"]
    except Exception:
        return {"up": False}
    out = {"up": True, "version": idn.get("version"), "machine": idn.get("machineIdentifier"), "streams": [], "recent": None}
    try:
        for m in _get_json(c["url"] + "/status/sessions", h, 3)["MediaContainer"].get("Metadata") or []:
            t, sub = _plex_label(m)
            out["streams"].append({"title": t, "sub": sub, "user": (m.get("User") or {}).get("title") or "",
                                   "state": (m.get("Player") or {}).get("state") or "", "progress": (m.get("viewOffset") or 0) / max(1, m.get("duration") or 1)})
        ra = _get_json(c["url"] + "/library/recentlyAdded?X-Plex-Container-Start=0&X-Plex-Container-Size=1", h, 3)["MediaContainer"].get("Metadata") or []
        if ra:
            t, sub = _plex_label(ra[0])
            out["recent"] = {"title": t, "sub": sub, "at": (ra[0].get("addedAt") or 0) * 1000, "key": ra[0].get("ratingKey")}
    except Exception:
        pass
    return out


# ---- Live search across services for the site's Jump box (admin only). Each source has a short time limit.
FILES_ROOT = "D:\\ARCHIVE_MASTER"   # what files.ghostifylab.com serves


def _s_files(q, admin=True):
    c = _cfg("everything.json")
    if not c:
        return []
    import base64, urllib.parse
    auth = "Basic " + base64.b64encode((c["user"] + ":" + c["pass"]).encode()).decode()
    # your own files only: skip Windows, installed programs and app data; friends see only the Files root
    scope = ' !"C:\\Windows\\" !"C:\\Program Files" !"C:\\ProgramData\\" !"\\AppData\\" !"$Recycle.Bin"' if admin else ' path:"%s\\"' % FILES_ROOT
    d = _get_json(c["url"] + "/?" + urllib.parse.urlencode({"search": q + scope, "json": 1, "count": 6, "path_column": 1}), {"Authorization": auth}, 3)
    out = []
    for r in d.get("results", []):
        full = os.path.join(r.get("path") or "", r.get("name") or "")
        inside = full.lower().startswith(FILES_ROOT.lower() + "\\")
        if not inside and not admin:
            continue
        item = {"src": "files", "title": r.get("name"), "sub": r.get("path")}
        if inside:
            rel = full[len(FILES_ROOT) + 1:].replace("\\", "/")
            item["url"] = "https://files.ghostifylab.com/files/" + urllib.parse.quote(rel) + ("/" if r.get("type") == "folder" else "")
            item["sub"] = "/" + rel.rsplit("/", 1)[0] if "/" in rel else "/"
        else:
            item["path"] = full
        out.append(item)
    return out


def _s_plex(q):
    c = _cfg("plex.json")
    if not c:
        return []
    import urllib.parse
    h = {"X-Plex-Token": c["token"]}
    mid = _get_json(c["url"] + "/identity", h, 3)["MediaContainer"].get("machineIdentifier")
    d = _get_json(c["url"] + "/hubs/search?" + urllib.parse.urlencode({"query": q, "limit": 4}), h, 3)
    out = []
    for hub in d["MediaContainer"].get("Hub") or []:
        if hub.get("type") not in ("movie", "show", "episode"):
            continue
        for m in hub.get("Metadata") or []:
            t, sub = _plex_label(m)
            out.append({"src": "plex", "title": t, "sub": sub, "url": "https://app.plex.tv/desktop/#!/server/%s/details?key=%%2Flibrary%%2Fmetadata%%2F%s" % (mid, m.get("ratingKey"))})
    return out[:6]


def _s_abs(q):
    tf = os.path.join(HERE, "abs-token.txt")
    if not os.path.exists(tf):
        return []
    import urllib.parse
    h = {"Authorization": "Bearer " + open(tf, encoding="utf-8").read().strip()}
    out = []
    for lib in _get_json("http://127.0.0.1:13378/api/libraries", h, 3).get("libraries", []):
        d = _get_json("http://127.0.0.1:13378/api/libraries/%s/search?%s" % (lib["id"], urllib.parse.urlencode({"q": q, "limit": 4})), h, 3)
        for b in d.get("book") or d.get("podcast") or []:
            it = b.get("libraryItem") or {}; md = ((it.get("media") or {}).get("metadata") or {})
            out.append({"src": "audiobooks", "title": md.get("title"), "sub": md.get("authorName") or md.get("author") or "",
                        "url": "https://audiobooks.ghostifylab.com/item/" + str(it.get("id"))})
        for au in d.get("authors") or []:
            out.append({"src": "audiobooks", "title": au.get("name"), "sub": "Author", "url": "https://audiobooks.ghostifylab.com/author/" + str(au.get("id"))})
        for se in d.get("series") or []:
            x = se.get("series") or se
            out.append({"src": "audiobooks", "title": x.get("name"), "sub": "Series", "url": "https://audiobooks.ghostifylab.com/library/%s/series/%s" % (lib["id"], x.get("id"))})
    return out[:6]


def _s_calibre(q):
    import sqlite3
    cfg = os.path.join(os.environ.get("APPDATA", ""), "calibre", "global.py.json")
    lib = json.load(open(cfg, encoding="utf-8")).get("library_path") or ""
    db = sqlite3.connect("file:" + os.path.join(lib, "metadata.db").replace("\\", "/") + "?mode=ro", uri=True, timeout=2)
    try:
        like = "%" + q.replace("%", "") + "%"
        rows = db.execute("select b.id, b.title, (select group_concat(a.name, ' & ') from books_authors_link x join authors a on a.id = x.author where x.book = b.id) "
                          "from books b where b.title like ? or b.author_sort like ? order by b.last_modified desc limit 6", (like, like)).fetchall()
    finally:
        db.close()
    name = os.path.basename(lib.rstrip("\\/"))
    return [{"src": "calibre", "title": t, "sub": a or "", "url": "https://calibre.ghostifylab.com/#book_id=%d&library_id=%s&panel=book_details" % (i, name)} for i, t, a in rows]


def _s_music(q):
    import urllib.parse
    st, d = _local("GET", *MBX, "/library/search?" + urllib.parse.urlencode({"q": q, "limit": 6}), timeout=3)
    if st != 200:
        return []
    d = json.loads(d).get("data")
    rows = d if isinstance(d, list) else (d or {}).get("tracks") or (d or {}).get("items") or (d or {}).get("results") or []
    out = []
    for r in rows[:6]:
        g = lambda *k: next((r.get(x) for x in k if r.get(x)), "")
        out.append({"src": "music", "title": g("title", "Title", "name"), "sub": " · ".join(x for x in (g("artist", "Artist"), g("album", "Album")) if x),
                    "play": g("url", "file", "filePath", "path", "fileUrl")})
    return out


_who = {}   # email -> (time, {"admin", "keys"}), asked from the access worker


def access_of(email):
    """Which ghostifylab services this person has, from the access worker (cached 5 minutes)."""
    email = (email or "").strip().lower()
    if not email:
        return None
    hit = _who.get(email)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    try:
        import urllib.parse
        key = open(os.path.join(HERE, "gl-shared.txt"), encoding="utf-8").read().strip()
        a = _get_json("https://access.ghostifylab.com/internal/services?e=" + urllib.parse.quote(email), {"X-GL-Key": key}, 4)
        info = {"admin": bool(a.get("admin")), "keys": list(a.get("keys") or [])}
    except Exception:
        return hit[1] if hit else None
    _who[email] = (time.time(), info)
    return info


def search_all(q, admin=True, keys=()):
    q = (q or "").strip()[:80]
    if len(q) < 2:
        return {"q": q, "results": []}
    src = {"music": _s_music, "audiobooks": _s_abs, "calibre": _s_calibre, "plex": _s_plex, "files": lambda x: _s_files(x, admin)}
    if not admin:   # only the services this person can open; Plex isn't one of them
        src = {k: f for k, f in src.items() if k in keys and k != "plex"}
    res, err = {}, {}
    def run(k, f):
        try:
            res[k] = f(q)
        except Exception as e:
            err[k] = type(e).__name__
    th = [threading.Thread(target=run, args=(k, f), daemon=True) for k, f in src.items()]
    for t in th: t.start()
    for t in th: t.join(4)
    out = [r for k in src for r in res.get(k, [])]
    if not admin:   # playing on the PC is the admin's; others open MusicBee's page
        for r in out:
            if r.get("play"):
                r.pop("play"); r["url"] = "https://music.ghostifylab.com/"
    return {"q": q, "results": out, "failed": sorted(err)}



# Replies run as jobs: the model keeps writing when the page closes, and the finished reply is saved
# into the chat it was asked in. The page's Stop cancels the job. Nothing here logs or keeps content
# beyond the reply itself, which goes only into that chat.
JOBS = {}            # chat id -> ReplyJob (the latest one for that chat)
JOBS_LOCK = threading.Lock()
CHAT_LOCKS = {}      # chat id -> lock, so the gateway's save and the page's PUT never overwrite each other


def chat_lock(cid):
    with JOBS_LOCK:
        return CHAT_LOCKS.setdefault(cid, threading.Lock())


class ReplyJob:
    def __init__(self, cid, who):
        self.cid, self.who = cid, who
        self.chunks, self.text, self.files = [], "", []
        self.status, self.headers, self.error = None, [], None
        self.done = self.cancelled = False
        self.cond = threading.Condition()
        self.started = time.time()
        self.n0 = None                  # stored message count when the job began (question already saved)

    # the parts of a request handler that Handler._chat uses
    def send_response(self, code, msg=None):
        self.status = code

    def send_header(self, k, v):
        self.headers.append((k, v))

    def end_headers(self):
        with self.cond:
            self.cond.notify_all()

    def reply(self, code, body, ctype):
        with self.cond:
            self.status, self.error, self.ctype = code, body, ctype
            self.cond.notify_all()

    @property
    def wfile(self):
        return self

    def flush(self):
        pass

    def write(self, b):
        if self.cancelled:
            raise OSError("cancelled")
        for line in b.split(b"\n"):
            line = line.strip()
            if not line.startswith(b"data:"):
                continue
            try:
                d = json.loads(line[5:].strip())
            except ValueError:
                continue
            if isinstance(d, dict):
                if d.get("gw_file"):
                    self.files.append(d["gw_file"])
                try:
                    self.text += d["choices"][0]["delta"].get("content") or ""
                except (KeyError, IndexError, TypeError, AttributeError):
                    pass
        with self.cond:
            self.chunks.append(b)
            self.cond.notify_all()

    def finish(self):
        with self.cond:
            self.done = True
            self.cond.notify_all()

    def reply_text(self):
        t = self.text
        for f in self.files:
            if f.get("rel") and f["rel"] not in t:
                t += "\n\n[%s](/file?p=%s)" % (f.get("name") or f["rel"].split("/")[-1], f["rel"].replace(" ", "%20"))
        return t


def save_unattended(job):
    """If the page did not save the reply (it was closed), add it to the stored chat."""
    time.sleep(4)                       # let a page that is still open save first
    if job.cancelled or not job.reply_text().strip() or CHAT_AEAD is None:
        return
    try:
        with chat_lock(job.cid):
            raw = chat_read(job.cid)
            if raw is None:
                return
            c = json.loads(raw)
            msgs = c.get("messages") or []
            if not msgs or msgs[-1].get("role") != "user":
                return                  # the page saved it
            if job.n0 is not None and len(msgs) != job.n0:
                return                  # the chat changed (a newer question); that job saves its own reply
            msgs.append({"role": "assistant", "content": job.reply_text()})
            c["messages"], c["updated"] = msgs, int(time.time() * 1000)
            chat_write(job.cid, json.dumps(c, ensure_ascii=False).encode("utf-8"))
        _chat_note("reply saved for a closed page")
    except Exception as e:
        _chat_note("unattended save error: %s" % type(e).__name__)

REPLIES = {}   # email -> {"running", "done", "seen"}; see Handler.chat


def replies_of(email):
    r = REPLIES.get((email or "local").lower())
    return {"writing": bool(r and r["running"] > 0), "unseen": bool(r and r["done"] > r["seen"])}


def home_data(admin, check=""):
    eng = current_engine()
    out = {"admin": admin, "engine": eng, "at": int(time.time() * 1000)}
    if not admin:
        return out
    res = {}
    jobs = {"music": _music, "abs": _abs, "disk": _disk, "book": _calibre_book, "plex": _plex,
            "calibre": lambda: _calibre(now=check == "calibre"),
            "files": lambda: _local("GET", "127.0.0.1", 8088, "/", timeout=2)[0]}
    th = [threading.Thread(target=lambda k=k, f=f: res.__setitem__(k, f()), daemon=True) for k, f in jobs.items()]
    for t in th: t.start()
    for t in th: t.join(9 if check else 4)
    out.update({"music": res.get("music"), "abs": res.get("abs"), "disk": res.get("disk"),
                "calibre": res.get("calibre") or "unknown", "book": res.get("book"), "plex": res.get("plex"),
                "files": "up" if 0 < (res.get("files") or 0) < 500 else "down"})
    return out


def home_act(a):
    act = a.get("act")
    if act in ("playpause", "next", "previous"):
        st, _ = _local("POST", *MBX, "/player/" + act, body=b"", headers={"Content-Length": "0"})
    elif act == "playnow":
        body = json.dumps({"url": str(a.get("url") or "")}).encode()
        st, _ = _local("POST", *MBX, "/queue/playnow", body=body, headers={"Content-Type": "application/json"})
    elif act == "seek":
        body = json.dumps({"position": int(a.get("position") or 0)}).encode()
        st, _ = _local("PUT", *MBX, "/player/position", body=body, headers={"Content-Type": "application/json"})
    else:
        return 400, {"error": "unknown action"}
    return (200, {"ok": True, "music": _music()}) if 0 < st < 300 else (502, {"error": "MusicBee didn't accept that (" + str(st) + ")"})

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "gateway"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def access_email(self):
        # Cloudflare injects this on every request that passed Access (chat app policy).
        return self.headers.get("Cf-Access-Authenticated-User-Email") or None

    def _via_tunnel(self) -> bool:
        # The Cloudflare tunnel connects to 127.0.0.1; LAN/Tailscale peers land on a
        # non-loopback local address. Loopback traffic is the tunnel (already behind
        # Access) or a local process, so it needs no manual key.
        try:
            local = self.connection.getsockname()[0]
        except Exception:
            local = ""
        return local in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def authed(self) -> bool:
        if self._via_tunnel():
            return True
        h = self.headers.get("Authorization", "")
        given = h[7:].strip() if h.lower().startswith("bearer ") else self.headers.get("x-api-key", "")
        if given == KEY:
            return True
        self.reply(401, b'{"error":"bad or missing API key"}', "application/json")
        return False

    def reply(self, code, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def home_reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if home_origin_ok(self.headers.get("Origin")):
            self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin"))
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def home_admin(self):
        email = (self.headers.get("Cf-Access-Authenticated-User-Email") or "").strip().lower()
        return self._via_tunnel() and email in HOME_ADMINS

    def do_GET(self):
        name = self.path.lstrip("/")
        if name in STATIC:
            with open(os.path.join(HERE, "web", STATIC[name][0]), "rb") as f:
                return self.reply(200, f.read(), STATIC[name][1])
        if self.path in ("/", "/index.html"):
            r = REPLIES.get((self.headers.get("Cf-Access-Authenticated-User-Email") or "local").lower())
            if r:   # opening the chat page counts as seeing its replies
                r["seen"] = time.time()
            with open(PAGE, "rb") as f:
                return self.reply(200, f.read(), "text/html; charset=utf-8")
        if self.path.startswith("/search?") or self.path.startswith("/__gl/search?"):
            if not self._via_tunnel():
                return self.home_reply(403, {"error": "sign in through ghostifylab"})
            from urllib.parse import urlparse, parse_qs
            q = (parse_qs(urlparse(self.path).query).get("q") or [""])[0]
            if self.home_admin():
                return self.home_reply(200, search_all(q))
            who = access_of(self.headers.get("Cf-Access-Authenticated-User-Email", ""))
            if not who or not who["keys"]:
                return self.home_reply(403, {"error": "no access"})
            return self.home_reply(200, search_all(q, who["admin"], who["keys"]))
        if self.path == "/home/queue":   # MusicBee's queue, so a browser can play it on its own device
            if not self._via_tunnel() and not self.authed():
                return
            if not self.home_admin():
                return self.home_reply(403, {"error": "admin only"})
            st, d = _local("GET", *MBX, "/queue?limit=200", timeout=4)
            try:
                q = json.loads(d).get("data") or {}
            except ValueError:
                q = {}
            if st != 200:
                return self.home_reply(502, {"error": "MusicBee didn't answer"})
            return self.home_reply(200, {"current": q.get("currentIndex", 0), "tracks": [
                {k: t.get(k) for k in ("url", "title", "artist", "album", "duration")} for t in q.get("tracks") or []]})
        if self.path in ("/home", "/home?check=calibre"):
            if not self._via_tunnel() and not self.authed():
                return
            adm = self.home_admin()
            d = home_data(adm, "calibre" if adm and self.path.endswith("=calibre") else "")
            d["replies"] = replies_of(self.headers.get("Cf-Access-Authenticated-User-Email"))
            dv = DEVICE.get((self.headers.get("Cf-Access-Authenticated-User-Email") or "local").lower())
            if adm and dv and dv["np"] and time.time() - dv["t"] < 15:
                d["device"] = dv["np"]
            return self.home_reply(200, d)
        if self.path == "/status":
            if self.authed():
                self.reply(200, json.dumps(status()).encode(), "application/json")
            return
        if self.path == "/tools":
            if not self.authed():
                return
            items = [{"name": t["function"]["name"], "description": t["function"]["description"]} for t in TOOLS]
            return self.reply(200, json.dumps({"tools": items, "obscura": obscura_ok()}).encode(), "application/json")
        if self.path == "/diagnose":
            if not self.authed():
                return
            return self.reply(200, json.dumps({"report": diagnose_text()}).encode(), "application/json")
        if self.path.split("?")[0] == "/file":
            if not self.authed():
                return
            from urllib.parse import parse_qs, urlparse, unquote
            rel = unquote((parse_qs(urlparse(self.path).query).get("p") or [""])[0])
            full, base = _safe_under_root(rel)
            if full is None or not os.path.isfile(full):
                return self.reply(404, b"not found", "text/plain")
            import mimetypes
            ext = os.path.splitext(full)[1].lower()
            ctype = {".md": "text/plain; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".csv": "text/plain; charset=utf-8",
                     ".json": "application/json; charset=utf-8", ".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8"}.get(ext) \
                or mimetypes.guess_type(full)[0] or "application/octet-stream"
            want_dl = "dl=1" in self.path or not (ctype.startswith(("text/", "image/", "application/json", "application/pdf", "audio/", "video/")))
            try:
                with open(full, "rb") as fh:
                    body = fh.read()
            except OSError:
                return self.reply(404, b"not found", "text/plain")
            name = os.path.basename(full)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "sandbox")      # a made page can't run scripts on this site
            self.send_header("Content-Disposition", "%s; filename*=UTF-8''%s" % ("attachment" if want_dl else "inline", urllib.parse.quote(name)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass
            return
        if self.path == "/book/status":
            if not self.authed():
                return
            try:
                code, r = _books("GET", "/status")
            except Exception as e:
                code, r = 502, {"error": "book service unreachable: %s" % type(e).__name__}
            return self.reply(code, json.dumps(r).encode(), "application/json")
        if self.path.startswith("/book/job?id="):
            if not self.authed():
                return
            try:
                code, r = _books("GET", "/job?id=" + self.path.split("=", 1)[1][:24])
            except Exception as e:
                code, r = 502, {"error": "book service unreachable: %s" % type(e).__name__}
            return self.reply(code, json.dumps(r).encode(), "application/json")
        if self.path.split("?")[0] == "/chat/job":
            if not self.authed():
                return
            from urllib.parse import parse_qs, urlparse
            cid = (parse_qs(urlparse(self.path).query).get("id") or [""])[0]
            who = (self.headers.get("Cf-Access-Authenticated-User-Email") or "local").lower()
            job = JOBS.get(cid)
            if not job or job.who != who or (job.done and time.time() - job.started > 3600):
                return self.reply(200, b'{"state":"none"}', "application/json")
            st = "stopped" if job.cancelled else "done" if job.done else "running"
            return self.reply(200, json.dumps({"state": st, "text": job.reply_text()}).encode(), "application/json")
        if self.path == "/chats":
            if not self.authed():
                return
            out = []
            for cid in chat_ids():
                try:
                    c = json.loads(chat_read(cid))
                    out.append({"id": c["id"], "title": c.get("title", ""), "updated": c.get("updated", 0)})
                except Exception:
                    pass
            out.sort(key=lambda c: c["updated"], reverse=True)
            return self.reply(200, json.dumps(out).encode(), "application/json")
        m = CHAT_ID.match(self.path)
        if m:
            if not self.authed():
                return
            try:
                raw = chat_read(m.group(1))
            except Exception:
                return self.reply(500, b'{"error":"chat could not be decrypted"}', "application/json")
            if raw is None:
                return self.reply(404, b'{"error":"no such chat"}', "application/json")
            return self.reply(200, raw, "application/json")
        if self.path.split("?")[0] == "/prompt":
            if not self.authed():
                return
            from urllib.parse import parse_qs, urlparse
            eng = (parse_qs(urlparse(self.path).query).get("engine") or [""])[0]
            if eng not in MODEL_BACKENDS:
                return self.reply(400, b'{"error":"unknown engine"}', "application/json")
            return self.reply(200, json.dumps({"engine": eng, "text": prompt_raw(eng)}).encode(), "application/json")
        if self.path.startswith("/v1/"):
            if self.authed():
                self.proxy(b"")
            return
        self.reply(404, b"not found", "text/plain")

    def do_PUT(self):
        data = self.body()
        m = CHAT_ID.match(self.path)
        if not m:
            return self.reply(404, b"not found", "text/plain")
        if not self.authed():
            return
        try:
            c = json.loads(data)
            c["id"] = m.group(1)
            c["messages"] = [{"role": x["role"], "content": str(x["content"])} for x in c.get("messages", [])
                             if x.get("role") in ("user", "assistant")]
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.reply(400, b'{"error":"bad chat"}', "application/json")
        if CHAT_AEAD is None:   # never fall back to writing plaintext
            return self.reply(503, b'{"error":"chat encryption unavailable"}', "application/json")
        with chat_lock(m.group(1)):
            chat_write(m.group(1), json.dumps(c, ensure_ascii=False).encode("utf-8"))
        self.reply(200, b'{"ok":true}', "application/json")

    def do_DELETE(self):
        m = CHAT_ID.match(self.path)
        if not m:
            return self.reply(404, b"not found", "text/plain")
        if not self.authed():
            return
        for p in (_enc_path(m.group(1)), _old_path(m.group(1))):
            try:
                os.remove(p)
            except OSError:
                pass
        self.reply(200, b'{"ok":true}', "application/json")

    def do_POST(self):
        data = self.body()
        if self.path in ("/home/act", "/home/np"):   # text/plain JSON so the browser sends it without a preflight
            o = self.headers.get("Origin")
            if (o is not None and not home_origin_ok(o)) or not self.home_admin():
                return self.home_reply(403, {"error": "not allowed"})
            try:
                a = json.loads(data or b"{}")
            except ValueError:
                return self.home_reply(400, {"error": "bad request"})
            d = DEVICE.setdefault((self.headers.get("Cf-Access-Authenticated-User-Email") or "local").lower(), {"np": None, "t": 0.0, "cmds": []})
            if self.path == "/home/np":   # the site tab reports; it gets back anything other pages asked it to do
                np_ = a.get("np")
                d["np"] = {k: np_.get(k) for k in ("title", "artist", "album", "playing", "pos", "dur")} if isinstance(np_, dict) else None
                d["t"] = time.time()
                cmds, d["cmds"] = d["cmds"], []
                return self.home_reply(200, {"cmds": cmds})
            if str(a.get("act", "")).startswith("dev-"):   # for the device playing in the site tab
                if a["act"] not in ("dev-toggle", "dev-next", "dev-prev"):
                    return self.home_reply(400, {"error": "unknown action"})
                d["cmds"] = (d["cmds"] + [a["act"][4:]])[-5:]
                return self.home_reply(200, {"ok": True, "queued": True})
            code, obj = home_act(a)
            return self.home_reply(code, obj)
        if self.path == "/book":   # /book slash command: best downloadable match goes straight to qBittorrent
            if not self.authed():
                return
            try:
                a = json.loads(data or b"{}")
                code, r = _books("POST", "/auto", {"q": str(a.get("query", "")), "lang": str(a.get("lang", "")),
                                                   "format": str(a.get("format", ""))}, timeout=60)
            except Exception as e:
                code, r = 502, {"error": "book service unreachable: %s" % type(e).__name__}
            return self.reply(code, json.dumps(r).encode(), "application/json")
        if self.path == "/obscura":
            if not self.authed():
                return
            try:
                what = json.loads(data or b"{}")
            except ValueError:
                return self.reply(400, b'{"error":"bad json"}', "application/json")
            return self.reply(200, json.dumps(obscura_command(what)).encode(), "application/json")
        if self.path.startswith("/upload"):
            if not self.authed():
                return
            from urllib.parse import urlparse, parse_qs
            nm = (parse_qs(urlparse(self.path).query).get("name") or ["file"])[0]
            if not data:
                return self.reply(400, b'{"error":"empty file"}', "application/json")
            return self.reply(200, json.dumps(save_upload(nm, data)).encode(), "application/json")
        if self.path == "/prompt":
            if not self.authed():
                return
            try:
                j = json.loads(data or b"{}")
                eng, text = j.get("engine"), j.get("text")
            except ValueError:
                eng, text = None, None
            if eng not in MODEL_BACKENDS or not isinstance(text, str):
                return self.reply(400, b'{"error":"engine + text required"}', "application/json")
            prompt_save(eng, text)
            if eng == current_engine():
                threading.Thread(target=warm, daemon=True).start()
            return self.reply(200, b'{"ok":true}', "application/json")
        if self.path == "/warm":
            if not self.authed():
                return
            return self.reply(200, json.dumps({"warming": warm_if_idle()}).encode(), "application/json")
        if self.path == "/engine":
            if not self.authed():
                return
            try:
                which = (json.loads(data or b"{}") or {}).get("engine")
            except ValueError:
                which = None
            if which not in MODEL_BACKENDS:
                return self.reply(400, b'{"error":"engine must be censored or regular"}', "application/json")
            threading.Thread(target=lambda: switch_engine(which), daemon=True).start()
            return self.reply(200, b'{"ok":true}', "application/json")
        if self.path == "/restart-model":
            if not self.authed():
                return
            if STATE["model_busy"]:
                return self.reply(409, b'{"error":"model is already starting or stopping"}', "application/json")
            which = current_engine() or STATE.get("engine") or "uncensored"

            def _restart():
                import time
                kill_model()
                time.sleep(2)
                switch_engine(which)
            threading.Thread(target=_restart, daemon=True).start()
            return self.reply(200, json.dumps({"ok": True, "engine": which}).encode(), "application/json")
        if self.path in ("/start", "/stop"):
            if not self.authed():
                return
            try:
                part = (json.loads(data or b"{}") or {}).get("part")
            except ValueError:
                part = None
            if part in ("speech", "voice"):
                fn = (lambda: start_part(part)) if self.path == "/start" else (lambda: stop_part(part))
            else:
                fn = start_package if self.path == "/start" else stop_package
            threading.Thread(target=fn, daemon=True).start()
            return self.reply(200, b'{"ok":true}', "application/json")
        if self.path == "/tts-stream":
            if not self.authed():
                return
            try:
                j = json.loads(data or b"{}")
            except ValueError:
                return self.reply(400, b'{"error":"bad json"}', "application/json")
            return self.stream_speech(speakable(str(j.get("text") or "")), str(j.get("voice") or "paul"))
        if self.path in ("/tts", "/v1/audio/speech"):
            if not self.authed():
                return
            try:
                j = json.loads(data or b"{}")
            except ValueError:
                return self.reply(400, b'{"error":"bad json"}', "application/json")
            return self.reply(200, synth(str(j.get("text") or j.get("input") or ""), str(j.get("voice") or "")), "audio/wav")
        if self.path == "/stt":
            if not self.authed():
                return
            try:
                return self.reply(200, transcribe(data), "application/json")
            except OSError as e:
                return self.reply(502, json.dumps({"error": "speech recognizer not reachable: %s" % e}).encode(), "application/json")
        if self.path == "/chat/stop":
            if not self.authed():
                return
            try:
                cid = str(json.loads(data or b"{}").get("id", ""))
            except (ValueError, AttributeError):
                cid = ""
            who = (self.headers.get("Cf-Access-Authenticated-User-Email") or "local").lower()
            job = JOBS.get(cid)
            if job and job.who == who and not job.done:
                job.cancelled = True
                with job.cond:
                    job.cond.notify_all()
            return self.reply(200, b'{"ok":true}', "application/json")
        if self.path.startswith("/v1/"):
            if not self.authed():
                return
            if self.path.startswith("/v1/chat/completions"):
                try:
                    req = json.loads(data or b"{}")
                except ValueError:
                    req = None
                if isinstance(req, dict) and not req.get("tools"):
                    return self.chat(req)
            return self.proxy(data)
        self.reply(404, b"not found", "text/plain")

    # Reply bookkeeping for the site's chat widget: counts only, per signed-in person, nothing about content.
    def chat(self, req: dict):
        cid = str(req.pop("chat_id", "") or "")
        who = (self.headers.get("Cf-Access-Authenticated-User-Email") or "local").lower()
        if req.get("stream") and re.fullmatch(r"[a-z0-9]{4,40}", cid):
            return self.chat_job(req, cid, who)
        r = REPLIES.setdefault(who, {"running": 0, "done": 0.0, "seen": 0.0})
        r["running"] += 1
        delivered = False
        try:
            out = self._chat(req)
            delivered = True
            return out
        finally:
            r["running"] -= 1
            r["done"] = time.time()
            if delivered:          # the page was there to show it
                r["seen"] = r["done"]

    def chat_job(self, req, cid, who):
        job = ReplyJob(cid, who)
        try:
            with chat_lock(cid):
                raw = chat_read(cid) if CHAT_AEAD is not None else None
            if raw is not None:
                job.n0 = len(json.loads(raw).get("messages") or [])
        except Exception:
            pass
        with JOBS_LOCK:
            prev = JOBS.get(cid)
            if prev and not prev.done:
                prev.cancelled = True           # a new question in the same chat replaces the old reply
            JOBS[cid] = job
        rep = REPLIES.setdefault(who, {"running": 0, "done": 0.0, "seen": 0.0})
        rep["running"] += 1
        state = {"delivered": False}

        def run():
            try:
                Handler._chat(job, req)
            except Exception as e:
                _chat_note("reply job error: %s" % type(e).__name__)
            finally:
                job.finish()
                rep["running"] -= 1
                rep["done"] = time.time()
                if state["delivered"]:
                    rep["seen"] = rep["done"]
                save_unattended(job)
        threading.Thread(target=run, daemon=True).start()
        self.follow(job, state)

    def follow(self, job, state=None, start=0):
        """Stream a job to this page from chunk `start`. If the page goes away, the job keeps running."""
        with job.cond:
            while job.status is None and job.error is None and not job.done:
                job.cond.wait(30)
        if job.error is not None or (job.done and job.status is None):
            return self.reply(job.status or 502, job.error or b'{"error":"no reply"}', getattr(job, "ctype", "application/json"))
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            i = start
            while True:
                with job.cond:
                    while i >= len(job.chunks) and not job.done:
                        job.cond.wait(15)
                    part, done = job.chunks[i:], job.done
                for b in part:
                    self.wfile.write(b)
                i += len(part)
                self.wfile.flush()
                if done and i >= len(job.chunks):
                    break
            if state is not None:
                state["delivered"] = True
        except OSError:
            pass                                  # page closed; the reply continues and is saved

    # chat with our system prompt and tools; tool calls are run here
    def _chat(self, req: dict):
        msgs = list(req.get("messages") or [])
        eng = current_engine()
        # Web search: honor the page toggle when sent; otherwise default off for Narrative, on elsewhere.
        wv = req.pop("web_search", None)
        web_pref = (eng != "narrative") if wv is None else bool(wv)
        sp = system_prompt(eng)
        if getattr(self, "cid", None):              # site chats always use the live engine's own prompt
            msgs = [m for m in msgs if m.get("role") != "system"]
        if sp and not any(m.get("role") == "system" for m in msgs):
            msgs.insert(0, {"role": "system", "content": sp})
        if msgs and msgs[0].get("role") == "system":
            msgs[0] = dict(msgs[0], content=str(msgs[0].get("content") or "") + TOOL_NOTE)
        else:
            msgs.insert(0, {"role": "system", "content": TOOL_NOTE.strip()})
        last_user = next((m.get("content") for m in reversed(msgs) if m.get("role") == "user"), "")
        if isinstance(last_user, list):
            last_user = " ".join(x.get("text", "") for x in last_user if isinstance(x, dict))
        stream = bool(req.get("stream"))
        started = False

        def sse(obj):
            nonlocal started
            if not started:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                started = True
            self.wfile.write(b"data: " + (obj if isinstance(obj, bytes) else json.dumps(obj).encode()) + b"\n\n")
            self.wfile.flush()

        seen = set()
        try:
            LAST = 6                                     # agent: up to six tool rounds, then answer
            for rnd in range(LAST + 1):
                offered = tools_for(web_pref)   # web tools follow the page toggle; agent tools are always on
                tools_on = bool(offered) and rnd < LAST
                if rnd == LAST and any(m.get("role") == "tool" for m in msgs):
                    msgs.append({"role": "user", "content": "Answer my question now from the results above, briefly. Do not call any tools."})
                body = dict(req, messages=msgs, stream=stream)
                if tools_on:
                    body["tools"] = offered
                    force = forced_tool(last_user, offered) if rnd == 0 else None
                    if force:
                        # The tool list stays the same every round. It sits at the start of the prompt, so swapping it
                        # made the model re-read the whole chat. The hint goes at the very end instead.
                        body["tool_choice"] = "required"
                        body["messages"] = with_hint(msgs, force)
                try:
                    conn, r = upstream(body)
                except OSError as e:
                    return self.reply(502, json.dumps({"error": "model server not reachable: %s" % e}).encode(), "application/json")
                if r.status != 200 and body.get("tool_choice"):     # server doesn't take tool_choice: offer the one tool only
                    r.read(); conn.close()
                    body.pop("tool_choice", None)
                    body["tools"] = [t for t in offered if t["function"]["name"] == force]
                    try:
                        conn, r = upstream(body)
                    except OSError as e:
                        return self.reply(502, json.dumps({"error": "model server not reachable: %s" % e}).encode(), "application/json")
                if r.status != 200:
                    err = r.read()
                    conn.close()
                    return self.reply(r.status, err, "application/json")
                content, calls, sent_any = "", {}, False
                if stream:
                    buf = b""
                    think_open = False
                    while True:
                        if getattr(self, "cancelled", False):
                            break
                        chunk = r.read1(8192)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            line = line.strip()
                            if not line.startswith(b"data:"):
                                continue
                            payload = line[5:].strip()
                            if payload == b"[DONE]":
                                continue
                            try:
                                d = json.loads(payload)["choices"][0].get("delta") or {}
                            except (ValueError, KeyError, IndexError):
                                continue
                            # some servers split thinking into reasoning_content when tools are offered: fold it back as <think>
                            rc = d.get("reasoning_content") or d.get("reasoning") or ""
                            if rc or (think_open and d.get("content")):
                                txt = ("" if think_open else "<think>") + rc if rc else ""
                                think_open = think_open or bool(rc)
                                if d.get("content") and think_open:
                                    txt += "</think>" + d["content"]; think_open = False
                                elif d.get("content"):
                                    txt += d["content"]
                                d = dict(d, content=txt); d.pop("reasoning_content", None); d.pop("reasoning", None)
                                payload = json.dumps({"choices": [{"index": 0, "delta": {"content": txt}}]}).encode()
                            for tc in d.get("tool_calls") or []:
                                c = calls.setdefault(tc.get("index", 0), {"id": "", "name": "", "args": ""})
                                c["id"] = tc.get("id") or c["id"]
                                fn = tc.get("function") or {}
                                c["name"] += fn.get("name") or ""
                                c["args"] += fn.get("arguments") or ""
                            if d.get("content"):
                                content += d["content"]
                                held = content.lstrip()
                                if held.startswith("<tool_call>"[:len(held)]) or held.startswith("<tool_call>"):
                                    continue          # may be a tool call written as text; decide at the end
                                if not sent_any and content != d["content"]:
                                    sse({"choices": [{"index": 0, "delta": {"content": content}}]})   # release held text
                                else:
                                    sse(payload)
                                sent_any = True
                    conn.close()
                    if think_open:                         # thinking ended straight into a tool call: close the tag
                        sse({"choices": [{"index": 0, "delta": {"content": "</think>"}}]}); content += "</think>"; think_open = False
                    if not calls and not sent_any and content.strip():
                        calls = calls_in_text(content) if tools_on else {}
                        if calls:
                            content = ""
                        elif "<tool_call>" in content:     # a call with no tools allowed: say so plainly
                            sse({"choices": [{"index": 0, "delta": {"content": "I couldn't settle that from the search results."}}]})
                        else:                              # it was just text after all
                            sse({"choices": [{"index": 0, "delta": {"content": content}}]})
                else:
                    j = json.loads(r.read())
                    conn.close()
                    m = j["choices"][0]["message"]
                    content = m.get("content") or ""
                    for i, tc in enumerate(m.get("tool_calls") or []):
                        calls[i] = {"id": tc.get("id", ""), "name": tc["function"]["name"], "args": tc["function"].get("arguments", "")}
                    if not calls and "<tool_call>" in content and tools_on:
                        calls = calls_in_text(content)
                        content = "" if calls else content
                    if not calls:
                        return self.reply(200, json.dumps(j).encode(), "application/json")
                if not calls or getattr(self, "cancelled", False):
                    break
                if rnd == LAST:
                    break
                tcs = [{"id": c["id"] or "call_%d" % i, "type": "function",
                        "function": {"name": c["name"], "arguments": c["args"]}} for i, c in sorted(calls.items())]
                msgs.append({"role": "assistant", "content": content, "tool_calls": tcs})
                for tc in tcs:
                    name, args = tc["function"]["name"], tc["function"]["arguments"] or "{}"
                    try:
                        what = json.loads(args)
                    except ValueError:
                        what = {}
                    sig = name + json.dumps(what, sort_keys=True)
                    if sig in seen:
                        result = "You already made this exact call. Do not repeat it. Answer now from what you have."
                    else:
                        seen.add(sig)
                        if stream:
                            label = " ".join(str(v) for v in what.values())
                            if name in ("web_fetch", "x_post"):
                                label = re.sub(r"^https?://(www\.)?", "", label).split("/")[0]
                            sse({"gw_status": "%s: %s" % (name.replace("web_", ""), label[:60])})
                        result = run_tool(name, args)
                        fm = re.search(r"\]\(/file\?p=([^)\s]+)\)", str(result))
                        if stream and fm:
                            rel = fm.group(1).replace("%20", " ")
                            sse({"gw_file": {"name": rel.split("/")[-1], "rel": rel}})
                    msgs.append({"role": "tool", "tool_call_id": tc["id"], "content": result})
            if stream:
                sse(b"[DONE]")
        except OSError:
            pass

    def stream_speech(self, text: str, voice: str = "paul"):
        """Raw 16-bit PCM as the voice makes it, so playback starts before the whole piece is done."""
        if not text:
            self.send_response(200)
            self.send_header("X-Sample-Rate", "24000")
            self.send_header("Content-Type", "audio/L16")
            self.end_headers()
            return
        try:
            conn = http.client.HTTPConnection(*POCKET, timeout=120)
            conn.request("POST", "/tts/stream", body=json.dumps({"text": text, "voice": voice}), headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            if r.status != 200:
                raise OSError("voice status %d" % r.status)
        except OSError:
            wav = synth(text, voice)                           # fallback: whole piece at once
            rate = int.from_bytes(wav[24:28], "little") if len(wav) > 44 else 24000
            self.send_response(200)
            self.send_header("X-Sample-Rate", str(rate))
            self.send_header("Content-Type", "audio/L16")
            self.end_headers()
            self.wfile.write(wav[44:])
            return
        self.send_response(200)
        self.send_header("X-Sample-Rate", r.getheader("X-Sample-Rate", "24000"))
        self.send_header("Content-Type", "audio/L16")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            while True:
                chunk = r.read1(16384)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except OSError:
            pass
        finally:
            conn.close()

    def proxy(self, data: bytes):
        conn = http.client.HTTPConnection(*UPSTREAM, timeout=600)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP and k.lower() != "authorization"}
        if data:
            headers["Content-Length"] = str(len(data))
        try:
            conn.request(self.command, self.path, body=data or None, headers=headers)
            r = conn.getresponse()
        except OSError as e:
            return self.reply(502, json.dumps({"error": "model server not reachable: %s" % e}).encode(), "application/json")
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.end_headers()
        try:
            while True:
                chunk = r.read1(8192)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    unthrottle([os.getpid()])
    if part_up("model"):
        threading.Thread(target=warm, daemon=True).start()
    # Home network (LAN): https on port 9443 with a self-signed certificate, so the microphone works there too.
    cert, keyf = os.path.join(HERE, "web", "lan-cert.pem"), os.path.join(HERE, "web", "lan-key.pem")
    if os.path.exists(cert) and os.path.exists(keyf):
        import ssl
        lan = ThreadingHTTPServer(("0.0.0.0", 9443), Handler)
        lan.daemon_threads = True
        sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sc.load_cert_chain(cert, keyf)
        lan.socket = sc.wrap_socket(lan.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=lan.serve_forever, daemon=True).start()
        print("home network https on port 9443", flush=True)
    # Same address everywhere: https://desktop.tail688ed1.ts.net also answers on the home network (port 443),
    # using the certificate Tailscale issues for that name. Home devices find it through a DNS entry on the router.
    tsc, tsk = os.path.join(HERE, "web", "ts-cert.pem"), os.path.join(HERE, "web", "ts-key.pem")

    def renew_ts_cert():
        subprocess.run([r"C:\Program Files\Tailscale\tailscale.exe", "cert", "--cert-file", tsc, "--key-file", tsk,
                        "desktop.tail688ed1.ts.net"], capture_output=True, timeout=120,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        renew_ts_cert()
    except Exception as e:
        sys.stderr.write("tailscale cert: %s\n" % e)
    if os.path.exists(tsc) and os.path.exists(tsk):
        import ssl
        import time as _t
        tsctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tsctx.load_cert_chain(tsc, tsk)
        try:
            home = ThreadingHTTPServer(("192.168.0.70", 443), Handler)
            home.daemon_threads = True
            home.socket = tsctx.wrap_socket(home.socket, server_side=True, do_handshake_on_connect=False)
            threading.Thread(target=home.serve_forever, daemon=True).start()
            print("home network https on 192.168.0.70:443 as desktop.tail688ed1.ts.net", flush=True)

            def keep_fresh():                     # Tailscale certificates last 90 days; check daily
                while True:
                    _t.sleep(86400)
                    try:
                        renew_ts_cert()
                        tsctx.load_cert_chain(tsc, tsk)
                    except Exception as e:
                        sys.stderr.write("cert renew: %s\n" % e)
            threading.Thread(target=keep_fresh, daemon=True).start()
        except OSError as e:
            sys.stderr.write("home https on 443 not started: %s\n" % e)
    if live_group() is not None:          # a model is already up (launcher or survived a restart)
        STATE["want_model"] = True
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        migrate_chats()
    except Exception as e:
        _chat_note("migration error: %s" % type(e).__name__)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.daemon_threads = True
    print("gateway on port %d, tools: %s" % (PORT, ", ".join(TOOL_FUNCS) or "none"), flush=True)
    srv.serve_forever()
