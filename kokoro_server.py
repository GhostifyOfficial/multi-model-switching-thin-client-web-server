"""Kokoro-82M text-to-speech on 127.0.0.1:8094 (CPU). POST /tts {"text": "...", "voice": "am_michael"} -> audio/wav."""
import io
import json
import threading
import wave
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np
from kokoro_onnx import Kokoro

DIR = r"D:\AI\kokoro"
kokoro = Kokoro(DIR + r"\kokoro-v1.0.onnx", DIR + r"\voices-v1.0.bin")
VOICES = {"am_michael", "bm_lewis"} & set(kokoro.get_voices())
LOCK = threading.Lock()


def loud(x):
    # Kokoro speaks at about -24 dBFS. Raise speech to about -14 dBFS and round off peaks so nothing clips.
    x = np.asarray(x, dtype=np.float32)
    # cut the silence Kokoro adds before and after each piece, keeping a short natural gap
    loud_idx = np.flatnonzero(np.abs(x) > 0.02)
    if loud_idx.size:
        pad = int(24000 * 0.04)
        x = x[max(0, loud_idx[0] - pad): loud_idx[-1] + pad * 2]
    rms = float(np.sqrt(np.mean(x * x))) or 1e-6
    peak = float(np.max(np.abs(x))) or 1e-6
    # aim for about -16 dBFS, but never push peaks more than about 4 dB into the limiter
    x = x * min(10 ** (-16 / 20) / rms, 1.6 * 0.95 / peak, 8.0)
    return 0.95 * np.tanh(x / 0.95)                       # soft limit: near-linear below half scale, no hard clipping


def to_wav(samples, rate) -> bytes:
    pcm = (np.clip(loud(samples), -1, 1) * 32767).astype("<i2").tobytes()
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm)
    return buf.getvalue()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps(sorted(VOICES)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        j = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        text = str(j.get("text") or "").strip()
        voice = j.get("voice") if j.get("voice") in VOICES else "am_michael"
        speed = float(j.get("speed") or 1.0)
        if text:
            with LOCK:
                samples, rate = kokoro.create(text, voice=voice, speed=speed, lang="en-us")
            body = to_wav(samples, rate)
        else:
            body = b""
        self.send_response(200)
        self.send_header("Content-Type", "audio/wav")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    kokoro.create("Ready.", voice="am_michael", lang="en-us")
    print("kokoro ready on 8094,", len(VOICES), "voices", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 8094), H).serve_forever()
