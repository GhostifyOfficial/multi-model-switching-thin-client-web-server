"""Pocket TTS (Kyutai) on 127.0.0.1:8095, CPU. Voices: Paul (built in) and any saved voices in D:\\AI\\pocket\\voices.

POST /tts         {"text": "...", "voice": "paul"} -> audio/wav (whole reply, for downloads)
POST /tts/stream  {"text": "...", "voice": "paul"} -> raw 16-bit mono PCM, sent as it is made (X-Sample-Rate header)
GET  /            health check
"""
import glob
import io
import json
import os
import threading
import wave
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np
import torch
from pocket_tts import TTSModel

torch.set_num_threads(4)          # leave the other cores to the language model
model = TTSModel.load_model()
RATE = model.sample_rate
VOICES = {"paul": model.get_state_for_audio_prompt("paul")}
for f in glob.glob(r"D:\AI\pocket\voices\*.safetensors"):   # cloned voices, saved by name
    VOICES[os.path.splitext(os.path.basename(f))[0].lower()] = model.get_state_for_audio_prompt(f)
VOICE = VOICES["paul"]
BASE_TEMP = model.temp
TEMPS = {"jon": 0.7}              # per-voice delivery: higher varies emphasis and timing more
LOCK = threading.Lock()


def _calibrate(state) -> float:
    """Each voice speaks at its own level; find a fixed gain that brings normal speech to about -16 dBFS."""
    a = model.generate_audio(state, "This short sentence sets the loudness, spoken at an ordinary, even pace.").numpy()
    rms = float(np.sqrt(np.mean(a.astype(np.float64) ** 2))) or 1e-4
    return min(10 ** (-16 / 20) / rms, 8.0)


GAINS = {}
for _n, _st in VOICES.items():
    model.temp = TEMPS.get(_n, BASE_TEMP)
    GAINS[_n] = _calibrate(_st)
model.temp = BASE_TEMP
GAIN = GAINS["paul"]


def shape(x, gain=None) -> np.ndarray:
    x = np.asarray(x, dtype=np.float32).reshape(-1) * (gain or GAIN)
    return 0.95 * np.tanh(x / 0.95)          # soft limit, no hard clipping


def pcm16(x) -> bytes:
    return (np.clip(x, -1, 1) * 32767).astype("<i2").tobytes()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps({"voices": sorted(VOICES), "rate": RATE}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        j = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        text = " ".join(str(j.get("text") or "").split())
        name = str(j.get("voice") or "paul").lower()
        name = name if name in VOICES else "paul"
        state, gain = VOICES[name], GAINS[name]
        if self.path == "/tts/stream":
            self.send_response(200)
            self.send_header("Content-Type", "audio/L16")
            self.send_header("X-Sample-Rate", str(RATE))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if not text:
                return
            started = False
            try:
                with LOCK:
                    model.temp = TEMPS.get(name, BASE_TEMP)
                    for chunk in model.generate_audio_stream(state, text):
                        x = shape(chunk.numpy(), gain)
                        if not started:                      # cut the silence before the first word
                            loud = np.flatnonzero(np.abs(x) > 0.02)
                            if not loud.size:
                                continue
                            x = x[max(0, loud[0] - int(RATE * 0.03)):]
                            started = True
                        self.wfile.write(pcm16(x))
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass                                          # the page stopped listening (interrupted)
            return
        audio = np.zeros(0, np.float32)
        if text:
            with LOCK:
                model.temp = TEMPS.get(name, BASE_TEMP)
                audio = shape(model.generate_audio(state, text).numpy(), gain)
            loud = np.flatnonzero(np.abs(audio) > 0.02)
            if loud.size:
                audio = audio[max(0, loud[0] - int(RATE * 0.03)): loud[-1] + int(RATE * 0.08)]
        buf = io.BytesIO()
        with wave.open(buf, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(RATE)
            w.writeframes(pcm16(audio))
        body = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "audio/wav")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 8095), H)
    srv.daemon_threads = True
    print("pocket tts ready on 8095, voices %s, rate %d" % (", ".join(sorted(VOICES)), RATE), flush=True)
    srv.serve_forever()
