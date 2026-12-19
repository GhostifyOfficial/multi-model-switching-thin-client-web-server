# Multi-model switching thin client

A small, self-hosted web client and gateway for talking to a local large language model
from a phone or any browser on your network. A single HTML page is the entire front end;
a Python gateway sits in front of the model and adds the pieces a bare inference server does
not provide — a system prompt, web-search tools, speech in and out, saved chats, and the
ability to switch which model backend is running without touching the page.

This repository contains the client and the gateway only. The inference engines, the speech
and voice services, and the model files are not included; you supply and configure them. The
sections below describe exactly what to install and which values to change.

## What is in the repository

| File | Purpose |
|------|---------|
| `voice_chat.html` | The thin client: chat with saved threads; per-prompt copy/edit/re-run; Markdown including tables; a collapsible "thought process" panel with the answer shown prominently; a settings panel (Chat and System tabs) with a thinking toggle, an engine selector, per-engine system-prompt editor, and on-demand voice/speech services with running indicators. It talks only to the gateway. |
| `voice_gateway.py` | The gateway: serves the page, proxies chat completions to whichever model is live, runs tool calls, and exposes control endpoints. Standard library only. |
| `pocket_server.py`, `kokoro_server.py` | Optional local text-to-speech back ends. |
| `websearch_mcp.py` | The web search, news, fetch and weather tools the gateway calls. |
| `system-prompt.txt` | Fallback system prompt. Per-engine overrides live in `prompts/<engine>.txt` and are editable from the page. |
| `tools/`, `*.vbs` | Optional Windows launchers to start everything at logon. |
| `web/` | Icons and the web app manifest. |

## How the pieces fit together

The gateway listens on one port and talks to several local services, each on its own port:

| Service | Default port | Provided by |
|---------|--------------|-------------|
| Gateway (serves the page, proxies chat) | 9932 | `voice_gateway.py` |
| Model (OpenAI-compatible) | 8091 | your inference engine (see below) |
| Speech to text | 8093 | whisper.cpp server (optional) |
| Text to speech | 8095 | Pocket TTS (optional); Kokoro on 8094 as a fallback |

Only the gateway and a model on 8091 are required. Speech and voice are optional and can be
started and stopped from the page.

## Requirements

- A machine that can run your chosen model locally, with enough RAM and, ideally, a GPU.
- A plain Python 3 interpreter for the gateway (standard library only — no packages needed).
- An OpenAI-compatible inference server that listens on `127.0.0.1:8091`. This project was
  built around three, selectable from the page: `vanilla` (a stock model served by one
  engine), `uncensored` (an abliterated build served by llama.cpp's `llama-server`), and
  `narrative` (a no-refusal storytelling model, also via `llama-server`). You can use any
  engine that speaks the OpenAI chat API, and define as many or as few as you like.
- For the uncensored/regular backend as configured: a recent **llama.cpp** build whose
  `llama-server` supports `--flash-attn`, `--reasoning-format`, `--chat-template-kwargs`,
  `--n-cpu-moe` and `--jinja`, plus the model files in GGUF form.
- Optional, for speech: a **whisper.cpp** server build and a whisper model plus a VAD model.
- Optional, for voice: **Pocket TTS**, **Kokoro**, or **Piper**, each with its own runtime and
  voice files.
- The launchers and a few gateway helpers are Windows-specific (see Platform notes).

Note on model licensing and provenance: choose and vet your own models. If you download
community GGUF builds, confirm the uploader and scan the files before serving them.

## Setup

1. **Place the files.** Put this repository somewhere stable, for example `D:\LLM`. The code
   currently assumes `D:\Gemma`; wherever you put it, update the paths listed in step 5.

2. **Create the API key.** The gateway reads its key from `api-key.txt` next to
   `voice_gateway.py`. Create that file with a single line containing a secret of your choice.
   It is listed in `.gitignore` and must never be committed. The page asks for this key on
   first load; you can also open the page once as `https://<host>/#key=YOURKEY` to store it.

3. **Set up the model backend(s) and edit `MODEL_BACKENDS`.** Near the top of
   `voice_gateway.py` is a `MODEL_BACKENDS` table whose entries (`vanilla`, `uncensored`,
   `narrative`) each have a launch `cmd`, a log file name, and an `alias`. Point the commands
   at your own engine and model files. The `alias` of each entry **must** match the model id
   that engine reports at `GET /v1/models`, because the gateway identifies the live engine by
   that id. Add, remove, or rename entries freely — the page's engine selector follows them.

4. **Optional — speech.** Install a whisper.cpp server and a model. Edit the `speech` entry in
   the `PARTS` table in `voice_gateway.py` to point at your `whisper-server` executable, your
   model file, and your VAD model. Leave it alone if you do not want microphone input.

5. **Optional — voice.** Install Pocket TTS, Kokoro, or Piper. Edit the `voice` entry in
   `PARTS` for your text-to-speech server, and review the Piper fallback paths (`PIPER`,
   `PIPER_VOICE`) and the host constants (`POCKET`, `KOKORO`) near the top of the file.

6. **Change the machine-specific paths.** Every absolute path in these files reflects the
   machine this was built on and needs adjusting:
   - `voice_gateway.py`: `PY315`, `STRATA_BIN`, `LLAMA_SERVER`, `CAND`, the `MODEL_BACKENDS`
     commands, the `PARTS` commands, `PIPER` / `PIPER_VOICE`, the certificate paths and the
     Tailscale executable path in the `__main__` block at the bottom.
   - `tools/start-ai.ps1`, `start-ai.vbs`, `start-gateway.vbs`, and any `start-*.ps1`/`.vbs`
     launchers you create: the Python path and the install directory.
   - Ports, if 8091/8093/8095/9932 clash with something else: the `UPSTREAM`, `WHISPER`,
     `KOKORO`, `POCKET` and `PORT` constants, and the `port` fields in `PARTS`.

7. **HTTPS, for microphone access.** Browsers only grant microphone access over HTTPS (or on
   `localhost`). The gateway opens a second listener on port 9443 using `web/lan-cert.pem` and
   `web/lan-key.pem` if those exist; generate a self-signed certificate with your machine's LAN
   IP and host names in the subject-alternative-name field and place it there. These key files
   are deliberately excluded from the repository.

8. **Optional — one address on LAN and remote.** Set the `GW_TS_HOST` and `GW_LAN_IP`
   environment variables to add a third HTTPS listener on a fixed LAN IP using a
   Tailscale-issued certificate, so the same URL works on your home network and over your
   tailnet. Left unset, that listener is skipped. This requires Tailscale and a DNS or hosts
   entry pointing the name at your LAN IP.

9. **Choose which services start.** An optional `components.txt` next to `voice_gateway.py`
   lists the parts a launch should bring up, space-separated, for example `model speech`. If it
   is absent, all parts are considered enabled. The page hides controls for anything that is not
   running, and offers to start speech or voice on demand from the System tab.

10. **Run it.** Start your model engine on 8091, then run `python voice_gateway.py`. Open
    `http://<host>:9932/` (or the HTTPS port) in a browser, enter the API key, and you are
    connected. On Windows you can use the included launchers and desktop shortcuts to start
    everything hidden at logon instead.

## Model switching

The gateway knows the back ends defined in `MODEL_BACKENDS` (by default `vanilla`,
`uncensored`, and `narrative`). `POST /engine` with `{"engine":"<name>"}` stops whatever is
running on 8091 and starts the chosen one, reporting progress through `GET /status`
(`model_busy`, then the live `engine`). Only one model is resident at a time, since a single
consumer GPU rarely holds two.
The page's System tab drives this and shows a "Starting…" then "Live" state. The desktop
launchers do the same thing: each one sets `components.txt`, makes sure the gateway is running,
and asks it to switch to one engine.

## Control endpoints

All require the `Authorization: Bearer <key>` header except the page itself.

- `GET /status` — state of the model, speech and voice, the enabled set, and the live engine.
- `POST /engine {"engine":...}` — switch the model backend.
- `GET /prompt?engine=<name>` / `POST /prompt {"engine":...,"text":...}` — read or save that
  engine's system prompt (stored at `prompts/<engine>.txt`); edited from the page's System tab.
- `POST /start` / `POST /stop` — bring the enabled services up or down; add `{"part":"speech"}`
  or `{"part":"voice"}` to act on one service.
- `POST /v1/chat/completions` — chat; the gateway adds the system prompt and tools and runs any
  tool calls. Pass `chat_template_kwargs` to control thinking mode per request.
- `/tts`, `/tts-stream`, `/stt`, `/chats` — voice out, streamed voice out, speech in, saved chats.

## Configuration summary

Environment variables, all optional:

- `GATEWAY_PORT` — main listen port (default 9932).
- `GW_TS_HOST`, `GW_LAN_IP` — set both to add the fixed-LAN-IP HTTPS listener described above.

The API key lives in `api-key.txt` (not included). Each engine's system prompt lives in
`prompts/<engine>.txt` (falling back to `system-prompt.txt`) and is editable from the page.
The model, speech and voice commands live in the `MODEL_BACKENDS` and `PARTS` tables in
`voice_gateway.py`.

## Agent tools, slash commands, and self-heal

Beyond the web tools, the model can call a few always-available tools during a turn
(`get_datetime`, `calculator`, `read_file` — the last sandboxed to `agent-files/`), over a
loop of up to six tool rounds. A web-search toggle on the page gates the web tools per request.

The page understands slash commands typed in the message box, run without the model:
`/help`, `/tools`, `/clear`, `/engine v|u|n`, `/web on|off`, `/diagnose`, and — when the
optional [obscura](https://github.com/h4ckf0r0day/obscura) browser is installed at
`D:\AI\obscura\obscura.exe` — `/fetch <url>`, `/save "url"`, and
`/scrape [image|audio|video|all] "url"`. If obscura is present it also serves as an automatic
fallback when a normal `web_fetch` is blocked or returns nothing.

A small watchdog thread keeps one known-good action autonomous: if a model was wanted and the
backend goes unreachable (crash/OOM) while not mid-switch, it relaunches the last engine. A
manual shutdown clears that intent so it is not fought. `/diagnose` gathers a status + log
snapshot and asks the model to interpret it; it proposes fixes rather than applying them.

## Platform notes

The gateway's HTTP, proxying and tool logic are portable, but a few helpers are written for
Windows and would need adapting elsewhere: the process-management calls (`taskkill`,
`Get-CimInstance`), the EcoQoS "unthrottle" helper that uses the Win32 API through `ctypes`,
and all of the `.vbs` / `.ps1` launchers. On another operating system you would replace those
with the local equivalents and run `voice_gateway.py` directly.

## Security notes

This is meant to run on a private network or tailnet, not to be exposed to the public internet.
The gateway's `web_fetch` tool retrieves any URL the model requests, which is worth keeping in
mind when choosing a model and deciding whether to enable the web tools — an uncensored model
will follow instructions embedded in a fetched page more readily than a stock one. Keep the API
key secret, keep the TLS private keys out of version control, and prefer a private tailnet over
port-forwarding.
