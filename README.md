# Multi-model switching thin client

A small, self-hosted web client and gateway for talking to a local large language model
from a phone or any browser on your network. A single HTML page is the entire front end;
a Python gateway sits in front of the model and adds the pieces a bare inference server
does not provide — a system prompt, web-search tools, speech in and out, saved chats, and
the ability to switch which model backend is running without touching the page.

## What it is

- **`voice_chat.html`** — the thin client. One self-contained file: chat, saved threads,
  a settings panel (Chat and System tabs), streamed text-to-speech, microphone input,
  a thinking-mode toggle, and an engine selector. It talks only to the gateway.
- **`voice_gateway.py`** — the gateway (default port 9932). It serves the page, proxies
  `/v1/chat/completions` to whichever model is live on `127.0.0.1:8091`, runs tool calls
  itself, and exposes small control endpoints (`/status`, `/start`, `/stop`, `/engine`).
- **`pocket_server.py`, `kokoro_server.py`** — local text-to-speech back ends.
- **`websearch_mcp.py`** — the web-search, news, fetch and weather tools the gateway calls.
- **`system-prompt.txt`** — the prompt prepended to each conversation.
- **`tools/`, `*.vbs`** — optional Windows launchers to start everything hidden at logon.

## How the model switching works

The gateway knows two back ends, both expected to listen on `127.0.0.1:8091`:

- **`censored`** — a stock model served by an external engine.
- **`regular`** — an uncensored build served by `llama-server` (llama.cpp).

`POST /engine {"engine":"censored"|"regular"}` stops whatever is running and starts the
chosen one, reporting progress through `/status` (`model_busy`, then the live `engine`).
The page's System tab drives this and shows a "Starting…" then "Live" state. Define the
back-end commands in the `MODEL_BACKENDS` table near the top of `voice_gateway.py`.

## Components and speech

Speech recognition and text-to-speech run as separate services the gateway can start and
stop on demand (`POST /start` / `/stop` with `{"part":"speech"|"voice"}`). A profile file,
`components.txt`, lists which services a launch should bring up; the page hides controls
for anything that is not running, so a text-only session carries no unused voice or mic UI.

## Configuration

The gateway reads a few environment variables; all are optional:

- `GATEWAY_PORT` — main listen port (default `9932`).
- `GW_TS_HOST`, `GW_LAN_IP` — set both to add a second HTTPS listener on a fixed LAN IP
  using a Tailscale-issued certificate, so one address works on both your LAN and your
  tailnet. Left unset, that listener is skipped.

The API key is read at runtime from `api-key.txt` (not included; create your own). The
file paths in the launchers and the `MODEL_BACKENDS` table are specific to the machine this
was built on and will need adjusting for another setup.

## Security notes

This is meant to run on a private network or tailnet, not to be exposed to the public
internet. The gateway's `web_fetch` tool will retrieve any URL the model requests, which is
worth keeping in mind when choosing a model and deciding whether to enable the web tools.
