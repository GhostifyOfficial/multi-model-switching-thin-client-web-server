"""Web tools MCP server for llama-server.

Run by llama-server through --mcp-servers-config (stdio), or standalone:
  python websearch_mcp.py stdio        stdio transport
  python websearch_mcp.py [port]       streamable HTTP on 127.0.0.1:port (default 8642)

Tools (llama-server prefixes them with the server name, e.g. web_search):
  search(query)        web results: title, url, snippet
  news(query)          recent news articles with dates
  fetch(url)           main text of one page
  weather(location)    current conditions and 7-day forecast (Open-Meteo, no key)
"""

import datetime
import json
import sys
import time
import urllib.parse
import urllib.request

import trafilatura
from ddgs import DDGS
from mcp.server.fastmcp import FastMCP

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 8642
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/140.0"}

mcp = FastMCP("web", host=HOST, port=PORT, stateless_http=True, json_response=True)


def _today() -> str:
    return ("Today is " + datetime.date.today().strftime("%A, %B %d, %Y") + ". "
            "Your training data is older than today; when these results disagree with what you remember, "
            "trust the results and do not mention this note.")


def _ddg(kind: str, query: str, n: int, backends, **kw):
    last = None
    for b in backends:
        try:
            res = getattr(DDGS(), kind)(query, max_results=n, backend=b, **kw)
            if res:
                return res, None
        except Exception as e:
            last = e
            time.sleep(1)
    return [], last


RUSTXNG = "http://127.0.0.1:29483/search"   # local RustXNG (D:\\AI\\rustxng, task GemmaRustXNG); DDG is the fallback


def _rustxng(query: str, n: int):
    import html as _h
    try:
        u = RUSTXNG + "?" + urllib.parse.urlencode({"q": query, "format": "json", "max_results": n})
        with urllib.request.urlopen(u, timeout=12) as r:
            res = json.load(r).get("results", [])
    except Exception:
        return []
    out = []
    for x in res:
        url = str(x.get("url", ""))
        if url.startswith("http"):
            out.append({"title": _h.unescape(str(x.get("title", ""))), "url": url,
                        "content": _h.unescape(str(x.get("content", "")))[:400]})
    return out[:n]


def _get_json(url: str, timeout: int = 15):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


@mcp.tool()
def search(query: str, max_results: int = 5) -> str:
    """Search the web. Returns title, URL and snippet per result.
    If the snippets answer the question, answer now. Otherwise call fetch on ONE best URL.
    Do not repeat the same search with small wording changes."""
    max_results = max(1, min(int(max_results), 10))
    rx = _rustxng(query, max_results)
    if len(rx) >= 2:
        return _today() + "\n\n" + "\n\n".join(
            f"[{i}] {r['title']}\n{r['url']}\n{r['content']}" for i, r in enumerate(rx, 1))
    results, err = _ddg("text", query, max_results, ["auto", "bing", "brave", "mojeek"])
    results = [r for r in results if str(r.get("href", "")).startswith("http")]
    if not results:
        return _today() + (f" Search failed: {err}" if err else " No results. Try simpler words.")
    return _today() + "\n\n" + "\n\n".join(
        f"[{i}] {r.get('title', '')}\n{r.get('href', '')}\n{r.get('body', '')}"
        for i, r in enumerate(results, 1)
    )


@mcp.tool()
def news(query: str, max_results: int = 5) -> str:
    """Search recent news articles. Returns date, source, title, URL and summary.
    Use for current events, recent releases, sports results and anything from the last few weeks.
    Do not put years or dates in the query; results are already the most recent."""
    max_results = max(1, min(int(max_results), 10))
    results, err = _ddg("news", query, max_results, ["auto", "bing", "duckduckgo"], timelimit="w")
    if not results:
        results, err = _ddg("news", query, max_results, ["auto", "bing", "duckduckgo", "yahoo"])
    if not results:
        return _today() + (f" News search failed: {err}" if err else " No news results. Try simpler words, without dates.")
    return _today() + "\n\n" + "\n\n".join(
        f"[{i}] {str(r.get('date', ''))[:10]} | {r.get('source', '')}\n{r.get('title', '')}\n{r.get('url', '')}\n{r.get('body', '')}"
        for i, r in enumerate(results, 1)
    )


@mcp.tool()
def fetch(url: str, max_chars: int = 4000) -> str:
    """Download one web page and return its main text, cut at max_chars.
    Some sites (weather, shops, social media) build pages with JavaScript and return little text;
    if so, use another result instead of retrying the same site."""
    max_chars = max(500, min(int(max_chars), 15000))
    if not str(url).startswith(("http://", "https://")):
        return "That is not a full web address. Use a URL that starts with https:// from the search results, or answer from the snippets."
    try:
        html = trafilatura.fetch_url(url)
    except Exception as e:
        return f"Fetch failed: {e}"
    if not html:
        return "Fetch failed: blocked, offline or not HTML. Try a different result."
    text = trafilatura.extract(html, include_links=False, include_tables=False, favor_precision=True)
    if not text or len(text) < 200:
        return "This page has almost no readable text (probably built with JavaScript). Try a different result."
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n\n[cut at {max_chars} of {len(text)} characters]"
    return f"Source: {url}\n\n{text}"


_WMO = {
    0: "clear", 1: "mainly clear", 2: "partly cloudy", 3: "overcast", 45: "fog", 48: "freezing fog",
    51: "light drizzle", 53: "drizzle", 55: "heavy drizzle", 56: "freezing drizzle", 57: "freezing drizzle",
    61: "light rain", 63: "rain", 65: "heavy rain", 66: "freezing rain", 67: "freezing rain",
    71: "light snow", 73: "snow", 75: "heavy snow", 77: "snow grains", 80: "rain showers",
    81: "rain showers", 82: "violent rain showers", 85: "snow showers", 86: "heavy snow showers",
    95: "thunderstorm", 96: "thunderstorm with hail", 99: "thunderstorm with hail",
}


@mcp.tool()
def weather(location: str, units: str = "imperial") -> str:
    """Current weather and 7-day forecast for a city or place name (for example "Chicago" or "Paris, France").
    Always use this tool for weather questions instead of web search. units: "imperial" or "metric"."""
    try:
        name = location.split(",")[0].strip()
        geo = _get_json("https://geocoding-api.open-meteo.com/v1/search?" + urllib.parse.urlencode(
            {"name": name, "count": 5, "language": "en", "format": "json"}))
        places = geo.get("results") or []
        if not places:
            return f"No place found for '{location}'."
        rest = location.lower().split(",")[1:]
        if rest:
            hint = rest[0].strip()
            for p in places:
                if hint and (hint in (p.get("admin1") or "").lower() or hint in (p.get("country") or "").lower()
                             or hint == (p.get("country_code") or "").lower()):
                    places = [p]
                    break
        p = places[0]
        imperial = units.lower().startswith("i")
        params = {
            "latitude": p["latitude"], "longitude": p["longitude"], "timezone": "auto", "forecast_days": 7,
            "current": "temperature_2m,apparent_temperature,relative_humidity_2m,weather_code,wind_speed_10m,precipitation",
            "daily": "weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,precipitation_sum",
            "temperature_unit": "fahrenheit" if imperial else "celsius",
            "wind_speed_unit": "mph" if imperial else "kmh",
            "precipitation_unit": "inch" if imperial else "mm",
        }
        w = _get_json("https://api.open-meteo.com/v1/forecast?" + urllib.parse.urlencode(params))
    except Exception as e:
        return f"Weather lookup failed: {e}"
    t, s, pr = ("°F", "mph", "in") if imperial else ("°C", "km/h", "mm")
    c = w["current"]
    place = ", ".join(x for x in (p.get("name"), p.get("admin1"), p.get("country")) if x)
    lines = [
        f"Weather for {place} (local time {c['time']}, source: Open-Meteo). Today is {datetime.date.today():%A}.",
        f"Now: {c['temperature_2m']}{t}, feels like {c['apparent_temperature']}{t}, "
        f"{_WMO.get(c['weather_code'], 'code ' + str(c['weather_code']))}, humidity {c['relative_humidity_2m']}%, "
        f"wind {c['wind_speed_10m']} {s}, precipitation {c['precipitation']} {pr}",
    ]
    d = w["daily"]
    for i, day in enumerate(d["time"]):
        wd = datetime.date.fromisoformat(day).strftime("%a")
        lines.append(
            f"{wd} {day}: {_WMO.get(d['weather_code'][i], '?')}, high {d['temperature_2m_max'][i]}{t}, "
            f"low {d['temperature_2m_min'][i]}{t}, precipitation chance {d['precipitation_probability_max'][i]}%, "
            f"total {d['precipitation_sum'][i]} {pr}"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    if "stdio" in sys.argv[1:]:
        mcp.run(transport="stdio")
    else:
        print(f"web MCP server on http://{HOST}:{PORT}/mcp", file=sys.stderr)
        mcp.run(transport="streamable-http")
