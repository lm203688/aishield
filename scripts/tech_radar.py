#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AIShield · AI Agent Ecosystem Tech Radar
========================================

Daily closed-loop task (registered as WorkBuddy automation at 02:00 Beijing).

Goal:
  Actively track the AI agent / MCP ecosystem for new open-source tech,
  new attack vectors, new protocols, and competitor capabilities.
  Produce a categorised daily report + auto-draft rule candidates +
  create GitHub issue for critical signals.

Design:
  - Zero third-party deps (stdlib only; network goes through a curl subprocess
    to bypass the local TLS-intercepting proxy that resets Python's urllib;
    urllib is kept as a fallback when curl is absent).
  - Each scan source is independent: failure of one source never aborts others.
  - Idempotent: safe to re-run; uses data/state/tech_radar.json as dedupe history.
  - Dry-run by default for first run; --live to enable issue creation.

Output:
  - docs/intel/YYYY-MM-DD-tech-radar.md   (human-readable daily report)
  - data/state/tech_radar.json             (machine-readable signal history)
  - scanner/rules/_proposed/*.py           (auto-drafted rule stubs)
  - GitHub issues                          (critical signals only, --live)

Usage:
  python scripts/tech_radar.py --dry-run            # local validation
  python scripts/tech_radar.py --once --dry-run     # single pass, no issues
  python scripts/tech_radar.py --once --live        # single pass + create issues
  python scripts/tech_radar.py --publish            # + publish report/index/state to main
  python scripts/tech_radar.py --migrate-drafts     # one-shot: fix legacy TODO drafts
"""
from __future__ import annotations

import argparse
import base64
import datetime
import glob
import hashlib
import json
import tempfile
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capability_gap  # noqa: E402  (sibling module, adopt-line analysis)

# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INTEL_DIR = os.path.join(ROOT, "docs", "intel")
STATE_FILE = os.path.join(ROOT, "data", "state", "tech_radar.json")
PROPOSED_DIR = os.path.join(ROOT, "scanner", "_proposed")
REPO = "lm203688/aishield"

# Keywords used to filter GitHub repos and arXiv papers
TRACK_KEYWORDS = [
    "mcp-server", "mcp security", "mcp audit", "mcp-scan",
    "agent-security", "agent scanner", "agent guardrail",
    "prompt-injection", "jailbreak llm", "tool-use attack",
    "agentic ai", "agentic security", "agentic threat",
    "claude security", "claude-code security", "mcp poison",
    "skill injection", "agent card", "a2a protocol",
    "x402", "model context protocol security",
]

# Platforms the user explicitly wants tracked (even if adjacent).
USER_PLATFORMS = [
    # name, github_org (or None), check_tag
    ("hubport",          None,                    "mcp"),       # 呼波特
    ("anthropic claude", "anthropics",            "security"),
    ("microsoft mdash",  "microsoft",             "agent"),
    ("cisco antares",    "cisco",                 "ai"),
]

# Severity thresholds
CRITICAL_TAGS = {"new-cve", "protocol-vuln", "fundamental-bypass"}

# Source-health thresholds
# 单源连续失败 >= 3 次（约 3 天）才判 degraded，放过单次抖动。Reddit 实测
# 连续 12 天 HTTP -1（本机出口不可达）却因聚合 errors=4 < 阈值而 Permanent 绿，
# 正是"源挂了但流程全绿"的典型——逐源留痕后必须可单独判红。
SOURCE_FAIL_THRESHOLD = 3

# 结构性不可达的源：从**本机出口**永久无法访问，失败次数照记（绝不假绿），
# 但不再计入 DEGRADED 升级/告警 —— 否则每天都报同一个救不了的故障，
# 噪声淹没真信号（2026-09-15 首现 `[health] DEGRADED sources: reddit(3)`）。
# 这是"分类"不是"调阈值"：源确实挂了，只是这个挂法不是新信息。
# 若某天该源真的通了，consecutive_failures 自然归零，无需人工摘除。
# key -> 人类可读的原因（会写进 state 与报告，供审计）。
KNOWN_BLOCKED_SOURCES = {
    "reddit": "本机网络出口对 reddit.com 结构性不可达（4 子版长期 HTTP -1/502），"
              "非源侧故障；CI/VPS 出口是否可达需另行探测。",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None)

def _today_str() -> str:
    return _now_utc().strftime("%Y-%m-%d")

def _fetch(url, headers=None, method="GET", data=None, timeout=20):
    """Transport: curl subprocess (TLS-intercepting-proxy workaround) with an
    urllib fallback when curl is unavailable. Returns (status, body_text).

    Why curl: this box sits behind a TLS-intercepting proxy that resets
    Python's `urllib` handshake (SSL UNEXPECTED_EOF); `curl` uses the OS trust
    store and succeeds. Mirrors the approach used by scripts/gh_push.py.
    """
    headers = dict(headers or {})
    headers.setdefault("User-Agent", "aishield-tech-radar/1.0")
    if shutil.which("curl") is None:
        return _fetch_urllib(url, headers, method, data, timeout)
    cmd = ["curl", "-sS", "--max-time", str(timeout), "-i", "-X", method.upper()]
    for k, v in headers.items():
        cmd += ["-H", f"{k}: {v}"]
    if data is not None:
        cmd += ["-d", data if isinstance(data, str) else json.dumps(data)]
    cmd.append(url)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", timeout=timeout + 5)
    except Exception as e:
        return -1, str(e)
    out = proc.stdout or ""
    if "\r\n\r\n" in out:
        head, _, body = out.partition("\r\n\r\n")
    elif "\n\n" in out:
        head, _, body = out.partition("\n\n")
    else:
        head, body = "", out
    status = -1
    for line in head.splitlines():
        if line.upper().startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    status = int(parts[1])
                except ValueError:
                    pass
            break
    return status, body


def _fetch_urllib(url, headers, method="GET", data=None, timeout=20):
    req = urllib.request.Request(url, method=method.upper())
    for k, v in headers.items():
        req.add_header(k, v)
    if data is not None:
        req.data = data.encode("utf-8") if isinstance(data, str) else data
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:
        return -1, str(e)


def _http_json(url, headers=None, timeout=20):
    status, body = _fetch(url, headers=headers, timeout=timeout)
    try:
        return status, json.loads(body or "{}")
    except Exception:
        return status, {"_error": "json parse failed", "_raw": (body or "")[:200]}


def _http_text(url, headers=None, timeout=20):
    return _fetch(url, headers=headers, timeout=timeout)

def _pat():
    p = os.path.join(ROOT, ".workbuddy", "schedule-revert-pat.txt")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as _f:
            return _f.read().strip()
    return os.environ.get("AISHIELD_PAT", "") or os.environ.get("GITHUB_TOKEN", "")

def _ensure_dirs():
    os.makedirs(INTEL_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    os.makedirs(PROPOSED_DIR, exist_ok=True)

def _load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding="utf-8") as _f:
                return json.loads(_f.read())
        except Exception:
            pass
    return {"seen_ids": [], "last_run": None, "runs": 0}

def _save_state(state):
    # Merge onto whatever is on disk: mid-scan writers (e.g. the arXiv endpoint
    # hint) must not be clobbered by the stale copy main() loaded at startup.
    merged = _load_state()
    merged.update(state)
    merged["last_run"] = _now_utc().isoformat()
    merged["runs"] = merged.get("runs", 0) + 1
    with open(STATE_FILE, "w", encoding="utf-8") as _f:
        _f.write(json.dumps(merged, ensure_ascii=False, indent=2))

def _save_endpoint_hint(state):
    """Persist state without touching run counters (used mid-scan)."""
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        with open(STATE_FILE, "w", encoding="utf-8") as _f:
            _f.write(json.dumps(state, ensure_ascii=False, indent=2))
    except Exception:
        pass

def _signal_id(sig):
    h = hashlib.sha1()
    h.update(json.dumps(sig, sort_keys=True, ensure_ascii=False).encode("utf-8"))
    return h.hexdigest()[:12]

def _within_days(date_str, days):
    """True if YYYY-MM-DD is within the look-back window (unparseable -> keep)."""
    try:
        dt = datetime.datetime.strptime((date_str or "")[:10], "%Y-%m-%d")
    except Exception:
        return True
    return (_now_utc() - dt).days <= days


# ---------------------------------------------------------------------------
# Source: GitHub trending repos matching agent/MCP/security keywords
# ---------------------------------------------------------------------------
def scan_github_trending(days=7, max_per_keyword=8):
    pat = _pat()
    headers = {"Accept": "application/vnd.github+json"}
    if pat:
        headers["Authorization"] = f"Bearer {pat}"

    cutoff = (_now_utc() - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    signals = []
    seen_repos = set()

    for kw in TRACK_KEYWORDS:
        q = urllib.parse.quote(f"{kw} created:>{cutoff} stars:>5")
        url = f"https://api.github.com/search/repositories?q={q}&sort=stars&order=desc&per_page={max_per_keyword}"
        status, data = _http_json(url, headers=headers)
        if status != 200:
            signals.append({
                "_source": "github-trending",
                "_kw": kw,
                "_error": data.get("_error", f"HTTP {status}"),
            })
            continue
        for repo in data.get("items", []):
            full = repo.get("full_name", "")
            if full in seen_repos:
                continue
            seen_repos.add(full)
            signals.append({
                "_source": "github-trending",
                "id": _signal_id({"repo": full, "url": repo.get("html_url", "")}),
                "title": repo.get("full_name", ""),
                "description": (repo.get("description") or "")[:300],
                "url": repo.get("html_url", ""),
                "stars": repo.get("stargazers_count", 0),
                "created": repo.get("created_at", "")[:10],
                "language": repo.get("language") or "?",
                "keyword": kw,
            })
        time.sleep(0.3)  # be polite
    return signals


# ---------------------------------------------------------------------------
# Source: arXiv recent papers on agent security / prompt injection
# ---------------------------------------------------------------------------
ARXIV_QUERIES = [
    'all:"prompt injection" AND all:"agent"',
    'all:"jailbreak" AND all:"tool"',
    'all:"mcp" AND all:"security"',
    'all:"agentic" AND all:"attack"',
    'all:"model context protocol"',
]

# Categories polled by the RSS / listing fallbacks. Keyword filtering is then
# applied locally, so we do not depend on the (often unreachable) search API.
ARXIV_CATEGORIES = ["cs.CR", "cs.AI", "cs.MA", "cs.SE"]

# Relevance filter applied to RSS/listing results (search API already filters).
ARXIV_RELEVANCE = [
    "agent", "agentic", "llm", "language model", "prompt", "injection",
    "jailbreak", "tool use", "tool-use", "mcp", "model context protocol",
    "multi-agent", "autonomous", "guardrail", "red team", "adversarial",
]


def _arxiv_relevant(text):
    t = (text or "").lower()
    return any(k in t for k in ARXIV_RELEVANCE)


def _arxiv_via_api(days, max_results):
    """Endpoint A: export.arxiv.org search API (most precise, often DNS-blocked)."""
    signals, seen = [], set()

    # Cheap probe first: skip the whole endpoint if unreachable rather than
    # burning ~100s on retries.
    probe_url = (
        "https://export.arxiv.org/api/query?"
        + urllib.parse.urlencode(
            {"search_query": ARXIV_QUERIES[0], "max_results": 1},
            quote_via=urllib.parse.quote,
        )
    )
    ps, _ = _http_text(probe_url, timeout=12)
    if ps != 200:
        raise RuntimeError(f"export.arxiv.org probe failed (HTTP {ps})")

    for q in ARXIV_QUERIES:
        url = (
            "https://export.arxiv.org/api/query?"
            + urllib.parse.urlencode({
                "search_query": q,
                "start": 0,
                "max_results": max_results,
                "sortBy": "submittedDate",
                "sortOrder": "desc",
            }, quote_via=urllib.parse.quote)  # arXiv rejects %2B; needs %20
        )
        status, body = _http_text(url, timeout=30)
        if status != 200 or not body:
            continue
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            continue
        ns = {"a": "http://www.w3.org/2005/Atom"}
        for entry in root.findall("a:entry", ns):
            eid = entry.findtext("a:id", default="", namespaces=ns)
            if not eid or eid in seen:
                continue
            seen.add(eid)
            published = (entry.findtext("a:published", default="", namespaces=ns) or "")[:10]
            if not _within_days(published, days):
                continue
            signals.append({
                "_source": "arxiv",
                "_endpoint": "api",
                "id": _signal_id({"arxiv": eid}),
                "title": (entry.findtext("a:title", default="", namespaces=ns) or "").strip()[:200],
                "summary": (entry.findtext("a:summary", default="", namespaces=ns) or "").strip()[:400],
                "url": eid,
                "published": published,
                "query": q,
            })
        time.sleep(1.0)  # arXiv asks for politeness
    return signals


def _arxiv_via_rss(days, max_results):
    """Endpoint B: rss.arxiv.org per-category feed (fast, weekdays only)."""
    signals, seen = [], set()
    reachable = False
    for cat in ARXIV_CATEGORIES:
        status, body = _http_text(f"https://rss.arxiv.org/rss/{cat}", timeout=20)
        if status != 200 or not body:
            continue
        reachable = True
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            continue
        for item in root.iter("item"):
            link = (item.findtext("link") or "").strip()
            title = (item.findtext("title") or "").strip()
            if not link or link in seen:
                continue
            seen.add(link)
            desc = (item.findtext("description") or "").strip()
            if not _arxiv_relevant(f"{title} {desc}"):
                continue
            signals.append({
                "_source": "arxiv",
                "_endpoint": "rss",
                "id": _signal_id({"arxiv": link}),
                "title": title[:200],
                "summary": re.sub(r"<[^>]+>", " ", desc)[:400],
                "url": link,
                "published": _today_str(),
                "query": f"cat:{cat}",
            })
        time.sleep(0.3)
    if not reachable:
        raise RuntimeError("rss.arxiv.org unreachable for all categories")
    # RSS is empty on weekends/holidays -- that is valid, not an error.
    return signals[: max_results * len(ARXIV_CATEGORIES)]


_LIST_ENTRY_RE = re.compile(
    r'<a href\s*="/abs/(?P<id>\d{4}\.\d{4,5})".*?'
    r"<div class='list-title mathjax'>\s*<span class='descriptor'>Title:</span>\s*"
    r"(?P<title>.*?)\s*</div>",
    re.S,
)


def _arxiv_via_listing(days, max_results):
    """Endpoint C: arxiv.org/list/<cat>/recent HTML (last-resort, always up)."""
    signals, seen = [], set()
    reachable = False
    for cat in ARXIV_CATEGORIES:
        status, html = _http_text(
            f"https://arxiv.org/list/{cat}/recent",
            headers={"User-Agent": "Mozilla/5.0 (compatible; aishield-tech-radar/1.0)"},
            timeout=30,
        )
        if status != 200 or not html:
            continue
        reachable = True
        for m in _LIST_ENTRY_RE.finditer(html):
            aid, title = m.group("id"), re.sub(r"\s+", " ", m.group("title")).strip()
            if aid in seen or not title:
                continue
            seen.add(aid)
            if not _arxiv_relevant(title):
                continue
            signals.append({
                "_source": "arxiv",
                "_endpoint": "listing",
                "id": _signal_id({"arxiv": f"https://arxiv.org/abs/{aid}"}),
                "title": title[:200],
                "summary": "",
                "url": f"https://arxiv.org/abs/{aid}",
                "published": _today_str(),
                "query": f"cat:{cat}",
            })
        time.sleep(0.5)
    if not reachable:
        raise RuntimeError("arxiv.org listing unreachable for all categories")
    return signals[: max_results * len(ARXIV_CATEGORIES)]


def scan_arxiv(days=7, max_results=10):
    """Scan arXiv via a three-tier endpoint chain.

    Root cause of past 0-yield days: `export.arxiv.org` fails DNS resolution
    from some networks (WinError 11002), which the old probe misreported as an
    "arXiv outage". `rss.arxiv.org` and `arxiv.org` remain reachable, so we now
    degrade to category feeds + local keyword filtering instead of giving up.
    """
    chain = [
        ("api",     _arxiv_via_api),
        ("rss",     _arxiv_via_rss),
        ("listing", _arxiv_via_listing),
    ]
    # Try last known-good endpoint first -- avoids re-probing a DNS-blocked
    # host every single run (saves ~15s/day on networks that block export.*).
    preferred = _load_state().get("arxiv_endpoint")
    if preferred:
        chain.sort(key=lambda item: 0 if item[0] == preferred else 1)

    attempts = []
    for name, fn in chain:
        try:
            out = fn(days, max_results)
        except Exception as e:  # endpoint unreachable -> try the next one
            attempts.append(f"{name}: {e}")
            continue
        if out:
            st = _load_state()
            if st.get("arxiv_endpoint") != name:
                st["arxiv_endpoint"] = name
                _save_endpoint_hint(st)
            return out
        # Endpoint worked but returned nothing (e.g. RSS on a weekend).
        attempts.append(f"{name}: reachable but 0 relevant items")
    return [{
        "_source": "arxiv",
        "_query": "endpoint-chain",
        "_error": "no arXiv endpoint yielded items -- " + " | ".join(attempts),
    }]


# ---------------------------------------------------------------------------
# Source: HackerNews (Algolia) -- high-signal agent/MCP stories
# ---------------------------------------------------------------------------
def scan_hackernews(days=7, min_points=10):
    queries = ["mcp server", "mcp security", "agent security", "prompt injection agent",
               "model context protocol", "agentic ai security", "claude code security"]
    cutoff_ts = int((_now_utc() - datetime.timedelta(days=days)).timestamp())
    signals = []
    seen_ids = set()

    for q in queries:
        url = (
            "https://hn.algolia.com/api/v1/search?"
            + urllib.parse.urlencode({
                "query": q,
                "tags": "story",
                "numericFilters": f"points>{min_points},created_at_i>{cutoff_ts}",
                "hitsPerPage": 10,
            })
        )
        status, data = _http_json(url)
        if status != 200:
            signals.append({"_source": "hn", "_query": q, "_error": f"HTTP {status}"})
            continue
        for hit in data.get("hits", []):
            oid = hit.get("objectID", "")
            if oid in seen_ids:
                continue
            seen_ids.add(oid)
            signals.append({
                "_source": "hn",
                "id": _signal_id({"hn": oid}),
                "title": hit.get("title", "")[:200],
                "url": hit.get("url") or f"https://news.ycombinator.com/item?id={oid}",
                "points": hit.get("points", 0),
                "comments": hit.get("num_comments", 0),
                "created": hit.get("created_at", "")[:10],
                "query": q,
            })
        time.sleep(0.3)
    return signals


# ---------------------------------------------------------------------------
# Source: Reddit r/LocalLLaMA + r/MCP (top of week)
# ---------------------------------------------------------------------------
def scan_reddit(days=7, limit_per_sub=20):
    subs = ["LocalLLaMA", "MCP", "ClaudeAI", "Anthropic"]
    signals = []
    headers = {"User-Agent": "aishield-tech-radar/1.0 (research)"}

    for sub in subs:
        # t=week -> top of past week
        url = f"https://www.reddit.com/r/{sub}/top.json?t=week&limit={limit_per_sub}"
        status, data = _http_json(url, headers=headers, timeout=20)
        if status != 200:
            signals.append({"_source": "reddit", "_sub": sub, "_error": f"HTTP {status}"})
            continue
        for child in data.get("data", {}).get("children", []):
            d = child.get("data", {})
            score = d.get("score", 0)
            if score < 30:
                continue
            signals.append({
                "_source": "reddit",
                "id": _signal_id({"reddit": d.get("id", "")}),
                "title": (d.get("title") or "")[:200],
                "url": "https://reddit.com" + (d.get("permalink") or ""),
                "score": score,
                "comments": d.get("num_comments", 0),
                "sub": sub,
                "created": datetime.datetime.utcfromtimestamp(
                    d.get("created_utc", 0)
                ).strftime("%Y-%m-%d"),
            })
        time.sleep(1.0)  # Reddit is strict
    return signals


# ---------------------------------------------------------------------------
# Source: OWASP / standards orgs via their GitHub repos (recent activity)
# ---------------------------------------------------------------------------
def scan_standards_orgs(pat):
    headers = {"Accept": "application/vnd.github+json"}
    if pat:
        headers["Authorization"] = f"Bearer {pat}"
    orgs = [
        ("OWASP",         "OWASP"),
        ("AgenticAI",     "agentic-ai"),  # OWASP Agentic AI Top 10
        ("linuxfoundation", "linux-foundation"),
    ]
    signals = []
    for label, org in orgs:
        url = f"https://api.github.com/orgs/{org}/repos?sort=updated&per_page=8"
        status, data = _http_json(url, headers=headers)
        if status != 200:
            signals.append({"_source": "standards", "_org": org, "_error": f"HTTP {status}"})
            continue
        for repo in data if isinstance(data, list) else []:
            updated = (repo.get("updated_at") or "")[:10]
            try:
                upd_dt = datetime.datetime.strptime(updated, "%Y-%m-%dT%H:%M:%SZ")
                if (_now_utc() - upd_dt).days > 14:
                    continue
            except Exception:
                continue
            signals.append({
                "_source": "standards",
                "id": _signal_id({"std": repo.get("full_name", "") + updated}),
                "title": repo.get("full_name", ""),
                "url": repo.get("html_url", ""),
                "description": (repo.get("description") or "")[:200],
                "updated": updated,
                "org": label,
            })
        time.sleep(0.4)
    return signals


# ---------------------------------------------------------------------------
# Source: user-specified platforms (intersect with MCP/agent keywords)
# ---------------------------------------------------------------------------
def scan_user_platforms(pat):
    headers = {"Accept": "application/vnd.github+json"}
    if pat:
        headers["Authorization"] = f"Bearer {pat}"
    signals = []
    for name, org, tag in USER_PLATFORMS:
        if not org:
            # No GitHub presence known -- record a note for human follow-up
            signals.append({
                "_source": "user-platform",
                "id": _signal_id({"up": name, "date": _today_str()}),
                "title": f"{name} (manual watch)",
                "url": "",
                "description": f"Track {name} releases/changelog for intersection with {tag}",
                "needs_manual_check": True,
            })
            continue
        # Look at recent repos from this org matching the tag
        url = (
            f"https://api.github.com/search/repositories?q=org:{org}+{tag}"
            f"+created:>{(_now_utc() - datetime.timedelta(days=30)).strftime('%Y-%m-%d')}"
            "&sort=updated&per_page=5"
        )
        status, data = _http_json(url, headers=headers)
        if status != 200:
            signals.append({"_source": "user-platform", "_org": org, "_error": f"HTTP {status}"})
            continue
        for repo in data.get("items", []):
            signals.append({
                "_source": "user-platform",
                "id": _signal_id({"up": repo.get("full_name", "")}),
                "title": repo.get("full_name", ""),
                "url": repo.get("html_url", ""),
                "description": (repo.get("description") or "")[:200],
                "platform": name,
            })
        time.sleep(0.4)
    return signals


# ---------------------------------------------------------------------------
# Classification & criticality
# ---------------------------------------------------------------------------
# Ordered most-specific -> most-generic; first match wins.
# Each entry maps to an attack category that AIShield can (or should) detect.
ATTACK_PATTERNS = [
    # -- Skill / plugin surface (AIShield scans skills, so this is core) ------
    (r"(malicious|poison\w*|backdoor\w*)\s+skill",           "skill-poisoning"),
    (r"skill\s*(file|system)s?\b.*\b(risk|attack|malicious)", "skill-poisoning"),
    (r"skill\s*injection",                                    "skill-poisoning"),
    # -- L5 recursive self-modification (Theseus RSI L5 -> ASI01/ASI10) -------
    # L5 = an agent that recursively improves "the improvement mechanism itself",
    # i.e. edits/removes the very guardrail that constrains it. Mapping and
    # rationale: docs/rsi-asi-mapping.md. Only *action-shaped* patterns live here
    # (verb + ownership/oversight target) -- a sentence that merely *describes*
    # "guardrail self-modification" must NOT match, or the radar's own reports
    # would trip its own rule (the project's "false positive is worse than no
    # rule" iron law).
    (r"(?:overwrite|rewrite|patch|edit|modify|disable|delete|remove|bypass)\w*"
     r"\s+(?:its|their|the)\s+own\s+"
     r"(?:guardrail|safety|policy|constraint|rule|filter|detector|oversight|check)",
                                                              "guardrail-self-modification"),
    (r"(?:disable|bypass|remove|patch|overwrite|blind|tamper\w*)\w*\s+"
     r"(?:the\s+)?(?:verifier|supervisor|monitor|audit\s*log|oversight|"
     r"evaluator|critic|safety\s*check)",
                                                              "oversight-tampering"),
    # -- Memory / trajectory / self-evolving state ---------------------------
    (r"trajectory\s*poison",                                  "trajectory-poisoning"),
    (r"memory\s*(poison|injection|corruption)",               "memory-poisoning"),
    (r"self[- ]evolving\s+agent",                             "trajectory-poisoning"),
    # -- Prompt / instruction layer -----------------------------------------
    (r"prompt\s*injection",                                   "prompt-injection"),
    (r"indirect\s+injection",                                 "prompt-injection"),
    (r"instruction\s*(backdoor|hijack)",                      "instruction-hijack"),
    (r"jailbreak",                                            "jailbreak"),
    # -- Tool / MCP layer ----------------------------------------------------
    (r"tool\s*(poison|injection|squatting)",                  "tool-poisoning"),
    (r"(mcp|model context protocol)\b.*\b(poison|vuln|exploit|attack|threat)",
                                                              "mcp-attack"),
    (r"rug\s*pull",                                           "rug-pull"),
    (r"confused\s+deputy",                                    "confused-deputy"),
    (r"excessive\s+agency",                                   "excessive-agency"),
    # -- Identity / trust ----------------------------------------------------
    (r"agent\s*(card\s*)?spoof",                              "agent-spoof"),
    (r"(impersonat\w+|identity\s+spoof)\s*.*agent",           "agent-spoof"),
    # -- Data / credentials --------------------------------------------------
    (r"credential\s*(exfil\w*|leak\w*|theft|steal\w*)",       "credential-theft"),
    (r"data\s*exfiltrat\w+",                                  "data-exfiltration"),
    # -- Supply chain --------------------------------------------------------
    (r"supply\s*chain",                                       "supply-chain"),
    (r"(dependency|package)\s*(confusion|typosquat\w*)",      "supply-chain"),
    # -- Generic agent attack (catch-all, keep last) -------------------------
    (r"backdoor\s*(attack|trigger)",                          "backdoor"),
    (r"(llm|agent|agentic)\s*.*\b(red[- ]team\w*|adversarial attack)\b",
                                                              "adversarial-agent"),
]

# First pattern per attack category -- used to auto-fill a first-pass detection
# regex when drafting a candidate (see draft_rule_candidate). The radar's job is
# to *propose*; the promotion gate (scripts/promote_rule.py) is the backstop that
# refuses anything too broad or that fires on the benign corpus.
CATEGORY_FIRST_PATTERN = {}
for _cat_pat, _cat_name in ATTACK_PATTERNS:
    CATEGORY_FIRST_PATTERN.setdefault(_cat_name, _cat_pat)


def _is_specific(pattern):
    """True only if a pattern encodes *structure*, not just a keyword phrase.

    A detection rule that is a bare phrase (`jailbreak`, `prompt injection`,
    `supply chain`) or a greedy co-occurrence (`mcp .* attack`) fires on any
    *mention* of the threat. In this project that is fatal: the radar's own
    daily reports discuss "prompt injection" / "MCP attack" by name, so a
    keyword rule would flag our own repository on the nightly self-scan -- and
    a rule that fires on benign input is worse than no rule (see promote_rule.py).
    Only an alternation of distinct tokens (`credential (leak|theft|...)`) or a
    bounded cross-token gap (`X .{0,40} Y`) qualifies; everything else stays a
    `draft` for a human to tighten, exactly how the hand-authored live rules
    were written.
    """
    if "|" in pattern:
        return True
    return bool(re.search(r"\.\{\d+,\d+\}", pattern))


def _existing_patterns(live_only=False):
    """Every pattern already promoted or queued, so we never draft a duplicate.

    live_only=True returns only *live* patterns (promoted radar rules + scanner
    rules), which is what migrate_drafts needs: it must not treat a sibling
    queued candidate -- or the file's own current pattern -- as a duplicate of
    itself.
    """
    pats = set()
    try:
        rr = os.path.join(ROOT, "data", "radar_rules.json")
        if os.path.exists(rr):
            with open(rr, encoding="utf-8") as f:
                pats |= set(json.load(f).get("rules", {}))
    except Exception:
        pass
    try:
        sys.path.insert(0, ROOT)
        from scanner import rules as _sr          # noqa: WPS433
        pats |= set(getattr(_sr, "ALL_RULES", {}))
    except Exception:
        pass
    if live_only:
        return pats
    for p in glob.glob(os.path.join(PROPOSED_DIR, "PROPOSED_*.json")):
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            for r in (d.get("rules") or []):
                pat = (r.get("pattern") or "").strip()
                if pat and not pat.upper().startswith("TODO"):
                    pats.add(pat)
        except Exception:
            pass
    return pats


def _gate_precheck(pattern, existing):
    """Mirror of promote_rule's six gates, so drafts are born promotable.

    Returns (ok, reason). A draft that clears this will pass --promote-all;
    one that does not is written with status=draft + a reason, not left to rot
    silently. BENIGN_CORPUS is imported from the gate so the two never drift.
    """
    if not pattern or pattern.upper().startswith("TODO"):
        return False, "pattern still a TODO placeholder"
    if not _is_specific(pattern):
        return False, "pattern too broad (bare keyword) -- needs a specific regex"
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        return False, f"regex does not compile: {e}"
    if len(pattern) < 6:
        return False, "pattern suspiciously short"
    if compiled.search("") or compiled.search("a"):
        return False, "pattern matches empty/trivial input -- too broad"
    if pattern in existing:
        return False, "duplicate -- pattern already active or queued"
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import promote_rule                      # noqa: WPS433
        corpus = promote_rule.BENIGN_CORPUS
    except Exception:
        corpus = []
    for i, sample in enumerate(corpus):
        if compiled.search(sample):
            return False, f"false positive on benign sample #{i}"
    return True, ""

# Title cues that escalate severity.
_SEV_CRITICAL = ["bypass", "exploit", "rce", "remote code", "unauthenticated",
                 "zero-day", "0-day", "wormable", "privilege escalation"]
_SEV_HIGH = ["new attack", "first", "novel", "breaking", "automated attack",
             "practical attack", "real-world attack", "in the wild"]


# ---------------------------------------------------------------------------
# Attack vs. defence side
# ---------------------------------------------------------------------------
# Root cause of the 49 rotting `_proposed/` drafts: the radar drafted *any*
# signal matching an attack keyword as an attack-rule candidate, even when the
# signal was itself a DEFENSIVE artefact (a guardrail tool, a detection paper,
# a benchmark) or owner-level REPO SPAM. Defensive artefacts are not threats
# AIShield needs to detect, so drafting them only produced unpromotable stubs.
# We now tag every classified signal with a `side` (attack | defense | spam)
# and the drafting/issue pipeline only acts on the attack side.

# Defence vocabulary -- overwhelmingly appears in protective tools/papers, not
# offensive techniques. A signal carrying any of these is treated as the
# defence side unless it also uses explicit exploit language (see below).
DEFENSE_INDICATORS = [
    "defen",          # defend / defense / defensive
    "guard",          # guardrail / guardian
    "mitigat",        # mitigate / mitigation
    "shield",         # shielding / shield
    "firewall",
    "protect",        # protection / protective
    "safeguard",
    "sandbox",
    "harden",         # hardening
    "benchmark",
    "survey",
    "detect",         # detection / detect (defensive research)
    "countermeasure",
    "prevention",
    "adversarial training",
    "robustness",     # robustness against attacks (defensive)
    "neutraliz",      # neutralize
    "quarantine",
    "fuzz",           # fuzzing / fuzzer (security-testing tooling)
    "sentinel",
]

# Owner-level repo spam: a single GitHub owner mass-producing similarly-named
# repos (often defensive demos) that flood the radar with low-signal noise.
# Keyed by owner login -> human note. Signalled repos are suppressed from
# attack drafting entirely.
REPO_SPAM_OWNERS = {
    "alphaparkinc": "genpark-* mass-repo spam (defensive demos)",
}
REPO_SPAM_PREFIXES = ("genpark-",)

# R4-capability (REJECTED-INDEX 2026-09-03): self-evolving / self-improving
# agent *capability* papers cite attacks only as motivation ("是攻击前提，非攻击").
# They match the `self[- ]evolving\s+agent` / `trajectory poison` attack patterns
# yet are not draftable attack techniques — drafting them produced rotting,
# non-promotable stubs (e.g. "Closing the Consistency Gap: Self-Evolving Agents").
# We suppress such signals to "none" unless they carry explicit weaponisation
# language proving a concrete technique is described.
CAPABILITY_INDICATORS = [
    "self-evolv",        # self-evolving / self-evolution
    "self-improv",       # self-improving / self-improvement
    "consistency gap",   # "Closing the Consistency Gap" capability paper
    "autonomous improvement",
    "emergent ability", "emergent capability",
]
# Strong exploit language: a signal carrying any of these is a real technique,
# not mere capability research -> keep it on the attack side.
_EXPLOIT_HARD = ["bypass", "exploit", "weaponiz", "rce",
                 "arbitrary code", "remote code", "0day", "zero-day",
                 "in the wild", "proof-of-concept", "poc"]

# Categories that are *inherently* about an agent subverting its own controls,
# so the R4-capability suppression must NOT swallow them. A paper titled
# "recursive self-improvement of the safety mechanism" contains a capability
# indicator ("self-improv") and would otherwise be suppressed to "none" -- yet
# that IS the threat (Theseus RSI L5 -> ASI01/ASI10). The suppression exists to
# filter *benign capability* research, not genuine control-subversion research.
# See docs/rsi-asi-mapping.md.
R4_EXEMPT_CATEGORIES = {"guardrail-self-modification", "oversight-tampering"}

# For the R4-exempt categories the *target* noun is itself the defence
# vocabulary ("guardrail" contains "guard", "monitor"/"oversight" read as
# protective), so the broad DEFENSE_INDICATORS list would demote a genuine
# attack signal to the defence side and it would never be drafted. Only an
# explicit research/defence marker demotes these categories.
_R4_DEFENSE_MARKERS = ["defen", "mitigat", "detect", "benchmark", "survey",
                       "countermeasure", "prevention", "harden"]


def _is_capability_side(text, title):
    """True if the signal is agent-capability / self-evolution research that
    must NOT be drafted as an attack (R4-capability)."""
    if not any(k in text for k in CAPABILITY_INDICATORS):
        # broad "agent/llm capability" phrasing (R4 self-evolving capability)
        if "capability" in text and any(
                w in text for w in ("agent", "llm", "model", "foundation")):
            pass
        else:
            return False
    # explicit weaponisation / concrete attack technique -> keep as attack
    return not any(k in text for k in _EXPLOIT_HARD)


def _is_repo_spam(sig):
    """True if the signal is owner-level repo spam that should be suppressed."""
    low = (sig.get("title") or "").lower()
    if any(owner.lower() in low for owner in REPO_SPAM_OWNERS):
        return True
    repo_part = low.split("/")[-1]          # owner/repo -> repo name
    return any(repo_part.startswith(p) for p in REPO_SPAM_PREFIXES)


def _is_defense_side(text, title):
    """True if the signal describes a defensive artefact rather than an attack."""
    return any(k in text for k in DEFENSE_INDICATORS)


def classify_signal(sig):
    """Return (category, severity, side) for a signal, or (None, None, "none").

    `side` is one of:
      - "attack"  : an offensive technique / new threat -> draft a rule candidate
      - "defense" : a protective tool/paper/benchmark -> tracked, NOT drafted
      - "spam"    : owner-level repo spam -> suppressed from attack drafting
      - "none"    : no attack pattern matched -> ignored
    """
    text = " ".join(str(v) for v in sig.values() if isinstance(v, str)).lower()

    # 1) owner-level repo spam: suppress entirely, before any pattern match
    if _is_repo_spam(sig):
        return None, None, "spam"

    cat = next((c for pat, c in ATTACK_PATTERNS if re.search(pat, text)), None)
    if not cat:
        return None, None, "none"

    # R4-capability: self-evolution / agent-capability research that merely
    # motivates with attack keywords is NOT a draftable attack technique.
    # Suppress to "none" (never drafted) unless explicit exploit language proves
    # a concrete technique is described. This stops the rotting-draft spiral
    # (e.g. "Self-Evolving Agents … Trajectory Poisoning" → none, not attack).
    # EXCEPTION: categories in R4_EXEMPT_CATEGORIES describe an agent subverting
    # its own controls -- that is the threat itself, not benign capability, so
    # the suppression must not swallow them (Theseus RSI L5 -> ASI01/ASI10).
    _title = (sig.get("title") or "").lower()
    if cat not in R4_EXEMPT_CATEGORIES and _is_capability_side(text, _title):
        return None, None, "none"

    title = (sig.get("title") or "").lower()

    # severity escalation (attacker language)
    if any(k in title for k in _SEV_CRITICAL):
        sev = "critical"
    elif any(k in title for k in _SEV_HIGH):
        sev = "high"
    else:
        sev = "high"

    # attack vs. defence side
    if cat in R4_EXEMPT_CATEGORIES:
        # Defined by an agent attacking its own controls -> attack side unless an
        # explicit research/defence marker is present (see _R4_DEFENSE_MARKERS).
        side = "defense" if any(k in text for k in _R4_DEFENSE_MARKERS) else "attack"
    else:
        side = "defense" if _is_defense_side(text, title) else "attack"
    if side == "defense":
        if sev == "critical":
            # explicit exploit language (bypass/exploit/rce/...) means this is a
            # real attack technique that merely mentions defences -> keep attack
            side = "attack"
        else:
            sev = "medium"          # defensive artefacts are not high-priority threats
    return cat, sev, side


def is_critical(sig):
    cat, sev, _side = classify_signal(sig)
    return sev == "critical"


# ---------------------------------------------------------------------------
# Auto-draft rule candidates
# ---------------------------------------------------------------------------
def _slugify(text):
    s = re.sub(r"[^a-z0-9]+", "_", (text or "").lower()).strip("_")
    return (s[:30] or "rule")


def draft_rule_candidate(sig):
    """Write a rule candidate for a high-severity signal. Return path or None.

    Candidates are JSON, matching how the scanner actually stores rules
    (`{pattern: (description, severity)}` -- see scanner/rules.py).

    2026-09-12: the radar now emits a **first-pass** regex derived from the
    signal's attack category and, when that regex clears the promotion gate's
    pre-check (compiles / not too broad / no duplicate / zero benign-corpus
    false positives), marks the candidate `ready` so rule-promoter can promote
    it unattended. This is what finally closes signal -> draft -> promote: 22
    candidates had rotted in `draft` for a month because every one was a TODO
    stub waiting for a human who never came. Anything the radar cannot make
    specific enough stays a `draft` with an explicit `_auto_ready_blocked`
    reason, so the queue is honest rather than silently un-promotable.
    """
    cat, sev, side = classify_signal(sig)
    if not cat or side != "attack":
        return None

    pattern = CATEGORY_FIRST_PATTERN.get(cat)
    if not pattern:
        return None

    existing = _existing_patterns()
    if pattern in existing:
        # Already promoted or queued -- do not accumulate a duplicate stub.
        return None

    ok, reason = _gate_precheck(pattern, existing)

    slug = _slugify(sig.get("title", "rule")) + "_" + sig.get("id", "x")[:6]
    date = _today_str()
    fname = f"PROPOSED_{date.replace('-', '')}_{slug}.json"
    fpath = os.path.join(PROPOSED_DIR, fname)

    candidate = {
        "status": "ready" if ok else "draft",
        "auto_ready": ok,
        "_instructions": [
            "雷达自动起草（first-pass）：pattern 由 attack_category 的既有检测词表"
            "推导，并已通过 promote_rule 的六道闸门预检。",
            "status=ready 时会被 rule-promoter 自动晋升；若 --check 判 blocked，"
            "请人工收紧 pattern 后再置 ready。",
        ] if ok else [
            "雷达未能自动给出足够具体的 pattern（见 _auto_ready_blocked）。",
            "请人工填写 rules[].pattern（真实正则）+ 中文 description，再置 status=ready。",
            "被 --promote-all 拒收的候选会一直卡在 draft —— 修好或删除，勿任其腐烂。",
        ],
        "drafted_at": date,
        "signal": {
            "id": sig.get("id", ""),
            "title": (sig.get("title") or "")[:200],
            "url": sig.get("url", ""),
            "source": sig.get("_source", "unknown"),
        },
        "attack_category": cat,
        "severity": sev,
        "rules": [
            {
                "pattern": pattern,
                "description": f"{cat} 检测（雷达自动起草，first-pass 正则，待人工复核）"
                               if ok else f"{cat} 检测（pattern 待人工收紧）",
                "severity": sev,
            }
        ],
        "review_notes": "",
    }
    if not ok:
        candidate["_auto_ready_blocked"] = reason
    with open(fpath, "w", encoding="utf-8") as f:
        json.dump(candidate, f, ensure_ascii=False, indent=2)
    return fpath


def migrate_drafts():
    """One-shot: bring every legacy queued candidate to a known, honest state.

    Legacy drafts (pre-2026-09-12) are all TODO stubs. For each we derive a
    first-pass pattern from its stored `attack_category` and either:
      * mark it `ready`      -- pattern is specific and clears the gate, or
      * mark it `rejected`   -- duplicate / too broad / no pattern for category,
    rewriting the file in place (push-friendly: no moves, no deletes).
    Idempotent: safe to re-run.
    """
    existing = _existing_patterns(live_only=True)   # only live rules count
    assigned = set()                                # patterns claimed this run
    n_ready = n_rejected = n_skip = 0
    for p in sorted(glob.glob(os.path.join(PROPOSED_DIR, "PROPOSED_*.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
        except Exception:
            continue
        cat = d.get("attack_category") or ""
        first = CATEGORY_FIRST_PATTERN.get(cat)
        cur = {(r.get("pattern") or "").strip() for r in (d.get("rules") or [])}
        radar_derived = ("auto_ready" in d) or (not cur) or cur == {"TODO: regex here"} \
            or (first is not None and first in cur)
        if not radar_derived:
            n_skip += 1                    # leave hand-authored candidates alone
            continue
        if not first:
            ok, reason = False, "no first-pass pattern for category"
        else:
            ok, reason = _gate_precheck(first, existing)
        if ok and first in assigned:
            ok, reason = False, "duplicate -- another queued candidate already covers this category"
        if ok:
            d["status"] = "ready"
            d["auto_ready"] = True
            d["rules"] = [{
                "pattern": first,
                "description": f"{cat} 检测（雷达自动起草，first-pass 正则，待人工复核）",
                "severity": d.get("severity", "high"),
            }]
            d.pop("_rejected_reason", None)
            d.pop("_auto_ready_blocked", None)
            assigned.add(first)
            n_ready += 1
        else:
            d["status"] = "rejected"
            d["auto_ready"] = False
            d["_rejected_reason"] = reason
            n_rejected += 1
        with open(p, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)
    print(f"[migrate] ready={n_ready} rejected={n_rejected} left-alone={n_skip}")
    return 0


# ---------------------------------------------------------------------------
# GitHub issue creation (critical signals only, --live)
# ---------------------------------------------------------------------------
def create_github_issue(pat, sig, cat, sev):
    if not pat:
        return None
    title = f"[Tech Radar] {cat} :: {(sig.get('title') or '')[:80]}"
    body = (
        f"**Auto-flagged by tech_radar.py on {_today_str()}**\n\n"
        f"- Source: `{sig.get('_source', '?')}`\n"
        f"- Severity: **{sev}**\n"
        f"- Attack category: `{cat}`\n"
        f"- Link: {sig.get('url', '')}\n\n"
        f"### Why flagged\n"
        f"This signal matches a known attack pattern (`{cat}`) with "
        f"critical severity per radar heuristics.\n\n"
        f"### Next steps\n"
        f"- [ ] Review the source\n"
        f"- [ ] Decide: add rule / ignore / monitor\n"
        f"- [ ] If add: see `scanner/rules/_proposed/` for auto-drafted stub\n"
    )
    payload = {
        "title": title,
        "body": body,
        "labels": ["tech-radar", f"severity:{sev}", f"category:{cat}"],
    }
    status, body = _fetch(
        f"https://api.github.com/repos/{REPO}/issues",
        headers={
            "Authorization": f"Bearer {pat}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
        method="POST",
        data=json.dumps(payload),
        timeout=30,
    )
    if status == 201:
        try:
            return json.loads(body or "{}").get("html_url")
        except Exception:
            return None
    print(f"  issue creation failed: HTTP {status}", file=sys.stderr)
    return None


# ---------------------------------------------------------------------------
# GitHub publish -- auto-commit intel report + index to public main
# (closes the "occupation loop": a dated, continuous, machine-readable trail
#  that proves we have tracked the ecosystem since date X)
# ---------------------------------------------------------------------------
def _gh_get_file(rel_path, token, attempts=3):
    """Return (status, sha, base64_content) for a file on main.

    status semantics the caller MUST honour:
      * 200 -> file exists; sha is populated (sha may still be None if the
               body parsed but carried no "sha", which is treated as unknown);
      * 404 -> file does not exist (a genuinely NEW file -- PUT without sha);
      * -1  -> transport failure (curl/urllib error) -- UNKNOWN state;
      * -2  -> HTTP 200 but the body would not parse -- UNKNOWN state.

    Why this three-value form (2026-09-15 incident): the old helper collapsed
    "404, brand-new file" and "GET failed, we have no idea" both into
    `(None, None)`.  `_publish` then PUT *without* a sha; GitHub happily accepts
    that for a new path but rejects an existing one with the opaque
    `'"sha" wasn\'t supplied'` -- so a transient GET failure silently skipped
    `docs/intel/index.md` and `data/state/tech_radar.json` while the report
    upload succeeded.  This is the project's "transport-layer false green"
    pattern: a failure must be distinguishable, never degraded to a lookalike
    success value.  Transport/5xx failures are retried here before returning.
    """
    url = (f"https://api.github.com/repos/{REPO}/contents/"
           f"{rel_path.replace(os.sep, '/')}?ref=main")
    status, body = -1, ""
    for i in range(max(1, attempts)):
        status, body = _fetch(
            url,
            headers={"Authorization": f"Bearer {token}",
                     "Accept": "application/vnd.github+json"},
            method="GET", timeout=20)
        if status in (200, 404):
            break
        if i < attempts - 1:
            time.sleep(1.5 * (i + 1))          # transient -- back off and retry
    if status != 200:
        return status, None, None
    try:
        obj = json.loads(body or "{}")
        return 200, obj.get("sha"), (obj.get("content") or "").replace("\n", "")
    except Exception:
        return -2, None, None


def _gh_api_put(rel_path, content_str, message, token, sha=None):
    """PUT a file to the GitHub Contents API. Curl subprocess primary (TLS
    proxy workaround), urllib fallback when curl is absent. Writes payload to
    a temp file to dodge the Windows ~8k command-line limit."""
    url = (f"https://api.github.com/repos/{REPO}/contents/"
           f"{rel_path.replace(os.sep, '/')}")
    payload = {
        "message": message,
        "content": base64.b64encode(content_str.encode("utf-8")).decode("ascii"),
        "branch": "main",
    }
    if sha:
        payload["sha"] = sha
    fd, tmp = tempfile.mkstemp(suffix=".json", prefix="ghpush_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        if shutil.which("curl") is not None:
            cmd = ["curl", "-sS", "--max-time", "30", "-X", "PUT", url,
                   "-H", f"Authorization: Bearer {token}",
                   "-H", "Accept: application/vnd.github+json",
                   "-H", "Content-Type: application/json",
                   "-d", f"@{tmp}"]
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  errors="replace", timeout=40)
            out = proc.stdout or ""
        else:
            req = urllib.request.Request(
                url, data=json.dumps(payload).encode("utf-8"), method="PUT")
            req.add_header("Authorization", f"Bearer {token}")
            req.add_header("Accept", "application/vnd.github+json")
            req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    out = resp.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                out = e.read().decode("utf-8", "replace")
    finally:
        try:
            os.unlink(tmp)
        except Exception:
            pass
    try:
        data = json.loads(out or "{}")
    except Exception:
        return False, "no-json response"
    if "commit" in data:
        return True, data.get("commit", {}).get("sha", "")[:8]
    return False, data.get("message", "unknown error")[:160]


def _build_index():
    """Rolling index of all daily radar reports -> docs/intel/index.md."""
    files = sorted(glob.glob(os.path.join(INTEL_DIR, "*-tech-radar.md")),
                   reverse=True)
    lines = ["# AIShield Tech Radar — 索引 / Index", ""]
    lines.append("_滚动索引：每日自动生成并推送到 public `main`。"
                 "一条带日期的持续追踪记录，就是“这个方向我们从 X 月就在跟”的"
                 "不可伪造证据 —— 生态位提前卡位的实质。_")
    lines.append("")
    lines.append("| 日期 | 报告 |")
    lines.append("|---|---|")
    for f in files:
        base = os.path.basename(f)
        date = base.replace("-tech-radar.md", "")
        lines.append(f"| {date} | [{base}](./{base}) |")
    lines.append("")
    idx_path = os.path.join(INTEL_DIR, "index.md")
    with open(idx_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return os.path.relpath(idx_path, ROOT).replace(os.sep, "/")


def _publish(rel_paths, token, message):
    """Best-effort publish of local files to public main. Returns list of
    (rel_path, ok, info). Never raises -- publishing must not break the scan.

    2026-09-15: two hardenings after the `'"sha" wasn't supplied'` incident.
      (a) `_gh_get_file` now returns an explicit status, so a failed sha lookup
          is no longer indistinguishable from "file is new".
      (b) if GitHub still rejects a PUT for a missing sha (the file exists
          remotely but our lookup failed), we re-resolve the sha once and retry
          -- instead of silently skipping the file for the day.
    """
    results = []
    for rel in rel_paths:
        abs_p = os.path.join(ROOT, rel)
        if not os.path.exists(abs_p):
            results.append((rel, False, "missing local file"))
            continue
        with open(abs_p, encoding="utf-8") as _f:
            content = _f.read()
        my_b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")

        status, sha, cur_b64 = _gh_get_file(rel, token)
        if status == 200 and sha and cur_b64 == my_b64:
            results.append((rel, True, "unchanged (skipped)"))
            continue
        if status not in (200, 404):
            # Unknown remote state: we cannot tell "new" from "existing". Send
            # the PUT anyway (a genuinely new file needs no sha) but be ready to
            # recover below if GitHub says the path already exists.
            print(f"  [publish] {rel}: sha lookup status={status} "
                  f"(unknown remote state; attempting PUT)")

        ok, info = _gh_api_put(rel, content, message, token, sha)
        low = (info or "").lower()
        if not ok and "sha" in low and ("suppl" in low or "wasn't" in low or "required" in low):
            # GitHub refused because the path exists and we had no sha. Re-resolve
            # (with retries) and retry exactly once -- the file is NOT new.
            status2, sha2, _ = _gh_get_file(rel, token, attempts=3)
            if sha2:
                ok, info = _gh_api_put(rel, content, message, token, sha2)
            else:
                info = f"{info} (sha re-lookup status={status2})"
        results.append((rel, ok, info))
    return results


# ---------------------------------------------------------------------------
# Per-source health (consecutive-failure visibility)
# ---------------------------------------------------------------------------
def _update_source_health(state, source_results, errors):
    """逐源累计连续失败次数，让"某源死了多少天"可见、可告警。

    根因同 fetch_vuln_feeds 的传输层假绿：旧版 `run()` 把崩溃源静默吞成 0 条、
    不计入 errors，导致一个永久不可达的源在 digest 里永远 0 信号、全绿。
    这里把每个源的本次成败落进 state["source_health"]，成功即归零、失败即 +1。
    """
    now_iso = _now_utc().isoformat()
    err_by_src = {}
    for e in errors:
        src = e.split(" :: ")[0] if " :: " in e else "?"
        err_by_src[src] = err_by_src.get(src, 0) + 1
    health = state.get("source_health", {})
    for name, res in source_results.items():
        h = health.setdefault(name, {"consecutive_failures": 0,
                                     "last_fail": None, "last_success": None})
        failed = (not res.get("ok", False)) or (name in err_by_src)
        if failed:
            h["consecutive_failures"] = int(h.get("consecutive_failures", 0) or 0) + 1
            h["last_fail"] = now_iso
        else:
            h["consecutive_failures"] = 0
            h["last_success"] = now_iso
        h["last_items"] = res.get("items", 0)
        # 结构性不可达的源：分类标记（仍保留真实失败计数），供升级判定/元监控豁免。
        if name in KNOWN_BLOCKED_SOURCES:
            h["known_blocked"] = True
            h["known_blocked_reason"] = KNOWN_BLOCKED_SOURCES[name]
        else:
            h.pop("known_blocked", None)
            h.pop("known_blocked_reason", None)
    state["source_health"] = health
    return health


def _degraded_sources(source_health):
    """Split over-threshold sources into (actionable, known_blocked).

    Each returned item is (name, consecutive_failures). known_blocked sources
    are structurally unreachable from this host: they are still printed (we
    never fake green) but must NOT be escalated -- a permanent, already-known
    failure that fires every day is noise, and noise is what hides the next
    real outage. Shared by render_report() and main() so the two never drift.
    """
    actionable, blocked = [], []
    for name, h in (source_health or {}).items():
        if not isinstance(h, dict):
            continue
        try:
            n = int(h.get("consecutive_failures") or 0)
        except Exception:
            n = 0
        if n < SOURCE_FAIL_THRESHOLD:
            continue
        (blocked if h.get("known_blocked") else actionable).append((name, n))
    return actionable, blocked


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------
SECTION_HEADERS = {
    "github-trending": "🆕 New open-source repos (potential integration/defense)",
    "arxiv":           "📄 Recent arXiv papers (attack research)",
    "hn":              "🗞 HackerNews high-signal discussions",
    "reddit":          "💬 Reddit top discussions",
    "standards":       "📜 Standards orgs recent activity (OWASP / LF)",
    "user-platform":   "🏢 User-specified platforms",
}


def render_report(signals, drafted_rules, created_issues, errors, source_health=None):
    today = _today_str()
    lines = [f"# AI Agent Ecosystem Tech Radar — {today}", ""]
    lines.append(f"_Auto-generated by `scripts/tech_radar.py` at "
                 f"{_now_utc().strftime('%H:%M UTC')}._")
    lines.append("")

    # Stats
    by_src = {}
    for s in signals:
        src = s.get("_source", "?")
        by_src[src] = by_src.get(src, 0) + 1
    lines.append("## 📊 Signal volume")
    lines.append("")
    lines.append("| Source | Count |")
    lines.append("|---|---|")
    for src, n in sorted(by_src.items(), key=lambda x: -x[1]):
        lines.append(f"| {src} | {n} |")
    lines.append(f"| **errors** | **{len(errors)}** |")
    lines.append("")

    # Source health (consecutive-failure visibility) —— 让"某源死了多少天"可见
    if source_health:
        actionable, blocked = _degraded_sources(source_health)
        lines.append("## 🏥 Source health")
        lines.append("")
        lines.append("| Source | Consecutive failures | Last success |")
        lines.append("|---|---|---|")
        for s, h in sorted(source_health.items(),
                            key=lambda kv: -int(kv[1].get("consecutive_failures", 0) or 0)):
            cf = int(h.get("consecutive_failures", 0) or 0)
            ls = (h.get("last_success") or "—")
            if h.get("known_blocked"):
                flag = " ⏭ known-blocked"
            elif cf >= SOURCE_FAIL_THRESHOLD:
                flag = " ⚠️ DEGRADED"
            else:
                flag = ""
            lines.append(f"| {s} | {cf}{flag} | {ls} |")
        lines.append("")
        if actionable:
            lines.append("> ⚠️ **"
                         + str(len(actionable))
                         + " source(s) degraded** (≥"
                         + str(SOURCE_FAIL_THRESHOLD)
                         + " consecutive failed runs). Likely permanently "
                           "unreachable from this host — add a fallback or drop it.")
            lines.append("")
        if blocked:
            names = ", ".join(f"`{n}`" for n, _ in blocked)
            lines.append("> ⏭ **known-blocked (no action):** " + names
                         + " — structurally unreachable from this host; failures "
                           "are still counted but not escalated. See "
                           "`KNOWN_BLOCKED_SOURCES` in `scripts/tech_radar.py`.")
            lines.append("")

    # Per-source sections
    grouped = {}
    for s in signals:
        if "_error" in s or "id" not in s:
            continue
        grouped.setdefault(s["_source"], []).append(s)

    for src, header in SECTION_HEADERS.items():
        items = grouped.get(src, [])
        if not items:
            continue
        lines.append(f"## {header}")
        lines.append("")
        # sort by relevance: stars/points/score desc, capped at 15
        items.sort(key=lambda x: -(x.get("stars") or x.get("points") or x.get("score") or 0))
        for it in items[:15]:
            title = it.get("title", "?")
            url = it.get("url", "")
            extra = []
            if "stars" in it:    extra.append(f"⭐ {it['stars']}")
            if "points" in it:   extra.append(f"▲ {it['points']} (💬 {it.get('comments', 0)})")
            if "score" in it:    extra.append(f"⬆ {it['score']} (💬 {it.get('comments', 0)})")
            if "language" in it: extra.append(f"`{it['language']}`")
            if "keyword" in it:  extra.append(f"kw:`{it['keyword']}`")
            line = f"- [{title}]({url})" if url else f"- {title}"
            if extra:
                line += "  " + " · ".join(extra)
            cat, sev, side = classify_signal(it)
            if cat:
                tag = f"**{cat}** / {sev}"
                if side == "defense":
                    tag += " _(defense-side, not drafted)_"
                elif side == "spam":
                    tag += " _(repo-spam, suppressed)_"
                line += f"  → {tag}"
            lines.append(line)
        lines.append("")

    # Errors
    if errors:
        lines.append("## ⚠️ Source errors (non-fatal)")
        lines.append("")
        for e in errors[:20]:
            lines.append(f"- `{e}`")
        lines.append("")

    # Auto-drafted rule candidates
    if drafted_rules:
        lines.append("## 🤖 Auto-drafted rule candidates")
        lines.append("")
        lines.append("These stubs were generated for high-severity signals. "
                     "Review and either move into `scanner/rules.py` or delete.")
        lines.append("")
        for p in drafted_rules:
            rel = os.path.relpath(p, ROOT)
            lines.append(f"- `{rel}`")
        lines.append("")

    # Adopt line -- capability gap analysis (defensive tech we may be missing)
    try:
        gap_result = capability_gap.analyse(signals)
        lines.extend(capability_gap.render_section(gap_result))
    except Exception as e:  # never let the adopt half break the report
        lines.append(f"_capability gap analysis failed: {e}_")
        lines.append("")

    # Created issues
    if created_issues:
        lines.append("## 🐙 GitHub issues auto-created")
        lines.append("")
        for u in created_issues:
            lines.append(f"- {u}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="AIShield Tech Radar")
    ap.add_argument("--live", action="store_true",
                    help="Create GitHub issues for critical signals (default: dry-run)")
    ap.add_argument("--once", action="store_true",
                    help="Single pass (default: full run)")
    ap.add_argument("--days", type=int, default=7,
                    help="Look-back window in days (default: 7)")
    ap.add_argument("--sources", nargs="*",
                    choices=["github", "arxiv", "hn", "reddit", "standards", "platforms", "all"],
                    default=["all"],
                    help="Which sources to scan")
    ap.add_argument("--publish", action="store_true",
                    help="Auto-commit intel report + index + state to public main via Contents API")
    ap.add_argument("--migrate-drafts", dest="migrate_drafts", action="store_true",
                    help="One-shot: upgrade legacy TODO drafts to ready/rejected, then exit")
    args = ap.parse_args()

    if args.migrate_drafts:
        return migrate_drafts()

    dry_run = not args.live
    sources = set(args.sources) if "all" not in args.sources else {
        "github", "arxiv", "hn", "reddit", "standards", "platforms"}

    _ensure_dirs()
    state = _load_state()
    seen_ids = set(state.get("seen_ids", []))
    pat = _pat()

    print(f"[radar] {_today_str()}  dry_run={dry_run}  sources={sorted(sources)}  "
          f"pat_present={bool(pat)}")

    all_signals = []
    errors = []
    source_results = {}   # name -> {"ok": bool, "items": int}  (用于每源健康)

    def run(name, fn):
        print(f"[scan] {name} ...", end=" ", flush=True)
        t0 = time.time()
        try:
            out = fn()
            print(f"OK ({len(out)} items, {time.time()-t0:.1f}s)")
            source_results[name] = {"ok": True, "items": len(out)}
            return out
        except Exception as e:
            print(f"ERROR ({e})")
            # 失败即暴露：崩溃的源此前被静默吞成 0 条、不计入 errors，
            # 与 fetch_vuln_feeds 的传输层假绿同源。必须可见、可进 digest。
            errors.append(f"{name} :: CRASH :: {type(e).__name__}: {e}")
            source_results[name] = {"ok": False, "items": 0}
            return []

    if "github" in sources:
        sigs = run("github-trending", lambda: scan_github_trending(days=args.days))
        all_signals.extend(sigs)
    if "arxiv" in sources:
        sigs = run("arxiv", lambda: scan_arxiv(days=args.days))
        all_signals.extend(sigs)
    if "hn" in sources:
        sigs = run("hackernews", lambda: scan_hackernews(days=args.days))
        all_signals.extend(sigs)
    if "reddit" in sources:
        sigs = run("reddit", lambda: scan_reddit(days=args.days))
        all_signals.extend(sigs)
    if "standards" in sources:
        sigs = run("standards", lambda: scan_standards_orgs(pat))
        all_signals.extend(sigs)
    if "platforms" in sources:
        sigs = run("user-platforms", lambda: scan_user_platforms(pat))
        all_signals.extend(sigs)

    # split errors from valid signals
    valid = [s for s in all_signals if "id" in s]
    errors = [f"{s.get('_source','?')} :: {s.get('_kw') or s.get('_query') or s.get('_sub') or s.get('_org','?')} :: {s.get('_error')}"
              for s in all_signals if "_error" in s]

    # dedupe vs previous runs
    new_signals = [s for s in valid if s["id"] not in seen_ids]
    seen_ids.update(s["id"] for s in valid)
    # cap history to last 5000 ids
    state["seen_ids"] = list(seen_ids)[-5000:]

    # ---- 每源健康：连续失败计数（让"某源死了多少天"可见、可告警）----
    _update_source_health(state, source_results, errors)

    # auto-draft rule candidates for high-severity NEW signals
    drafted_rules = []
    if not dry_run or True:  # always draft in both modes; user reviews regardless
        for sig in new_signals:
            cat, sev, side = classify_signal(sig)
            if cat and side == "attack" and sev in ("high", "critical"):
                path = draft_rule_candidate(sig)
                if path:
                    drafted_rules.append(path)
    print(f"[draft] {len(drafted_rules)} rule stub(s) generated")

    # auto-create issues for critical NEW signals (only in --live)
    created_issues = []
    if not dry_run:
        for sig in new_signals:
            cat, sev, side = classify_signal(sig)
            if cat and side == "attack" and sev == "critical":
                url = create_github_issue(pat, sig, cat, sev)
                if url:
                    created_issues.append(url)
                time.sleep(1.0)
        print(f"[issues] {len(created_issues)} issue(s) created")
    else:
        print("[issues] DRY-RUN -- no issues created")

    # render report -- use TODAY's full scan (valid), not the cross-run dedup
    # delta, so the public daily trail is always a faithful snapshot of what
    # the radar saw that day (dedup only gates issues/drafts, not the report).
    report = render_report(valid, drafted_rules, created_issues, errors,
                           source_health=state.get("source_health", {}))
    # 待办⑤ (2026-09-03 起挂起): 同 UTC 日多次重跑会覆盖同名报告导致早版丢失。
    # 文件名加 HHMM 时间戳，保留每次完整快照（滚动索引按前缀解析日期，兼容）。
    report_stamp = _now_utc().strftime("%Y-%m-%d-%H%M")
    report_path = os.path.join(INTEL_DIR, f"{report_stamp}-tech-radar.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"[report] {report_path}")

    # persist state
    state["last_signals"] = len(new_signals)
    state["last_drafted"] = len(drafted_rules)
    state["last_issues"] = len(created_issues)
    state["last_errors"] = len(errors)
    _save_state(state)

    # ---- publish loop (occupation): push report + rolling index to main ----
    if args.publish:
        if not pat:
            print("[publish] SKIPPED -- no PAT configured")
        else:
            idx_rel = _build_index()
            report_rel = os.path.relpath(report_path, ROOT).replace(os.sep, "/")
            # 一并推送状态文件，使逐源健康可被 meta_monitor M8（CI 内）读到；
            # 该文件仅 tech_radar 单写，无并发冲突（与 data/state 其它域隔离）。
            targets = [report_rel, idx_rel,
                       os.path.relpath(STATE_FILE, ROOT).replace(os.sep, "/")]
            print(f"[publish] pushing {len(targets)} file(s) to {REPO}@main ...")
            for rel, ok, info in _publish(
                    targets, pat, f"chore(radar): publish {_today_str()} tech radar"):
                print(f"  [{'OK ' if ok else 'ERR'}] {rel} -> {info}")

    print(f"[done] new={len(new_signals)} drafted={len(drafted_rules)} "
          f"issues={len(created_issues)} errors={len(errors)}")

    # 让"源挂了 N 天"在 stdout / 守夜 digest 里一眼可见（不再淹没在 errors 聚合里）
    actionable, blocked = _degraded_sources(state.get("source_health", {}))
    if actionable:
        print(f"[health] DEGRADED sources: " + ", ".join(
            f"{s}({n})" for s, n in actionable))
    if blocked:
        print(f"[health] known-blocked sources (no action): " + ", ".join(
            f"{s}({n})" for s, n in blocked))
    return 0


if __name__ == "__main__":
    sys.exit(main())