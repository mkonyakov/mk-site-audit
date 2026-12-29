#!/usr/bin/env python3
"""
mk-site-audit: Zero-dependency CLI for fast technical, SEO, and security audits.
Author: Matvey Konyakov (https://mkonyakov.ru)
License: MIT
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title_parts: list[str] = []
        self.meta: dict[str, str] = {}
        self.canonical: str = ""
        self.scripts: list[str] = []
        self.stylesheets: list[str] = []
        self.tel_links: list[str] = []
        self.mailto_links: list[str] = []
        self.images_total = 0
        self.images_missing_alt = 0
        self.h1_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        d = {k.lower(): (v or "") for k, v in attrs}

        if t == "title":
            self.in_title = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "meta":
            key = (d.get("name") or d.get("property") or "").lower().strip()
            content = d.get("content", "").strip()
            if key and content:
                self.meta[key] = content
        elif t == "link":
            rel = d.get("rel", "").lower()
            href = d.get("href", "").strip()
            if "canonical" in rel and href:
                self.canonical = href
            elif "stylesheet" in rel and href:
                self.stylesheets.append(href)
        elif t == "script":
            src = d.get("src", "").strip()
            if src:
                self.scripts.append(src)
        elif t == "a":
            href = d.get("href", "").strip()
            if href.lower().startswith("tel:"):
                self.tel_links.append(href)
            elif href.lower().startswith("mailto:"):
                self.mailto_links.append(href)
        elif t == "img":
            self.images_total += 1
            if "alt" not in d:
                self.images_missing_alt += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)

    @property
    def title(self) -> str:
        return re.sub(r"\s+", " ", "".join(self.title_parts)).strip()


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return raw


def check_ssl(hostname: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter", "")
                exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc
                )
                days_left = (exp_dt - datetime.datetime.now(datetime.timezone.utc)).days
                return {"ok": True, "days_left": days_left, "expires": exp_dt.strftime("%Y-%m-%d")}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def check_aux_file(base: str, path: str, timeout: float = 6.0) -> int | None:
    url = urllib.parse.urljoin(base, path)
    req = urllib.request.Request(url, headers={"User-Agent": "mk-site-audit/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as he:
        return int(he.code)
    except Exception:
        return None


def validate_tel(href: str) -> bool:
    digits = re.sub(r"\D", "", href[4:])
    return 7 <= len(digits) <= 15


def audit_url(raw_url: str, timeout: float = 12.0) -> dict[str, Any]:
    url = normalize_url(raw_url)
    parsed = urllib.parse.urlparse(url)
    hostname = parsed.hostname or ""

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; mk-site-audit/1.0; +https://mkonyakov.ru)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
    )

    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            final_url = resp.geturl()
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw_body = resp.read()
    except urllib.error.HTTPError as he:
        return {"url": url, "error": f"HTTP {he.code}: {he.reason}"}
    except Exception as exc:
        return {"url": url, "error": str(exc)}
    elapsed_ms = round((time.perf_counter() - t0) * 1000)

    charset = "utf-8"
    ct = headers.get("content-type", "")
    m_cs = re.search(r"charset=([\w\-]+)", ct, re.I)
    if m_cs:
        charset = m_cs.group(1)
    html = raw_body.decode(charset, errors="replace")

    parser = PageParser()
    parser.feed(html)

    final_parsed = urllib.parse.urlparse(final_url)
    final_host = final_parsed.hostname or hostname
    ssl_info = check_ssl(final_host) if final_parsed.scheme == "https" else {"ok": False, "error": "Not HTTPS"}

    base_origin = f"{final_parsed.scheme}://{final_parsed.netloc}/"
    robots_status = check_aux_file(base_origin, "/robots.txt")
    sitemap_status = check_aux_file(base_origin, "/sitemap.xml")

    sec_headers = {
        "strict-transport-security": bool(headers.get("strict-transport-security")),
        "content-security-policy": bool(headers.get("content-security-policy")),
        "x-content-type-options": bool(headers.get("x-content-type-options")),
        "x-frame-options": bool(headers.get("x-frame-options") or "frame-ancestors" in headers.get("content-security-policy", "")),
        "referrer-policy": bool(headers.get("referrer-policy")),
    }

    bad_tels = [t for t in parser.tel_links if not validate_tel(t)]
    external_scripts = [
        s for s in parser.scripts
        if s.startswith(("http://", "https://", "//")) and final_host not in s
    ]

    issues: list[str] = []
    if not ssl_info.get("ok"):
        issues.append(f"SSL issue: {ssl_info.get('error', 'invalid')}")
    elif ssl_info.get("days_left", 999) < 14:
        issues.append(f"SSL certificate expires soon ({ssl_info['days_left']} days)")
    if elapsed_ms > 1200:
        issues.append(f"Slow response time: {elapsed_ms} ms")
    if len(raw_body) > 300_000:
        issues.append(f"Heavy HTML document: {len(raw_body) // 1024} KB")
    if not parser.title:
        issues.append("Missing <title>")
    if not parser.meta.get("description"):
        issues.append("Missing meta description")
    if not parser.meta.get("viewport"):
        issues.append("Missing meta viewport (mobile layout risk)")
    if not parser.meta.get("og:image"):
        issues.append("Missing og:image (blank link preview in Telegram/messengers)")
    if parser.h1_count == 0:
        issues.append("Missing <h1> heading")
    elif parser.h1_count > 1:
        issues.append(f"Multiple <h1> headings ({parser.h1_count})")
    if bad_tels:
        issues.append(f"Suspicious tel: links: {', '.join(bad_tels)}")
    if len(external_scripts) > 8:
        issues.append(f"Many third-party scripts ({len(external_scripts)})")
    if robots_status != 200:
        issues.append(f"robots.txt not available (HTTP {robots_status})")
    if sitemap_status != 200:
        issues.append(f"sitemap.xml not available (HTTP {sitemap_status})")
    missing_sec = [k for k, v in sec_headers.items() if not v]
    if missing_sec:
        issues.append("Missing security headers: " + ", ".join(missing_sec))

    return {
        "url": url,
        "final_url": final_url,
        "status": status,
        "response_ms": elapsed_ms,
        "html_kb": round(len(raw_body) / 1024, 1),
        "ssl": ssl_info,
        "title": parser.title,
        "description": parser.meta.get("description", ""),
        "canonical": parser.canonical,
        "h1_count": parser.h1_count,
        "scripts_total": len(parser.scripts),
        "external_scripts": len(external_scripts),
        "stylesheets": len(parser.stylesheets),
        "images_total": parser.images_total,
        "images_missing_alt": parser.images_missing_alt,
        "tel_links": parser.tel_links,
        "mailto_links": parser.mailto_links,
        "robots_status": robots_status,
        "sitemap_status": sitemap_status,
        "security_headers": sec_headers,
        "issues": issues,
    }


def render_markdown(res: dict[str, Any]) -> str:
    if "error" in res:
        return f"# Audit Error: {res['url']}\n\n`{res['error']}`\n"

    ssl_str = (
        f"Valid (expires {res['ssl']['expires']}, {res['ssl']['days_left']}d left)"
        if res["ssl"].get("ok")
        else f"Error: {res['ssl'].get('error')}"
    )
    lines = [
        f"# Site Audit: {res['final_url']}",
        "",
        "## Core Metrics",
        f"- **HTTP Status:** {res['status']}",
        f"- **Response Time:** {res['response_ms']} ms",
        f"- **HTML Size:** {res['html_kb']} KB",
        f"- **SSL:** {ssl_str}",
        f"- **Title:** {res['title'] or '(missing)'}",
        f"- **H1 count:** {res['h1_count']}",
        f"- **Scripts:** {res['scripts_total']} total ({res['external_scripts']} third-party)",
        f"- **Images:** {res['images_total']} ({res['images_missing_alt']} missing alt)",
        f"- **robots.txt / sitemap.xml:** HTTP {res['robots_status']} / HTTP {res['sitemap_status']}",
        "",
        "## Security Headers",
    ]
    for k, ok in res["security_headers"].items():
        lines.append(f"- `{k}`: {'OK' if ok else 'MISSING'}")

    lines.append("")
    lines.append("## Findings")
    if res["issues"]:
        for item in res["issues"]:
            lines.append(f"- {item}")
    else:
        lines.append("- No critical issues found.")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Fast zero-dependency website audit CLI")
    ap.add_argument("url", help="Target website URL (e.g. https://mkonyakov.ru)")
    ap.add_argument("--json", action="store_true", help="Output raw JSON")
    ap.add_argument("--md", metavar="FILE", help="Save Markdown report to file")
    ap.add_argument("--timeout", type=float, default=12.0, help="HTTP timeout in seconds")
    args = ap.parse_args()

    res = audit_url(args.url, timeout=args.timeout)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        md = render_markdown(res)
        print(md)
        if args.md:
            with open(args.md, "w", encoding="utf-8") as fh:
                fh.write(md)
            print(f"Saved report to {args.md}")
    return 0 if "error" not in res else 1


if __name__ == "__main__":
    sys.exit(main())
