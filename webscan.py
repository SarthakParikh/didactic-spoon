
#!/usr/bin/env python3
"""
webscan.py - Authenticated web-application reconnaissance and DAST scanner.

PURPOSE
    Discover every reachable endpoint and form behind a login, then run a set of
    NON-DESTRUCTIVE vulnerability checks and emit a report with evidence,
    reproduction steps, and remediation.

AUTHORIZED USE ONLY
    Run this only against systems you own or have explicit written permission to
    test. It is scope-locked to the host(s) you name and refuses to leave them.
    Unauthorized scanning may be illegal (e.g. CFAA in the US) and against your
    provider's terms. You are responsible for staying in scope.

DESIGN NOTES (why it is safe to run against a lower env)
    - Detection-first: checks look for *signals* of a weakness (error strings,
      reflected markers, response differentials, missing headers). They do not
      weaponize - no data exfiltration, no DROP/DELETE, no RCE payloads, no auth
      brute force. Findings are leads a human verifies, not confirmed breaches.
    - Scope lock: requests never leave the allowed host set.
    - Session-preserving: logout/signout links are excluded from the crawl.
    - Rate limited and concurrency capped so you don't knock the env over.

DEPENDENCIES
    pip install requests beautifulsoup4
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
import dataclasses
import html
import json
import logging
import os
import random
import re
import string
import sys
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Optional
from urllib.parse import (parse_qsl, urlencode, urljoin, urlparse, urlunparse)

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover
    sys.exit("Missing dependency. Run: pip install requests beautifulsoup4")

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover
    sys.exit("Missing dependency. Run: pip install requests beautifulsoup4")


log = logging.getLogger("webscan")


# =========================================================================== #
#  EDIT THESE - your login and application settings
#  (command-line options override them)
# =========================================================================== #
LOGIN_URL = "https://login.example.com/login"   # the page with the login form
APP_URL = "https://app.example.com/home"        # where you land after login
LOGIN_USERNAME = "CHANGE_ME"
LOGIN_PASSWORD = "CHANGE_ME"

# The name="" attributes of the login inputs. Leave "" to auto-detect.
USER_FIELD = ""
PASS_FIELD = ""

# Text shown only when logged in, e.g. "Sign out". Strongly recommended.
LOGIN_MARKER = ""

# "form" = normal HTML login page, "json" = login is an API call
LOGIN_KIND = "form"

# True  = scan the login site as well as the app.
# False = only log in there. Use False if it is Okta, Microsoft, Ping, etc.
SCAN_LOGIN_SITE = True

# Other hosts the login bounces through. Used for login only, never scanned.
LOGIN_ONLY_HOSTS: list[str] = []
# =========================================================================== #


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@dataclass
class ScanConfig:
    base_url: str
    scope_hosts: set[str] = field(default_factory=set)
    # auth
    login_url: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    user_field: str = ""                # "" = auto-detect
    pass_field: str = ""
    login_hosts: set[str] = field(default_factory=set)  # login only, not scanned
    login_kind: str = "form"            # "form" | "json" | "none"
    logged_in_marker: Optional[str] = None  # text that proves we are authed
    extra_login_fields: dict[str, str] = field(default_factory=dict)
    # crawl
    max_depth: int = 4
    max_pages: int = 800
    threads: int = 8
    rate_per_sec: float = 10.0
    timeout: float = 15.0
    user_agent: str = "webscan/1.0 (+authorized-security-test)"
    # behaviour
    active: bool = True                 # safe active injection probes
    aggressive: bool = False            # adds bounded time-based SQLi probe
    test_forms: bool = False            # submit forms with test markers (writes dummy rows)
    backdoor_hunt: bool = False         # look for web shells / unexpected executables
    cookie: Optional[str] = None        # "name=value; n2=v2" used instead of login
    auth_headers: dict[str, str] = field(default_factory=dict)  # e.g. Authorization: Bearer ...
    content_discovery: bool = True
    wordlist_path: Optional[str] = None
    exclude_patterns: list[str] = field(default_factory=list)
    out_dir: str = "webscan_report"
    verify_tls: bool = True


# --------------------------------------------------------------------------- #
# Scope control
# --------------------------------------------------------------------------- #
class Scope:
    def __init__(self, hosts: Iterable[str], exclude_patterns: list[str]):
        self.hosts = {h.lower() for h in hosts}
        self.excludes = [re.compile(p, re.I) for p in exclude_patterns]
        # never follow these - they end the session or are noisy
        self.logout = re.compile(r"((log|sign)[-_]?(out|off)|/exit)", re.I)

    def allows(self, url: str) -> bool:
        try:
            p = urlparse(url)
        except ValueError:
            return False
        if p.scheme not in ("http", "https"):
            return False
        if p.hostname is None or p.hostname.lower() not in self.hosts:
            return False
        if self.logout.search(url):
            return False
        return not any(rx.search(url) for rx in self.excludes)


# --------------------------------------------------------------------------- #
# Rate limiter (token-ish, simple + thread safe)
# --------------------------------------------------------------------------- #
class RateLimiter:
    def __init__(self, per_sec: float):
        self.min_interval = 1.0 / per_sec if per_sec > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next:
                time.sleep(self._next - now)
                now = time.monotonic()
            self._next = now + self.min_interval


# --------------------------------------------------------------------------- #
# HTTP layer
# --------------------------------------------------------------------------- #
@dataclass
class Http:
    cfg: ScanConfig
    limiter: RateLimiter
    _cookies: Any = field(default_factory=requests.cookies.RequestsCookieJar)
    _headers: dict[str, str] = field(default_factory=dict)
    _local: threading.local = field(default_factory=threading.local)
    logging_in: bool = False        # login-only hosts are reachable only while True

    def session(self) -> "requests.Session":
        s = getattr(self._local, "session", None)
        if s is None:
            s = requests.Session()
            retry = Retry(total=2, backoff_factor=0.3,
                          status_forcelist=(502, 503, 504), allowed_methods=("GET", "HEAD"))
            s.mount("http://", HTTPAdapter(max_retries=retry, pool_maxsize=16))
            s.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=16))
            s.headers.update({"User-Agent": self.cfg.user_agent})
            s.headers.update(self._headers)
            s.cookies.update(self._cookies)
            s.verify = self.cfg.verify_tls
            self._local.session = s
        return s

    def adopt_auth(self, cookies: Any, headers: dict[str, str]) -> None:
        """Freeze the authenticated state so every thread-local session reuses it."""
        self._cookies = cookies.copy()      # keeps each cookie tied to its domain
        self._headers = dict(headers)
        # reset current thread's session so it picks up new auth
        if getattr(self._local, "session", None) is not None:
            self._local.session = None

    def host_allowed(self, url: str) -> bool:
        p = urlparse(url)
        hosts = {h.lower() for h in self.cfg.scope_hosts}
        if self.logging_in:
            hosts |= {h.lower() for h in self.cfg.login_hosts}
        return p.scheme in ("http", "https") and (p.hostname or "").lower() in hosts

    def request(self, method: str, url: str, **kw) -> Optional["requests.Response"]:
        """Send a request. Redirects are followed by hand so that every hop is
        checked against the allowed hosts before anything is sent to it."""
        follow = kw.pop("allow_redirects", False)
        kw.setdefault("timeout", self.cfg.timeout)
        try:
            for _ in range(15):
                if not self.host_allowed(url):
                    log.warning("Blocked request to out-of-scope host: %s",
                                urlparse(url).hostname)
                    return None
                self.limiter.wait()
                r = self.session().request(method, url, allow_redirects=False, **kw)
                if not follow or not r.is_redirect:
                    return r
                nxt = urljoin(r.url, r.headers["Location"])
                if not self.host_allowed(nxt):
                    log.warning("Not following redirect to out-of-scope host: %s",
                                urlparse(nxt).hostname)
                    return r
                kw.pop("params", None)
                if r.status_code == 303 or (r.status_code in (301, 302)
                                            and method.upper() == "POST"):
                    method = "GET"
                    kw.pop("data", None)
                    kw.pop("json", None)
                if urlparse(nxt).netloc != urlparse(url).netloc:
                    kw.pop("headers", None)
                url = nxt
            log.warning("Too many redirects, stopped at %s", urlparse(url).hostname)
            return None
        except requests.RequestException as exc:
            log.debug("request failed %s %s: %s", method, url, exc)
            return None

    def get(self, url: str, **kw):
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw):
        return self.request("POST", url, **kw)


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    title: str
    severity: str           # critical|high|medium|low|info
    url: str
    evidence: str
    reproduction: str
    remediation: str
    param: str = ""
    confidence: str = "tentative"   # tentative|firm
    category: str = ""

    def key(self) -> tuple:
        return (self.title, self.url, self.param)


class FindingStore:
    def __init__(self):
        self._items: dict[tuple, Finding] = {}
        self._lock = threading.Lock()

    def add(self, f: Finding) -> None:
        with self._lock:
            self._items.setdefault(f.key(), f)

    def all(self) -> list[Finding]:
        return sorted(self._items.values(),
                      key=lambda f: (SEV_ORDER.get(f.severity, 9), f.title))


# --------------------------------------------------------------------------- #
# Discovered surface
# --------------------------------------------------------------------------- #
@dataclass
class FormModel:
    action: str
    method: str
    inputs: dict[str, str]          # name -> default value
    url_found_on: str
    types: dict[str, str] = field(default_factory=dict)   # name -> input type

    def key(self) -> tuple:
        return (self.method.upper(), self.action, tuple(sorted(self.inputs)))


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    source: str = "crawl"           # crawl|js|wordlist|openapi|form|sitemap|robots
    params: tuple = ()

    def key(self) -> tuple:
        return (self.method.upper(), self.url.split("#")[0])


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #
class Authenticator:
    def __init__(self, http: Http, cfg: ScanConfig):
        self.http = http
        self.cfg = cfg

    def _csrf_fields(self, html_text: str) -> dict[str, str]:
        out: dict[str, str] = {}
        soup = BeautifulSoup(html_text, "html.parser")
        for inp in soup.find_all("input"):
            name = inp.get("name", "")
            if not name:
                continue
            if re.search(r"csrf|token|authenticity|__requestverification|nonce",
                         name, re.I):
                out[name] = inp.get("value", "")
        # common meta csrf token
        meta = soup.find("meta", attrs={"name": re.compile("csrf", re.I)})
        if meta and meta.get("content"):
            out.setdefault("_meta_csrf", meta["content"])
        return out

    def login(self) -> bool:
        cfg = self.cfg
        if cfg.cookie or cfg.auth_headers:
            jar = requests.cookies.RequestsCookieJar()
            host = urlparse(cfg.base_url).hostname or ""
            if "." not in host:
                host += ".local"            # how cookiejar names dotless hosts
            for part in (cfg.cookie or "").split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    jar.set(k, v, domain=host, path="/")
            self.http.adopt_auth(jar, cfg.auth_headers)
            bits = []
            if jar:
                bits.append("%d cookie(s)" % len(jar))
            if cfg.auth_headers:
                bits.append("header(s): " + ", ".join(cfg.auth_headers))
            log.info("Using supplied auth (%s); skipping login.", " + ".join(bits))
            return self._verify_supplied()
        if cfg.login_kind == "none" or not cfg.login_url:
            log.info("No login configured - scanning unauthenticated.")
            return True

        self.http.logging_in = True
        try:
            if cfg.login_kind == "json":
                return self._login_json()
            return self._login_form()
        finally:
            self.http.logging_in = False

    def _verify_supplied(self) -> bool:
        """Open the app with the supplied cookie/token. Fail only if it clearly
        looks unauthenticated (401/403, or bounced to the login host); a plain
        200 is accepted (single-page apps serve their shell either way)."""
        r = self.http.get(self.cfg.base_url, allow_redirects=True)
        if r is None:
            log.error("Could not open %s with the supplied auth.", self.cfg.base_url)
            return False
        if r.status_code in (401, 403):
            log.error("App returned HTTP %s: the token/cookie is wrong or expired.",
                      r.status_code)
            return False
        login_host = urlparse(self.cfg.login_url or "").hostname
        if login_host and urlparse(r.url).hostname == login_host:
            log.error("App bounced to the login page (%s): auth not accepted. "
                      "Grab a fresh token - Okta tokens expire quickly.", login_host)
            return False
        marker = self.cfg.logged_in_marker
        if marker and marker not in (r.text or ""):
            log.warning("Logged-in marker %r not found on %s. The app may be a "
                        "single-page app that fills in after load; proceeding.",
                        marker, r.url.split("?")[0])
        else:
            log.info("Auth looks good. App page: %s", r.url.split("?")[0])
        return True

    @staticmethod
    def _password_form(html_text: str):
        soup = BeautifulSoup(html_text or "", "html.parser")
        for f in soup.find_all("form"):
            if f.find("input", attrs={"type": re.compile("^password$", re.I)}):
                return f
        return None

    def _login_form(self) -> bool:
        cfg = self.cfg
        r = self.http.get(cfg.login_url, allow_redirects=True)
        if r is None:
            log.error("Could not load login page.")
            return False
        form = self._password_form(r.text)
        if form is None:
            log.error("No password form in the HTML at %s. The page is probably "
                      "built by JavaScript or asks for the username first. Use "
                      "--login-kind json with the login API URL, or --cookie.",
                      r.url.split("?")[0])
            return False

        # Work out the field names, and carry over every hidden field
        # (CSRF tokens, __VIEWSTATE, ReturnUrl, RelayState, ...).
        payload: dict[str, str] = {}
        user_field, pass_field = cfg.user_field, cfg.pass_field
        last_text = ""
        for inp in form.find_all("input"):
            name, kind = inp.get("name"), (inp.get("type") or "text").lower()
            if not name:
                continue
            if kind == "hidden":
                payload[name] = inp.get("value", "")
            elif kind in ("text", "email", "tel"):
                last_text = name
            elif kind == "password":
                user_field = user_field or last_text
                pass_field = pass_field or name
        submit = form.find(["button", "input"], attrs={"type": "submit", "name": True})
        if submit is not None:
            payload[submit["name"]] = submit.get("value", "")
        if not user_field or not pass_field:
            log.error("Could not detect the login field names. Set USER_FIELD "
                      "and PASS_FIELD.")
            return False
        log.info("Login fields: user=%s password=%s", user_field, pass_field)
        payload[user_field] = cfg.username or ""
        payload[pass_field] = cfg.password or ""
        payload.update(cfg.extra_login_fields)
        meta = self._csrf_fields(r.text).get("_meta_csrf")
        headers = {"X-CSRF-Token": meta} if meta else {}

        action = urljoin(r.url, form.get("action") or r.url)
        if not self.http.host_allowed(action):
            log.error("The login form posts to %s, which is not allowed. If that "
                      "is right, add it to LOGIN_ONLY_HOSTS.",
                      urlparse(action).hostname)
            return False
        resp = self.http.post(action, data=payload, headers=headers,
                              allow_redirects=True)
        return self._confirm_auth(self._follow_handoff(resp))

    def _follow_handoff(self, resp):
        """Submit the hidden auto-post forms that SAML/OIDC logins use to pass
        you from the login site to the application site."""
        for _ in range(5):
            if resp is None:
                return None
            form = BeautifulSoup(resp.text or "", "html.parser").find("form")
            if form is None or (form.get("method") or "").upper() != "POST":
                return resp
            data, visible = {}, False
            for inp in form.find_all(["input", "textarea", "select"]):
                kind = (inp.get("type") or "text").lower()
                if kind == "hidden" and inp.get("name"):
                    data[inp["name"]] = inp.get("value", "")
                elif kind != "submit":
                    visible = True
            if visible or not any(re.fullmatch(
                    r"SAMLResponse|SAMLRequest|id_token|code|access_token|wresult|token",
                    k, re.I) for k in data):
                return resp
            action = urljoin(resp.url, form.get("action") or resp.url)
            log.info("Passing login on to %s", urlparse(action).hostname)
            resp = self.http.post(action, data=data, allow_redirects=True)
        return resp

    def _login_json(self) -> bool:
        cfg = self.cfg
        body = {cfg.user_field or "username": cfg.username,
                cfg.pass_field or "password": cfg.password}
        body.update(cfg.extra_login_fields)
        resp = self.http.post(cfg.login_url, json=body, allow_redirects=True)
        if resp is None:
            return False
        # harvest bearer token if present
        try:
            data = resp.json()
        except ValueError:
            data = {}
        token = None
        for k in ("access_token", "token", "jwt", "id_token", "accessToken"):
            if isinstance(data, dict) and data.get(k):
                token = data[k]
                break
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http.adopt_auth(self.http.session().cookies, headers)
        return self._confirm_auth(resp, already_adopted=True)

    def _confirm_auth(self, resp, already_adopted: bool = False) -> bool:
        if resp is None:
            log.error("Login request failed.")
            return False
        if resp.status_code >= 400:
            log.error("Login was rejected: HTTP %s from %s", resp.status_code,
                      urlparse(resp.url).hostname)
            return False
        # Open the app itself: this proves the login carried over to that site.
        app = self._follow_handoff(
            self.http.get(self.cfg.base_url, allow_redirects=True))
        if app is None or app.is_redirect or app.status_code >= 400:
            log.error("Logged in, but the app page did not open (HTTP %s). See any "
                      "blocked host above; add it to LOGIN_ONLY_HOSTS if it is "
                      "part of your login.", getattr(app, "status_code", "none"))
            return False
        if self._password_form(app.text) is not None:
            log.error("Login failed: the app still shows a login form. Check the "
                      "username, password and field names.")
            return False
        marker = self.cfg.logged_in_marker
        if marker and marker not in app.text and marker not in (resp.text or ""):
            log.error("Login failed: marker %r not found.", marker)
            return False
        if not marker:
            log.warning("No LOGIN_MARKER set, so login is likely but not proven.")
        if not already_adopted:
            self.http.adopt_auth(self.http.session().cookies, {})
        else:
            self.http.adopt_auth(self.http.session().cookies, self.http._headers)
        log.info("Login OK. App page: %s", app.url.split("?")[0])
        return True


# --------------------------------------------------------------------------- #
# Endpoint extraction from JS / HTML
# --------------------------------------------------------------------------- #
JS_URL_RE = re.compile(
    r"""["'`](?P<u>/(?:[A-Za-z0-9_\-./]+)"""
    r"""(?:\?[A-Za-z0-9_\-=&%./]+)?)["'`]"""
)
FETCH_RE = re.compile(r"""(?:fetch|axios\.\w+|\.(?:get|post|put|delete|patch))\s*\(\s*["'`](?P<u>[^"'`]+)["'`]""")
ROUTE_RE = re.compile(r"""(?:path|url|route|endpoint)\s*[:=]\s*["'`](?P<u>/[^"'`]+)["'`]""", re.I)


def extract_js_endpoints(text: str, base: str) -> set[str]:
    found: set[str] = set()
    for rx in (FETCH_RE, ROUTE_RE, JS_URL_RE):
        for m in rx.finditer(text):
            u = m.group("u")
            if u.startswith(("http://", "https://", "/")):
                found.add(urljoin(base, u))
    return found


# --------------------------------------------------------------------------- #
# Crawler
# --------------------------------------------------------------------------- #
def site_roots(cfg: ScanConfig) -> list[str]:
    """The app URL, plus the root of each site being scanned."""
    roots = [cfg.base_url.rstrip("/") + "/"]
    for u in (cfg.base_url, cfg.login_url):
        if u:
            p = urlparse(u)
            root = f"{p.scheme}://{p.netloc}/"
            if (p.hostname or "").lower() in cfg.scope_hosts and root not in roots:
                roots.append(root)
    return roots


class Crawler:
    def __init__(self, http: Http, cfg: ScanConfig, scope: Scope):
        self.http = http
        self.cfg = cfg
        self.scope = scope
        self.seen_urls: set[str] = set()
        self.endpoints: dict[tuple, Endpoint] = {}
        self.forms: dict[tuple, FormModel] = {}
        self.skipped_dangerous: set[str] = set()
        self._lock = threading.Lock()

    def _record_endpoint(self, ep: Endpoint) -> None:
        with self._lock:
            self.endpoints.setdefault(ep.key(), ep)

    def _record_form(self, fm: FormModel) -> None:
        with self._lock:
            self.forms.setdefault(fm.key(), fm)

    def _normalize(self, url: str) -> str:
        p = urlparse(url)
        return urlunparse((p.scheme, p.netloc, p.path, p.params, p.query, ""))

    def seed(self) -> list[str]:
        seeds = [self.cfg.base_url]
        if self.cfg.login_url:
            seeds.append(self.cfg.login_url)    # dropped later if not in scope
        for root in site_roots(self.cfg):
            for path in ("/robots.txt", "/sitemap.xml"):
                r = self.http.get(urljoin(root, path), allow_redirects=True)
                if r is None or r.status_code >= 400:
                    continue
                if "robots" in path:
                    found = re.findall(r"^(?:Allow|Disallow|Sitemap):\s*(\S+)",
                                       r.text, re.I | re.M)
                else:
                    found = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text, re.I)
                seeds += [u for u in (urljoin(root, f) for f in found)
                          if self.scope.allows(u)]
        return seeds

    def discover_api_specs(self) -> None:
        candidates = [
            "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
            "/api-docs", "/api/swagger.json", "/swagger/v1/swagger.json",
            "/openapi.yaml", "/.well-known/openapi.json",
        ]
        for u in dict.fromkeys(urljoin(root, c) for root in site_roots(self.cfg)
                               for c in candidates):
            if not self.scope.allows(u):
                continue
            r = self.http.get(u, allow_redirects=True)
            if r is None or r.status_code >= 400:
                continue
            try:
                spec = r.json()
            except ValueError:
                continue
            paths = spec.get("paths", {}) if isinstance(spec, dict) else {}
            base_path = ""
            if isinstance(spec.get("basePath"), str):
                base_path = spec["basePath"]
            for p, methods in paths.items():
                full = urljoin(u, base_path.rstrip("/") + "/" + p.lstrip("/"))
                if not self.scope.allows(full):
                    continue
                if isinstance(methods, dict):
                    for verb in methods:
                        if verb.lower() in ("get", "post", "put", "delete", "patch"):
                            self._record_endpoint(
                                Endpoint(full, verb.upper(), source="openapi"))
            log.info("Parsed API spec at %s (%d paths)", u, len(paths))

    def _parse_page(self, url: str, depth: int, frontier: deque) -> None:
        r = self.http.get(url, allow_redirects=False)
        if r is None:
            return
        # follow a single redirect inside scope
        if r.status_code in (301, 302, 303, 307, 308):
            loc = r.headers.get("Location", "")
            nxt = urljoin(url, loc)
            if self.scope.allows(nxt) and self._normalize(nxt) not in self.seen_urls:
                frontier.append((nxt, depth))
            return
        self._record_endpoint(Endpoint(url, "GET", source="crawl",
                                       params=tuple(k for k, _ in parse_qsl(urlparse(url).query))))
        ctype = r.headers.get("Content-Type", "")
        if "javascript" in ctype or url.endswith(".js"):
            for ep in extract_js_endpoints(r.text, url):
                if self.scope.allows(ep):
                    self._record_endpoint(Endpoint(ep, "GET", source="js"))
            return
        if "html" not in ctype and "<html" not in (r.text[:500].lower()):
            return

        soup = BeautifulSoup(r.text, "html.parser")

        # links
        for a in soup.find_all("a", href=True):
            nxt = urljoin(url, a["href"])
            nnxt = self._normalize(nxt)
            if not self.scope.allows(nxt):
                continue
            if DANGEROUS_URL.search(nxt):
                with self._lock:
                    self.skipped_dangerous.add(nxt)
                self._record_endpoint(Endpoint(nxt, "GET", source="crawl",
                    params=tuple(k for k, _ in parse_qsl(urlparse(nxt).query))))
                continue                 # never request a destructive link
            if nnxt not in self.seen_urls and depth + 1 <= self.cfg.max_depth:
                frontier.append((nxt, depth + 1))
        # src-bearing resources that may be JS endpoints
        for tag in soup.find_all(["script", "iframe"], src=True):
            nxt = urljoin(url, tag["src"])
            if self.scope.allows(nxt) and self._normalize(nxt) not in self.seen_urls:
                if nxt.endswith(".js") and depth + 1 <= self.cfg.max_depth:
                    frontier.append((nxt, depth + 1))
        # inline script endpoints
        for s in soup.find_all("script"):
            if s.string:
                for ep in extract_js_endpoints(s.string, url):
                    if self.scope.allows(ep):
                        self._record_endpoint(Endpoint(ep, "GET", source="js"))

        # forms
        for form in soup.find_all("form"):
            action = urljoin(url, form.get("action") or url)
            if not self.scope.allows(action):
                continue
            method = (form.get("method") or "GET").upper()
            inputs: dict[str, str] = {}
            types: dict[str, str] = {}
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if name:
                    inputs[name] = inp.get("value", "") or ""
                    types[name] = (inp.get("type") or
                                   ("text" if inp.name == "input" else inp.name)).lower()
            self._record_form(FormModel(action, method, inputs, url, types))
            self._record_endpoint(Endpoint(action, method, source="form",
                                           params=tuple(inputs)))

    def crawl(self) -> None:
        frontier: deque = deque()
        for s in self.seed():
            if self.scope.allows(s):
                frontier.append((s, 0))
        self.discover_api_specs()

        pages = 0
        while frontier and pages < self.cfg.max_pages:
            batch: list[tuple[str, int]] = []
            while frontier and len(batch) < self.cfg.threads:
                url, depth = frontier.popleft()
                nurl = self._normalize(url)
                if nurl in self.seen_urls:
                    continue
                self.seen_urls.add(nurl)
                batch.append((url, depth))
            if not batch:
                break
            with futures.ThreadPoolExecutor(max_workers=self.cfg.threads) as pool:
                futs = [pool.submit(self._parse_page, u, d, frontier) for u, d in batch]
                for _ in futures.as_completed(futs):
                    pass
            pages += len(batch)
            if pages % 50 == 0:
                log.info("Crawled %d pages, %d endpoints, %d forms",
                         pages, len(self.endpoints), len(self.forms))
        log.info("Crawl done: %d pages, %d endpoints, %d forms",
                 pages, len(self.endpoints), len(self.forms))


# --------------------------------------------------------------------------- #
# Content discovery (wordlist)
# --------------------------------------------------------------------------- #
DEFAULT_WORDLIST = [
    "admin", "administrator", "login", "dashboard", "config", "config.json",
    "configuration", "setup", "install", "backup", "backups", "db", "database",
    ".git/HEAD", ".env", ".env.local", "env", "debug", "test", "status",
    "health", "healthz", "metrics", "actuator", "actuator/env", "actuator/health",
    "api", "api/v1", "api/v2", "graphql", "graphiql", "swagger-ui.html",
    "swagger", "console", "phpinfo.php", "server-status", "server-info",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "web.config",
    "wp-login.php", "wp-admin", "user", "users", "account", "profile",
    "settings", "upload", "uploads", "files", "download", "report", "reports",
    "internal", "private", "secret", "tmp", "old", "bak", "logs", "log",
    ".DS_Store", "package.json", "composer.json", "Dockerfile", "docker-compose.yml",
]

SENSITIVE_FILE_SIGNS = {
    ".env": r"(APP_KEY|DB_PASSWORD|SECRET|AWS_)",
    ".git/HEAD": r"ref:\s*refs/",
    "package.json": r'"dependencies"',
    "web.config": r"<configuration",
    ".DS_Store": r"Bud1",
}


class ContentDiscovery:
    def __init__(self, http: Http, cfg: ScanConfig, scope: Scope,
                 crawler: Crawler, findings: FindingStore):
        self.http = http
        self.cfg = cfg
        self.scope = scope
        self.crawler = crawler
        self.findings = findings

    def words(self) -> list[str]:
        if self.cfg.wordlist_path and os.path.isfile(self.cfg.wordlist_path):
            with open(self.cfg.wordlist_path, encoding="utf-8", errors="ignore") as fh:
                return [w.strip() for w in fh if w.strip() and not w.startswith("#")]
        return DEFAULT_WORDLIST

    def _probe(self, job: tuple[str, str]) -> None:
        root, word = job
        u = urljoin(root, word.lstrip("/"))
        if not self.scope.allows(u):
            return
        r = self.http.get(u, allow_redirects=False)
        if r is None:
            return
        if r.status_code in (200, 201, 204, 301, 302, 401, 403):
            self.crawler._record_endpoint(Endpoint(u, "GET", source="wordlist"))
        if r.status_code == 200:
            for name, sign in SENSITIVE_FILE_SIGNS.items():
                if word.endswith(name) and re.search(sign, r.text[:4096]):
                    self.findings.add(Finding(
                        title=f"Sensitive file exposed: {name}",
                        severity="high",
                        url=u, param="",
                        evidence=f"HTTP 200 and content matched /{sign}/",
                        reproduction=f"curl -s '{u}' | head",
                        remediation="Remove the file from the web root or block it at "
                                    "the server/CDN. Rotate any secrets it exposed.",
                        confidence="firm", category="info-disclosure"))

    def run(self) -> None:
        if not self.cfg.content_discovery:
            return
        words = self.words()
        jobs = [(root, w) for root in site_roots(self.cfg) for w in words]
        log.info("Content discovery: %d candidates", len(jobs))
        with futures.ThreadPoolExecutor(max_workers=self.cfg.threads) as pool:
            list(pool.map(self._probe, jobs))


# --------------------------------------------------------------------------- #
# Vulnerability checks (non-destructive, detection-first)
# --------------------------------------------------------------------------- #
SQL_ERRORS = re.compile(
    r"(SQL syntax.*MySQL|Warning.*mysqli?|PostgreSQL.*ERROR|"
    r"ORA-\d{5}|Microsoft OLE DB Provider for SQL|"
    r"SQLiteException|Unclosed quotation mark after the character string|"
    r"org\.hibernate\.|SQLSTATE\[)", re.I)

STACK_TRACE = re.compile(
    r"(Traceback \(most recent call last\)|Exception in thread|"
    r"at [\w.$]+\([\w.]+\.java:\d+\)|System\.\w+Exception|"
    r"<b>Fatal error</b>|Whitelabel Error Page|"
    r"Microsoft \.NET Framework|werkzeug\.exceptions)", re.I)


# Forms we never auto-submit: destructive or account-affecting actions.
DANGEROUS_FORM = re.compile(
    r"(delete|remove|destroy|drop|purge|logout|signout|pay|purchase|checkout|"
    r"transfer|password|reset|unsubscribe|deactivate|close-account)", re.I)
# URLs we never request: a GET to one of these can change or destroy data.
# Edit this list to match your app's verbs.
DANGEROUS_URL = re.compile(
    r"(?:^|[/?&=._-])(?:delete|destroy|remove|drop|purge|deactivate|disable|"
    r"revoke|terminate|logout|signout|signoff|logoff|unsubscribe|withdraw|"
    r"refund|wipe|truncate|reset|approve|reject|cancel|void|close-account|"
    r"send|transfer|pay|checkout)(?:[/?&=._-]|$)", re.I)
TOKEN_FIELD = re.compile(
    r"csrf|token|authenticity|nonce|__requestverification|__viewstate|"
    r"__eventvalidation", re.I)

# Web-shell fingerprints. STRONG = named tooling, safe to match on any page.
# WEAK = generic command-runner traits, only meaningful on a suspicious filename.
SHELL_STRONG = re.compile(
    r"(c99shell|r57shell|\bWSO \d|b374k|FilesMan|AntSword|ASPXSpy|JspSpy|"
    r"JSP File Browser|Georg says|p0wny|weevely)", re.I)
SHELL_WEAK = re.compile(
    r"""(<input[^>]+name=["']?(cmd|command|exec|pass|pwd)["']?|uname -a|"""
    r"""cmd\.exe|/bin/(ba)?sh|shell_exec|passthru|Runtime\.getRuntime|"""
    r"""ProcessStartInfo)""", re.I)
EXEC_EXT_RE = re.compile(r"\.(php|phtml|aspx|ashx|asmx|asp|jsp|jspx|cfm)$", re.I)
SHELL_NAMES = [
    "shell", "cmd", "c99", "r57", "wso", "b374k", "webshell", "backdoor",
    "up", "upload", "uploader", "test", "tmp", "temp", "1", "x", "a", "aa",
    "sh", "eval", "tunnel", "regeorg", "aspxspy", "cmdasp", "bx", "ice",
    "godzilla", "ant", "indexx", "index1", "default1", "error1", "help1",
    "info", "adminer", "conf", "db", "ss",
]
COMMON_DROP_DIRS = [
    "uploads", "upload", "files", "images", "img", "media", "tmp", "temp",
    "assets", "static", "content", "includes", "css", "js", "aspnet_client",
]


def rand_token(n: int = 8) -> str:
    return "zx" + "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


class VulnScanner:
    def __init__(self, http: Http, cfg: ScanConfig, scope: Scope,
                 findings: FindingStore):
        self.http = http
        self.cfg = cfg
        self.scope = scope
        self.findings = findings

    # ---- passive: response-level checks -------------------------------- #
    def check_headers_and_cookies(self, url: str) -> None:
        r = self.http.get(url, allow_redirects=False)
        if r is None:
            return
        h = {k.lower(): v for k, v in r.headers.items()}
        _p = urlparse(url)
        site = f"{_p.scheme}://{_p.netloc}"     # report site-wide issues once

        missing = []
        if "content-security-policy" not in h:
            missing.append("Content-Security-Policy")
        if urlparse(url).scheme == "https" and "strict-transport-security" not in h:
            missing.append("Strict-Transport-Security")
        if "x-content-type-options" not in h:
            missing.append("X-Content-Type-Options")
        if "x-frame-options" not in h and "content-security-policy" not in h:
            missing.append("X-Frame-Options (or CSP frame-ancestors)")
        if missing:
            self.findings.add(Finding(
                title="Missing security response headers",
                severity="low", url=site, param="",
                evidence="Absent: " + ", ".join(missing) + f" (first seen on {url})",
                reproduction=f"curl -sI '{url}'",
                remediation="Add the listed headers at the app or edge. "
                            "CSP and HSTS give the most protection.",
                confidence="firm", category="headers"))

        # verbose server banner
        banner = h.get("server", "") + " " + h.get("x-powered-by", "")
        if re.search(r"\d+\.\d+", banner):
            self.findings.add(Finding(
                title="Version disclosure in response headers",
                severity="info", url=site, param="",
                evidence=f"Server/X-Powered-By: {banner.strip()} (first seen on {url})",
                reproduction=f"curl -sI '{url}'",
                remediation="Strip or genericize Server and X-Powered-By headers.",
                confidence="firm", category="info-disclosure"))

        # cookie flags
        for raw in r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw, "headers") else []:
            low = raw.lower()
            name = raw.split("=", 1)[0]
            problems = []
            if "httponly" not in low:
                problems.append("HttpOnly")
            if urlparse(url).scheme == "https" and "secure" not in low:
                problems.append("Secure")
            if "samesite" not in low:
                problems.append("SameSite")
            if problems:
                self.findings.add(Finding(
                    title=f"Cookie missing flags: {name}",
                    severity="low", url=url, param=name,
                    evidence=f"Set-Cookie lacks: {', '.join(problems)}",
                    reproduction=f"curl -sI '{url}' | grep -i set-cookie",
                    remediation="Set HttpOnly, Secure and an explicit SameSite on "
                                "session cookies.",
                    confidence="firm", category="cookies"))

    def check_info_disclosure(self, url: str) -> None:
        r = self.http.get(url, allow_redirects=False)
        if r is None or not r.text:
            return
        if SHELL_STRONG.search(r.text[:8192]):
            self.findings.add(Finding(
                title="Page content matches a known web shell",
                severity="critical", url=url, param="",
                evidence="Response body contains a named web-shell signature.",
                reproduction=f"curl -s '{url}' | head -40",
                remediation="Do not interact with it. Preserve a copy with hash and "
                            "timestamps, compare against the release build, check "
                            "production for the same path, and pull its access logs.",
                confidence="firm", category="backdoor"))
        if STACK_TRACE.search(r.text[:8192]):
            self.findings.add(Finding(
                title="Verbose error / stack trace disclosure",
                severity="medium", url=url, param="",
                evidence="Response body contains a framework stack trace.",
                reproduction=f"curl -s '{url}' | head -40",
                remediation="Disable debug mode in production; return generic errors; "
                            "log details server-side only.",
                confidence="firm", category="info-disclosure"))

    def check_directory_listing(self, url: str) -> None:
        r = self.http.get(url, allow_redirects=False)
        if r is None:
            return
        if r.status_code == 200 and re.search(r"<title>Index of /|Directory listing for",
                                              r.text[:1024], re.I):
            self.findings.add(Finding(
                title="Directory listing enabled",
                severity="medium", url=url, param="",
                evidence="Response shows an auto-generated index page.",
                reproduction=f"curl -s '{url}'",
                remediation="Disable auto-indexing (e.g. Options -Indexes).",
                confidence="firm", category="misconfig"))

    def check_cors(self, url: str) -> None:
        evil = "https://evil.example"
        r = self.http.get(url, headers={"Origin": evil}, allow_redirects=False)
        if r is None:
            return
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == evil or acao == "*":
            sev = "high" if (acao == evil and acac.lower() == "true") else "low"
            self.findings.add(Finding(
                title="Permissive CORS policy",
                severity=sev, url=url, param="",
                evidence=f"ACAO reflected/({acao}) ACAC={acac or 'none'} for Origin {evil}",
                reproduction=f"curl -s -H 'Origin: {evil}' -I '{url}'",
                remediation="Reflect only an allowlist of trusted origins; never pair "
                            "a reflected origin with Allow-Credentials: true.",
                confidence="firm" if sev == "high" else "tentative",
                category="cors"))

    # ---- active (safe) param checks ------------------------------------ #
    def _mutations(self, url: str) -> list[tuple[str, dict[str, str]]]:
        """Return (param_name, query_dict) for each query param present."""
        p = urlparse(url)
        q = dict(parse_qsl(p.query))
        return [(name, dict(q)) for name in q]

    def _rebuild(self, url: str, q: dict[str, str]) -> str:
        p = urlparse(url)
        return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(q), ""))

    def check_reflected_xss(self, url: str) -> None:
        for name, q in self._mutations(url):
            token = rand_token()
            marker = f'{token}<svg>"\''
            q[name] = marker
            test = self._rebuild(url, q)
            r = self.http.get(test, allow_redirects=False)
            if r is None or not r.text:
                continue
            body = r.text
            ctype = r.headers.get("Content-Type", "")
            # only meaningful if reflected unencoded in an HTML response
            if "html" in ctype and f"{token}<svg>" in body:
                self.findings.add(Finding(
                    title="Reflected input without output encoding (possible XSS)",
                    severity="high", url=url, param=name,
                    evidence=f"Marker '{token}<svg>' reflected unencoded.",
                    reproduction=f"curl -s '{test}' | grep -o '{token}<svg>'",
                    remediation="Context-aware output encoding; a strict CSP as "
                                "defense in depth. Verify manually before reporting.",
                    confidence="tentative", category="xss"))

    def check_sqli(self, url: str) -> None:
        for name, q in self._mutations(url):
            base = self.http.get(url, allow_redirects=False)
            if base is None:
                continue
            base_len = len(base.text or "")
            # error-based
            q_err = dict(q)
            q_err[name] = (q.get(name, "") or "1") + "'"
            r = self.http.get(self._rebuild(url, q_err), allow_redirects=False)
            if r is not None and r.text and SQL_ERRORS.search(r.text):
                self.findings.add(Finding(
                    title="SQL error triggered by quote (possible SQL injection)",
                    severity="high", url=url, param=name,
                    evidence="A single quote produced a database error string.",
                    reproduction=f"curl -s \"{self._rebuild(url, q_err)}\"",
                    remediation="Use parameterized queries / prepared statements. "
                                "Verify manually with a tool like sqlmap on this param.",
                    confidence="tentative", category="sqli"))
                continue
            # boolean-based differential.
            # Measure the page's natural variance first, then require the TRUE
            # payload to look like the baseline AND the FALSE payload to differ,
            # and confirm it a second time, so dynamic pages don't false-positive.
            orig = q.get(name, "") or "1"
            base2 = self.http.get(url, allow_redirects=False)
            if base2 is None or not base2.text:
                continue
            variance = abs(base_len - len(base2.text))
            thresh = max(120, variance * 4, int(0.30 * base_len))
            q_true = dict(q); q_true[name] = f"{orig}' OR '1'='1"
            q_false = dict(q); q_false[name] = f"{orig}' AND '1'='2"

            def _matches() -> Optional[tuple[int, int]]:
                rt = self.http.get(self._rebuild(url, q_true), allow_redirects=False)
                rf = self.http.get(self._rebuild(url, q_false), allow_redirects=False)
                if rt is None or rf is None or not rt.text or not rf.text:
                    return None
                lt, lf = len(rt.text), len(rf.text)
                if abs(lt - base_len) <= thresh and abs(lf - base_len) > thresh:
                    return (lt, lf)
                return None

            first = _matches()
            if first and _matches():        # same directional pattern twice
                lt, lf = first
                self.findings.add(Finding(
                    title="Boolean-based response differential (possible SQL injection)",
                    severity="high", url=url, param=name,
                    evidence=(f"TRUE payload tracks the baseline (~{base_len}b, "
                              f"{lt}b) while FALSE diverges ({lf}b); variance ~{variance}b."),
                    reproduction=(f"TRUE:  curl -s \"{self._rebuild(url, q_true)}\" | wc -c\n"
                                  f"FALSE: curl -s \"{self._rebuild(url, q_false)}\" | wc -c"),
                    remediation="Parameterized queries. Confirm manually before reporting.",
                    confidence="tentative", category="sqli"))
                continue
            # bounded time-based, only in aggressive mode
            if self.cfg.aggressive:
                q_t = dict(q); q_t[name] = f"{orig}'||pg_sleep(5)--"
                t0 = time.monotonic()
                rt2 = self.http.get(self._rebuild(url, q_t), allow_redirects=False,
                                    timeout=12)
                dt = time.monotonic() - t0
                if rt2 is not None and dt > 4.5:
                    self.findings.add(Finding(
                        title="Time-based response delay (possible blind SQL injection)",
                        severity="high", url=url, param=name,
                        evidence=f"Sleep payload delayed response ~{dt:.1f}s.",
                        reproduction=f"time curl -s \"{self._rebuild(url, q_t)}\"",
                        remediation="Parameterized queries. Confirm manually; time-based "
                                    "signals can be false positives under load.",
                        confidence="tentative", category="sqli"))

    def check_open_redirect(self, url: str) -> None:
        canary = "https://evil.example/oredir"
        for name, q in self._mutations(url):
            if not re.search(r"(url|next|redirect|return|dest|target|continue|goto)",
                             name, re.I):
                continue
            q[name] = canary
            test = self._rebuild(url, q)
            r = self.http.get(test, allow_redirects=False)
            if r is None:
                continue
            loc = r.headers.get("Location", "")
            if loc.startswith(canary) or loc == canary:
                self.findings.add(Finding(
                    title="Open redirect",
                    severity="medium", url=url, param=name,
                    evidence=f"Location header redirects to external canary: {loc}",
                    reproduction=f"curl -sI \"{test}\" | grep -i location",
                    remediation="Allowlist redirect targets or use relative paths only.",
                    confidence="firm", category="open-redirect"))

    def check_missing_auth(self, url: str) -> None:
        """Compare authed vs no-cookie response to flag endpoints that don't enforce auth."""
        authed = self.http.get(url, allow_redirects=False)
        if authed is None or authed.status_code >= 400:
            return
        # a fresh anonymous session (no adopted cookies/headers)
        anon = requests.Session()
        anon.headers.update({"User-Agent": self.cfg.user_agent})
        anon.verify = self.cfg.verify_tls
        try:
            self.http.limiter.wait()
            r = anon.get(url, timeout=self.cfg.timeout, allow_redirects=False)
        except requests.RequestException:
            return
        if r.status_code == 200 and authed.status_code == 200:
            # similar sized bodies -> likely same content served without auth
            if authed.text and r.text and abs(len(authed.text) - len(r.text)) < max(40, int(0.1 * len(authed.text))):
                self.findings.add(Finding(
                    title="Endpoint reachable without authentication",
                    severity="medium", url=url, param="",
                    evidence="Anonymous request returned 200 with near-identical body "
                             "to the authenticated request.",
                    reproduction=f"curl -s -o /dev/null -w '%{{http_code}}' '{url}'  "
                                 "# with no session cookie",
                    remediation="Enforce authorization server-side on every sensitive "
                                "route; don't rely on the UI hiding it. Verify intent "
                                "(some endpoints are public by design).",
                    confidence="tentative", category="authz"))

    def check_csrf(self, form: FormModel) -> None:
        if form.method.upper() != "POST":
            return
        has_token = any(re.search(r"csrf|token|authenticity|nonce|__requestverification",
                                  k, re.I) for k in form.inputs)
        if not has_token:
            self.findings.add(Finding(
                title="State-changing form without anti-CSRF token",
                severity="medium", url=form.action, param="",
                evidence=f"POST form on {form.url_found_on} has no CSRF token field. "
                         f"Fields: {', '.join(form.inputs) or '(none)'}",
                reproduction="Submit the form cross-site from a different origin and "
                             "observe whether the action succeeds.",
                remediation="Add a per-session/per-request CSRF token and validate it; "
                            "or rely on SameSite=Strict cookies plus origin checks.",
                confidence="tentative", category="csrf"))


    # ---- active (opt-in): form field checks ----------------------------- #
    def _form_defaults(self, form: FormModel) -> dict[str, str]:
        fill = {"email": "qa-scan@example.com", "number": "1", "tel": "5550100",
                "url": "https://example.com", "date": "2026-01-01"}
        data: dict[str, str] = {}
        for name, val in form.inputs.items():
            t = form.types.get(name, "text")
            if t in ("file", "image", "reset", "button"):
                continue
            if val == "" and t not in ("hidden", "submit"):
                val = fill.get(t, "test")
            data[name] = val
        return data

    def _submit(self, form: FormModel, data: dict[str, str]):
        if form.method.upper() == "POST":
            return self.http.post(form.action, data=data, allow_redirects=True)
        return self.http.get(form.action, params=data, allow_redirects=True)

    def check_form_injection(self, form: FormModel) -> None:
        """Submit each form with harmless markers. Skips destructive and
        credential forms. Creates test records - lower environments only."""
        blob = " ".join([form.action, *form.inputs.keys(), *form.inputs.values()])
        if DANGEROUS_FORM.search(blob) or "password" in form.types.values():
            return
        base_data = self._form_defaults(form)
        base = self._submit(form, base_data)
        if base is None:
            return
        base_trace = bool(STACK_TRACE.search((base.text or "")[:8192]))
        fields = [n for n in base_data
                  if not TOKEN_FIELD.search(n)
                  and form.types.get(n, "text") not in ("submit", "checkbox", "radio")]
        where = (f"{form.method.upper()} form at {form.action} "
                 f"(found on {form.url_found_on})")
        for name in fields[:12]:
            token = rand_token()
            marker = f'{token}<svg>"\''
            d = dict(base_data)
            d[name] = marker
            r = self._submit(form, d)
            if (r is not None and r.text
                    and "html" in r.headers.get("Content-Type", "")
                    and f"{token}<svg>" in r.text):
                self.findings.add(Finding(
                    title="Form input reflected without output encoding (possible XSS)",
                    severity="high", url=form.action, param=name,
                    evidence=f"Marker '{token}<svg>' came back unencoded.",
                    reproduction=f"Submit the {where} with field '{name}' set to: "
                                 f"{marker}",
                    remediation="Context-aware output encoding plus a strict CSP. "
                                "Also check where this value is displayed later "
                                "(stored XSS is not detected here).",
                    confidence="tentative", category="xss"))
            d = dict(base_data)
            d[name] = (base_data.get(name) or "1") + "'"
            r = self._submit(form, d)
            if r is None or not r.text:
                continue
            if SQL_ERRORS.search(r.text):
                self.findings.add(Finding(
                    title="SQL error triggered by quote in form field "
                          "(possible SQL injection)",
                    severity="high", url=form.action, param=name,
                    evidence="A single quote produced a database error string.",
                    reproduction=f"Submit the {where} with a single quote appended "
                                 f"to field '{name}'.",
                    remediation="Parameterized queries / prepared statements. "
                                "Confirm by hand before reporting.",
                    confidence="tentative", category="sqli"))
            elif not base_trace and STACK_TRACE.search(r.text[:8192]):
                self.findings.add(Finding(
                    title="Form input triggers an unhandled server error",
                    severity="medium", url=form.action, param=name,
                    evidence="A single quote produced a stack trace that the "
                             "normal submission did not.",
                    reproduction=f"Submit the {where} with a single quote appended "
                                 f"to field '{name}'.",
                    remediation="Validate input and handle errors generically. "
                                "Unhandled errors on input often mark an "
                                "injectable code path - review this handler.",
                    confidence="tentative", category="input-handling"))


# --------------------------------------------------------------------------- #
# Backdoor / web-shell hunt (read-only GETs; never sends commands)
# --------------------------------------------------------------------------- #
class BackdoorHunt:
    def __init__(self, http: Http, cfg: ScanConfig, scope: Scope,
                 crawler: Crawler, findings: FindingStore):
        self.http = http
        self.cfg = cfg
        self.scope = scope
        self.crawler = crawler
        self.findings = findings
        self._baseline: dict[tuple, tuple] = {}
        self._lock = threading.Lock()
        self.blocked: list[str] = []

    def _exts(self) -> list[str]:
        exts: list[str] = []

        def add(*names: str) -> None:
            for n in names:
                if n not in exts:
                    exts.append(n)

        for ep in self.crawler.endpoints.values():
            m = EXEC_EXT_RE.search(urlparse(ep.url).path)
            if m:
                add(m.group(1).lower())
        r = self.http.get(self.cfg.base_url, allow_redirects=True)
        hint = " ".join(self.http._cookies.keys())
        if r is not None:
            hint += " " + r.headers.get("X-Powered-By", "") + " " + \
                    r.headers.get("Server", "") + " " + " ".join(r.cookies.keys())
        hint = hint.lower()
        if "php" in hint:
            add("php")
        if "asp.net" in hint or "iis" in hint or "aspxauth" in hint:
            add("aspx", "ashx")
        if any(k in hint for k in ("jsessionid", "tomcat", "jetty", "servlet")):
            add("jsp", "jspx")
        return exts[:4] or ["php", "aspx", "jsp"]

    def _dirs(self) -> list[str]:
        root = self.cfg.base_url.rstrip("/") + "/"
        dirs = [root]
        for d in COMMON_DROP_DIRS:
            u = urljoin(root, d + "/")
            if not self.scope.allows(u):
                continue
            r = self.http.get(u, allow_redirects=False)
            if r is not None and r.status_code != 404:
                dirs.append(u)
        crawled: set[str] = set()
        for ep in self.crawler.endpoints.values():
            p = urlparse(ep.url)
            d = p.path.rsplit("/", 1)[0] + "/"
            crawled.add(urlunparse((p.scheme, p.netloc, d, "", "", "")))
        for d in sorted(crawled, key=lambda u: (u.count("/"), u)):
            if d not in dirs and self.scope.allows(d):
                dirs.append(d)
        return dirs[:30]

    def _base(self, d: str, ext: str) -> tuple:
        key = (d, ext)
        with self._lock:
            if key in self._baseline:
                return self._baseline[key]
        r = self.http.get(f"{d}{rand_token(10)}.{ext}", allow_redirects=False)
        val = (r.status_code, len(r.text or "")) if r is not None else (0, 0)
        with self._lock:
            self._baseline[key] = val
        return val

    def _probe(self, job: tuple) -> None:
        d, name, ext = job
        url = f"{d}{name}.{ext}"
        try:
            if not self.scope.allows(url):
                return
            r = self.http.get(url, allow_redirects=False)
            if r is None or r.status_code in (400, 404, 410, 301, 302, 303, 307, 308):
                return
            body = r.text or ""
            bstat, blen = self._base(d, ext)
            if r.status_code == bstat and abs(len(body) - blen) <= max(30, int(0.05 * blen)):
                return                      # blanket / soft-404 response
            if r.status_code in (401, 403):
                with self._lock:
                    self.blocked.append(url)
                return
            if r.status_code not in (200, 500):
                return
            advice = ("Do not send it commands. Have the server team compare the "
                      "file against the release build or repo, keep a copy with "
                      "hash and timestamps, then check PRODUCTION for the same "
                      "path and pull its access logs.")
            repro = (f"curl -s -o /dev/null -w '%{{http_code}} %{{size_download}}\\n' "
                     f"'{url}'")
            if SHELL_STRONG.search(body[:8192]):
                sev, conf = "critical", "firm"
                title = "Web shell found (known signature)"
                ev = "Body matches a named web-shell signature."
            elif SHELL_WEAK.search(body[:8192]) or (r.status_code == 200 and not body.strip()):
                sev, conf = "high", "tentative"
                title = "Possible web shell (suspicious name and behaviour)"
                ev = (f"HTTP {r.status_code}, {len(body)} bytes; command-runner "
                      "traits or an empty 200 where a random name gives "
                      f"HTTP {bstat}.")
            else:
                sev, conf = "medium", "tentative"
                title = "Unexpected executable file with a suspicious name"
                ev = (f"HTTP {r.status_code}, {len(body)} bytes; a random name in "
                      f"the same folder gives HTTP {bstat}.")
            self.findings.add(Finding(title=title, severity=sev, url=url, param="",
                                      evidence=ev, reproduction=repro,
                                      remediation=advice, confidence=conf,
                                      category="backdoor"))
        except Exception as exc:
            log.debug("backdoor probe error on %s: %s", url, exc)

    def run(self) -> None:
        exts = self._exts()
        dirs = self._dirs()
        jobs = [(d, n, e) for d in dirs for n in SHELL_NAMES for e in exts]
        log.info("Backdoor hunt: %d folders x %d names x %s = %d read-only probes",
                 len(dirs), len(SHELL_NAMES), exts, len(jobs))
        with futures.ThreadPoolExecutor(max_workers=self.cfg.threads) as pool:
            list(pool.map(self._probe, jobs))
        if self.blocked:
            self.findings.add(Finding(
                title="Suspicious filenames exist but are access-denied",
                severity="info", url=self.cfg.base_url, param="",
                evidence=f"{len(self.blocked)} paths returned 401/403 where a "
                         "random name did not: " + ", ".join(self.blocked[:25]),
                reproduction="Request each path and compare with a random name "
                             "in the same folder.",
                remediation="Often a WAF rule. Confirm on the server whether "
                            "these files exist.",
                confidence="tentative", category="backdoor"))


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
class Reporter:
    def __init__(self, cfg: ScanConfig, crawler: Crawler, findings: FindingStore):
        self.cfg = cfg
        self.crawler = crawler
        self.findings = findings

    def write(self) -> None:
        os.makedirs(self.cfg.out_dir, exist_ok=True)
        self._json()
        self._markdown()
        self._html()
        log.info("Report written to %s/", self.cfg.out_dir)

    def _endpoints(self) -> list[dict]:
        return [dict(method=e.method, url=e.url, source=e.source, params=list(e.params))
                for e in sorted(self.crawler.endpoints.values(), key=lambda e: e.url)]

    def _json(self) -> None:
        data = {
            "target": self.cfg.base_url,
            "generated": datetime.now(timezone.utc).isoformat(),
            "counts": {
                "endpoints": len(self.crawler.endpoints),
                "forms": len(self.crawler.forms),
                "findings": len(self.findings.all()),
            },
            "endpoints": self._endpoints(),
            "forms": [dict(method=f.method, action=f.action,
                           inputs=list(f.inputs), found_on=f.url_found_on)
                      for f in self.crawler.forms.values()],
            "findings": [dataclasses.asdict(f) for f in self.findings.all()],
        }
        with open(os.path.join(self.cfg.out_dir, "report.json"), "w") as fh:
            json.dump(data, fh, indent=2)

    def _markdown(self) -> None:
        lines = [f"# Web application scan report",
                 f"- Target: `{self.cfg.base_url}`",
                 f"- Generated: {datetime.now(timezone.utc).isoformat()}",
                 f"- Endpoints: {len(self.crawler.endpoints)}  |  "
                 f"Forms: {len(self.crawler.forms)}  |  "
                 f"Findings: {len(self.findings.all())}",
                 "",
                 "> Findings are detection signals from a non-destructive scan. "
                 "Verify each manually before reporting it as confirmed.",
                 "", "## Findings"]
        by_sev: dict[str, list[Finding]] = defaultdict(list)
        for f in self.findings.all():
            by_sev[f.severity].append(f)
        for sev in ("critical", "high", "medium", "low", "info"):
            items = by_sev.get(sev, [])
            if not items:
                continue
            lines.append(f"\n### {sev.upper()} ({len(items)})")
            for f in items:
                lines += [
                    f"\n**{f.title}**  _[{f.confidence}]_",
                    f"- URL: `{f.url}`" + (f"  param: `{f.param}`" if f.param else ""),
                    f"- Evidence: {f.evidence}",
                    f"- Reproduce:\n  ```\n  {f.reproduction}\n  ```",
                    f"- Fix: {f.remediation}",
                ]
        lines += ["", "## Discovered endpoints"]
        for e in sorted(self.crawler.endpoints.values(), key=lambda e: e.url):
            lines.append(f"- `{e.method}` {e.url}  _( {e.source} )_")
        with open(os.path.join(self.cfg.out_dir, "report.md"), "w") as fh:
            fh.write("\n".join(lines))

    def _html(self) -> None:
        rows = []
        for f in self.findings.all():
            rows.append(
                f"<tr class='{f.severity}'><td>{f.severity.upper()}</td>"
                f"<td>{html.escape(f.title)}<br><small>{f.confidence}</small></td>"
                f"<td><code>{html.escape(f.url)}</code>"
                + (f"<br>param <code>{html.escape(f.param)}</code>" if f.param else "")
                + f"</td><td>{html.escape(f.evidence)}</td>"
                f"<td><pre>{html.escape(f.reproduction)}</pre></td>"
                f"<td>{html.escape(f.remediation)}</td></tr>")
        doc = f"""<!doctype html><meta charset="utf-8">
<title>Scan report - {html.escape(self.cfg.base_url)}</title>
<style>
 body{{font:14px system-ui,sans-serif;margin:2rem;color:#111}}
 table{{border-collapse:collapse;width:100%}}
 td,th{{border:1px solid #ddd;padding:6px;vertical-align:top;text-align:left}}
 pre{{white-space:pre-wrap;margin:0;font-size:12px}}
 .critical td:first-child{{background:#7f1d1d;color:#fff}}
 .high td:first-child{{background:#b91c1c;color:#fff}}
 .medium td:first-child{{background:#d97706;color:#fff}}
 .low td:first-child{{background:#2563eb;color:#fff}}
 .info td:first-child{{background:#6b7280;color:#fff}}
 small{{color:#666}}
</style>
<h1>Web application scan report</h1>
<p>Target <code>{html.escape(self.cfg.base_url)}</code> &middot;
 {len(self.crawler.endpoints)} endpoints &middot;
 {len(self.crawler.forms)} forms &middot;
 {len(self.findings.all())} findings &middot;
 generated {datetime.now(timezone.utc).isoformat()}</p>
<p><em>Non-destructive detection signals. Verify each before reporting.</em></p>
<table><thead><tr><th>Sev</th><th>Finding</th><th>Location</th>
 <th>Evidence</th><th>Reproduce</th><th>Remediation</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>"""
        with open(os.path.join(self.cfg.out_dir, "report.html"), "w") as fh:
            fh.write(doc)


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def run_scan(cfg: ScanConfig, login_only: bool = False) -> bool:
    limiter = RateLimiter(cfg.rate_per_sec)
    http = Http(cfg, limiter)
    scope = Scope(cfg.scope_hosts, cfg.exclude_patterns)
    findings = FindingStore()

    if not Authenticator(http, cfg).login():
        log.error("Stopping: not logged in, so scan results would be misleading.")
        return False
    if login_only:
        return True

    crawler = Crawler(http, cfg, scope)
    crawler.crawl()

    ContentDiscovery(http, cfg, scope, crawler, findings).run()

    if cfg.backdoor_hunt:
        BackdoorHunt(http, cfg, scope, crawler, findings).run()

    scanner = VulnScanner(http, cfg, scope, findings)
    endpoints = list(crawler.endpoints.values())
    log.info("Scanning %d endpoints for issues...", len(endpoints))

    def scan_one(ep: Endpoint) -> None:
        if DANGEROUS_URL.search(ep.url):
            return                       # safety: never touch destructive URLs
        try:
            scanner.check_headers_and_cookies(ep.url)
            scanner.check_info_disclosure(ep.url)
            scanner.check_directory_listing(ep.url)
            scanner.check_cors(ep.url)
            if cfg.active and (ep.params or urlparse(ep.url).query):
                scanner.check_reflected_xss(ep.url)
                scanner.check_sqli(ep.url)
                scanner.check_open_redirect(ep.url)
            if ep.source in ("wordlist", "openapi", "js"):
                scanner.check_missing_auth(ep.url)
        except Exception as exc:  # keep the scan alive
            log.debug("check error on %s: %s", ep.url, exc)

    with futures.ThreadPoolExecutor(max_workers=cfg.threads) as pool:
        list(pool.map(scan_one, endpoints))

    skipped = sorted(crawler.skipped_dangerous |
                     {e.url for e in endpoints if DANGEROUS_URL.search(e.url)})
    if skipped:
        findings.add(Finding(
            title="Destructive-looking URLs left untested (by design)",
            severity="info", url=cfg.base_url, param="",
            evidence=f"{len(skipped)} URL(s) matched a destructive pattern and "
                     "were never requested: " + ", ".join(skipped[:25]),
            reproduction="Review these by hand in a safe environment.",
            remediation="Confirm these actions need POST + a CSRF token and are not "
                        "reachable by GET. Test them manually, not with a crawler.",
            confidence="firm", category="safety"))
        log.info("Safety: %d destructive-looking URL(s) left untested.", len(skipped))

    for form in crawler.forms.values():
        scanner.check_csrf(form)

    if cfg.test_forms and cfg.active:
        forms = list(crawler.forms.values())
        log.info("Testing %d forms with harmless markers...", len(forms))

        def test_form(fm: FormModel) -> None:
            try:
                scanner.check_form_injection(fm)
            except Exception as exc:
                log.debug("form check error on %s: %s", fm.action, exc)

        with futures.ThreadPoolExecutor(max_workers=cfg.threads) as pool:
            list(pool.map(test_form, forms))

    Reporter(cfg, crawler, findings).write()

    # console summary
    by = defaultdict(int)
    for f in findings.all():
        by[f.severity] += 1
    print("\n=== Summary ===")
    print(f"Endpoints: {len(crawler.endpoints)}   Forms: {len(crawler.forms)}")
    for sev in ("critical", "high", "medium", "low", "info"):
        if by[sev]:
            print(f"  {sev:8}: {by[sev]}")
    print(f"Report: {cfg.out_dir}/report.html (+ .md / .json)")
    return True


# --------------------------------------------------------------------------- #
# CLI + authorization gate
# --------------------------------------------------------------------------- #
def _opt(name: str, fallback):
    """Return the top-of-file setting if it exists, else a safe default.
    Keeps the script working even if the settings block was edited out."""
    return globals().get(name, fallback)


def parse_args(argv: list[str]) -> ScanConfig:
    ap = argparse.ArgumentParser(
        description="Authorized authenticated web app recon + DAST scanner.",
        epilog="Run ONLY against systems you are authorized to test.")
    ap.add_argument("url", nargs="?", default=_opt("APP_URL", None),
                    help="App URL (default: APP_URL in this file)")
    ap.add_argument("--login-url", default=_opt("LOGIN_URL", None), help="Login form or API URL")
    ap.add_argument("--username", default=_opt("LOGIN_USERNAME", None))
    ap.add_argument("--password", default=_opt("LOGIN_PASSWORD", None))
    ap.add_argument("--user-field", default=_opt("USER_FIELD", ""))
    ap.add_argument("--pass-field", default=_opt("PASS_FIELD", ""))
    ap.add_argument("--login-kind", choices=("form", "json", "none"),
                    default=_opt("LOGIN_KIND", "form"))
    ap.add_argument("--check-login", action="store_true",
                    help="Only test the login, then stop without scanning")
    ap.add_argument("--login-marker", default=(_opt("LOGIN_MARKER", "") or None),
                    help="Text that only appears when logged in (confirms auth)")
    ap.add_argument("--login-field", action="append", default=[],
                    metavar="name=value", help="Extra login field; repeatable")
    ap.add_argument("--scope", action="append", default=[],
                    help="Extra in-scope host; repeatable. Base host always in scope.")
    ap.add_argument("--depth", type=int, default=4)
    ap.add_argument("--max-pages", type=int, default=800)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--rate", type=float, default=10.0, help="Max requests/second")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--no-active", action="store_true",
                    help="Discovery + passive checks only (no injection probes)")
    ap.add_argument("--aggressive", action="store_true",
                    help="Add bounded time-based SQLi probe (slower, noisier)")
    ap.add_argument("--test-forms", action="store_true",
                    help="Also submit forms with harmless markers (creates test "
                         "records; lower environments only)")
    ap.add_argument("--backdoor-hunt", action="store_true",
                    help="Probe for web shells / unexpected executable files "
                         "(read-only GETs, never sends commands)")
    ap.add_argument("--cookie",
                    help="Session cookie 'name=value; n2=v2' to use instead of "
                         "logging in (for SSO/MFA logins)")
    ap.add_argument("--bearer",
                    help="OAuth/Okta access token; sent as 'Authorization: Bearer "
                         "<token>' on every request. Use this for token-based "
                         "(Okta/OIDC) apps that have no session cookie.")
    ap.add_argument("--header", action="append", default=[], metavar="K: V",
                    help="Extra header on every request; repeatable "
                         "(e.g. --header 'Authorization: Bearer eyJ...')")
    ap.add_argument("--no-content-discovery", action="store_true")
    ap.add_argument("--wordlist", help="Path to a content-discovery wordlist")
    ap.add_argument("--exclude", action="append", default=[],
                    help="Regex of URLs to skip; repeatable")
    ap.add_argument("--out", default="webscan_report")
    ap.add_argument("--insecure", action="store_true", help="Skip TLS verification")
    ap.add_argument("--yes-i-am-authorized", action="store_true",
                    help="Affirm you have written permission to test the target")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)

    host = urlparse(a.url).hostname
    if not host:
        ap.error("Could not parse a host from the URL.")

    auth_headers: dict[str, str] = {}
    if a.bearer:
        auth_headers["Authorization"] = "Bearer " + a.bearer.strip()
    for hv in a.header:
        if ":" in hv:
            k, v = hv.split(":", 1)
            auth_headers[k.strip()] = v.strip()
    auth_supplied = bool(a.cookie or auth_headers)
    if auth_supplied:
        a.login_url = None                  # auth is supplied; no login step
    using_login = a.login_kind != "none" and bool(a.login_url) and not auth_supplied
    if host.endswith("example.com") or (using_login and (
            "example.com" in a.login_url
            or "CHANGE_ME" in (a.username, a.password))):
        ap.error("Fill in LOGIN_URL, APP_URL, LOGIN_USERNAME and LOGIN_PASSWORD "
                 "at the top of this file first.")
    if a.login_kind == "none":
        a.login_url = None
    login_host = urlparse(a.login_url or "").hostname
    scope_hosts = {host, *(h.lower() for h in a.scope)}
    login_hosts = {h.lower() for h in _opt("LOGIN_ONLY_HOSTS", [])}
    if login_host:
        (scope_hosts if _opt("SCAN_LOGIN_SITE", True) else login_hosts).add(login_host)

    extra = {}
    for kv in a.login_field:
        if "=" in kv:
            k, v = kv.split("=", 1)
            extra[k] = v

    cfg = ScanConfig(
        base_url=a.url.rstrip("/"),
        scope_hosts=scope_hosts,
        login_hosts=login_hosts,
        login_url=a.login_url,
        username=a.username,
        password=a.password,
        user_field=a.user_field,
        pass_field=a.pass_field,
        login_kind=a.login_kind if a.login_url else "none",
        logged_in_marker=a.login_marker,
        extra_login_fields=extra,
        max_depth=a.depth,
        max_pages=a.max_pages,
        threads=a.threads,
        rate_per_sec=a.rate,
        timeout=a.timeout,
        active=not a.no_active,
        aggressive=a.aggressive,
        test_forms=a.test_forms,
        backdoor_hunt=a.backdoor_hunt,
        cookie=a.cookie,
        auth_headers=auth_headers,
        content_discovery=not a.no_content_discovery,
        wordlist_path=a.wordlist,
        exclude_patterns=a.exclude,
        out_dir=a.out,
        verify_tls=not a.insecure,
    )
    cfg._authorized = a.yes_i_am_authorized  # type: ignore[attr-defined]
    cfg._check_login = a.check_login          # type: ignore[attr-defined]
    cfg._verbose = a.verbose                  # type: ignore[attr-defined]
    return cfg


def authorization_gate(cfg: ScanConfig) -> bool:
    print("=" * 68)
    print(" AUTHORIZATION CHECK")
    print(" This tool sends active requests to:")
    for h in sorted(cfg.scope_hosts):
        print(f"   - {h}")
    if cfg.auth_headers:
        print(" Auth: supplied header(s) -", ", ".join(cfg.auth_headers))
    for h in sorted(cfg.login_hosts - cfg.scope_hosts):
        print(f"   - {h} (login only, not scanned)")
    print(" Only proceed if you have written permission to test these hosts.")
    print("=" * 68)
    if getattr(cfg, "_authorized", False):
        return True
    try:
        ans = input("Type 'I AM AUTHORIZED' to continue: ").strip()
    except EOFError:
        return False
    return ans == "I AM AUTHORIZED"


def main(argv: Optional[list[str]] = None) -> int:
    cfg = parse_args(argv if argv is not None else sys.argv[1:])
    logging.basicConfig(
        level=logging.DEBUG if getattr(cfg, "_verbose", False) else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    if not cfg.verify_tls:
        try:
            requests.packages.urllib3.disable_warnings()  # type: ignore
        except Exception:
            pass
    if not authorization_gate(cfg):
        print("Aborted: authorization not confirmed.")
        return 2
    t0 = time.monotonic()
    if not run_scan(cfg, login_only=getattr(cfg, "_check_login", False)):
        return 3
    log.info("Done in %.1fs", time.monotonic() - t0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
