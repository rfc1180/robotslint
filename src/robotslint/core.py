"""RFC 9309 robots.txt parser, linter, AI crawler matrix evaluator, and sitemap auditor."""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

DEFAULT_CRAWLERS: tuple[tuple[str, str], ...] = (
    ("Googlebot", "Search"),
    ("Bingbot", "Search"),
    ("GPTBot", "AI Training"),
    ("OAI-SearchBot", "AI Search"),
    ("ClaudeBot", "AI"),
    ("PerplexityBot", "AI Search"),
    ("Google-Extended", "AI Training"),
    ("CCBot", "AI Dataset"),
    ("Bytespider", "AI"),
)

KNOWN_DIRECTIVES = frozenset({"user-agent", "allow", "disallow", "sitemap", "crawl-delay", "host"})
USER_AGENT = "robotslint/0.1.0 (+https://github.com/rfc1180/robotslint)"


@dataclass
class Rule:
    directive: str  # "allow" or "disallow"
    pattern: str
    line: int


@dataclass
class Group:
    agents: list[str]
    rules: list[Rule] = field(default_factory=list)
    crawl_delay: float | None = None
    line: int = 0


@dataclass
class Issue:
    severity: str  # "error" or "warning"
    code: str
    message: str
    line: int | None = None


@dataclass
class SitemapResult:
    source: str
    ok: bool
    status: int | None = None
    kind: str | None = None  # "urlset" or "sitemapindex"
    url_count: int = 0
    error: str | None = None


@dataclass
class EvalResult:
    agent: str
    path: str
    allowed: bool
    matched_agent: str | None = None
    matched_rule: str | None = None
    matched_line: int | None = None


@dataclass
class AuditReport:
    source: str
    status_code: int | None
    groups: list[Group]
    sitemaps: list[str]
    sitemap_results: list[SitemapResult]
    issues: list[Issue]
    matrix: list[dict[str, object]]
    test_path: str = "/"
    test_result: EvalResult | None = None

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "warning"]

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "status_code": self.status_code,
            "summary": {
                "groups": len(self.groups),
                "sitemaps": len(self.sitemaps),
                "errors": len(self.errors),
                "warnings": len(self.warnings),
            },
            "issues": [asdict(i) for i in self.issues],
            "sitemaps": self.sitemaps,
            "sitemap_results": [asdict(s) for s in self.sitemap_results],
            "test_path": self.test_path,
            "matrix": self.matrix,
            "test_result": asdict(self.test_result) if self.test_result else None,
        }


def is_url(target: str) -> bool:
    return target.startswith(("http://", "https://"))


def normalize_robots_url(target: str) -> str:
    p = urllib.parse.urlsplit(target)
    path = "/robots.txt" if not p.path or p.path == "/" else p.path
    return urllib.parse.urlunsplit((p.scheme, p.netloc, path, p.query, ""))


def normalize_test_path(path: str) -> str:
    if is_url(path):
        p = urllib.parse.urlsplit(path)
        res = p.path or "/"
        return f"{res}?{p.query}" if p.query else res
    if not path:
        return "/"
    return path if path.startswith("/") else f"/{path}"


def fetch_url(url: str, timeout: float = 10.0) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            return status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        finally:
            exc.close()
        return int(exc.code), body


def _validate_pattern(pattern: str, line_no: int, issues: list[Issue]) -> None:
    if not pattern:
        return
    if not pattern.startswith(("/", "*")):
        issues.append(Issue("warning", "INVALID_PATH", f"Path pattern '{pattern}' should start with '/' or '*'.", line_no))
    if "**" in pattern:
        issues.append(Issue("warning", "REDUNDANT_WILDCARD", f"Pattern '{pattern}' contains redundant wildcards '**'.", line_no))
    dollar = pattern.find("$")
    if dollar != -1 and dollar != len(pattern) - 1:
        issues.append(Issue("warning", "MISPLACED_ANCHOR", f"Anchor '$' in '{pattern}' only applies at the end of a pattern.", line_no))


def parse_robots(text: str) -> tuple[list[Group], list[str], list[Issue]]:
    """Parse robots.txt per RFC 9309 and collect syntax/semantic issues."""
    text = text.removeprefix("\ufeff")
    groups: list[Group] = []
    sitemaps: list[str] = []
    issues: list[Issue] = []

    current: Group | None = None
    in_rules = False
    seen_agents: dict[str, int] = {}

    for line_no, raw in enumerate(text.splitlines(), start=1):
        cleaned = raw.split("#", 1)[0].strip()
        if not cleaned:
            continue
        if ":" not in cleaned:
            issues.append(Issue("error", "SYNTAX_ERROR", f"Malformed directive (missing ':'): {cleaned!r}", line_no))
            continue

        field_raw, value_raw = cleaned.split(":", 1)
        directive = field_raw.strip().lower()
        value = value_raw.strip()

        if directive not in KNOWN_DIRECTIVES:
            issues.append(Issue("warning", "UNKNOWN_DIRECTIVE", f"Unknown directive '{field_raw.strip()}'.", line_no))
            continue

        if directive == "user-agent":
            if not value:
                issues.append(Issue("error", "EMPTY_USER_AGENT", "User-agent directive has an empty value.", line_no))
                continue
            if current is None or in_rules:
                current = Group(agents=[value], line=line_no)
                groups.append(current)
                in_rules = False
            else:
                current.agents.append(value)

            key = value.lower()
            if key in seen_agents and seen_agents[key] != current.line:
                issues.append(Issue("warning", "DUPLICATE_USER_AGENT", f"User-agent '{value}' declared in multiple groups (first at line {seen_agents[key]}).", line_no))
            else:
                seen_agents[key] = current.line

        elif directive in ("allow", "disallow"):
            if current is None:
                issues.append(Issue("error", "ORPHAN_RULE", f"'{field_raw.strip()}: {value}' appears before any User-agent directive.", line_no))
                continue
            in_rules = True
            _validate_pattern(value, line_no, issues)
            current.rules.append(Rule(directive=directive, pattern=value, line=line_no))

        elif directive == "crawl-delay":
            if current is None:
                issues.append(Issue("error", "ORPHAN_RULE", f"'Crawl-delay: {value}' appears before any User-agent directive.", line_no))
                continue
            in_rules = True
            try:
                delay = float(value)
                if delay < 0:
                    raise ValueError
            except ValueError:
                issues.append(Issue("error", "INVALID_CRAWL_DELAY", f"Crawl-delay must be a non-negative number, got '{value}'.", line_no))
                continue
            current.crawl_delay = delay
            if delay > 30:
                issues.append(Issue("warning", "HIGH_CRAWL_DELAY", f"Crawl-delay of {delay:g}s is unusually high.", line_no))

        elif directive == "sitemap":
            sm = urllib.parse.urlsplit(value)
            if sm.scheme not in ("http", "https") or not sm.netloc:
                issues.append(Issue("error", "INVALID_SITEMAP_URL", f"Sitemap must be an absolute http(s) URL, got '{value}'.", line_no))
            else:
                sitemaps.append(value)

    if not groups and not sitemaps:
        issues.append(Issue("warning", "EMPTY_ROBOTS", "robots.txt contains no rules or sitemaps."))
    if not sitemaps:
        issues.append(Issue("warning", "MISSING_SITEMAP", "No Sitemap directive declared in robots.txt."))

    wildcard_root = evaluate(groups, "*", "/")
    if not wildcard_root.allowed and wildcard_root.matched_agent == "*":
        issues.append(Issue("warning", "FULL_SITE_BLOCK", "Wildcard 'User-agent: *' blocks '/' (entire site disallowed).", wildcard_root.matched_line))

    return groups, sitemaps, issues


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    anchored = pattern.endswith("$")
    core = pattern[:-1] if anchored else pattern
    regex = ".*".join(re.escape(part) for part in core.split("*"))
    return re.compile(regex + (r"\Z" if anchored else ""))


def _select_groups(groups: list[Group], agent: str) -> tuple[str | None, list[Rule]]:
    """Select matching group rules per RFC 9309 §2.2.1 (longest token match, fallback to '*')."""
    agent_lower = agent.lower()
    best_len = 0
    best_token: str | None = None
    matched_rules: list[Rule] = []

    if agent_lower != "*":
        for group in groups:
            for token in group.agents:
                tok = token.lower()
                if tok != "*" and (agent_lower == tok or agent_lower.startswith(tok)):
                    if len(tok) > best_len:
                        best_len, best_token, matched_rules = len(tok), token, list(group.rules)
                    elif len(tok) == best_len:
                        matched_rules.extend(group.rules)
                    break

    if best_token is not None:
        return best_token, matched_rules

    wildcard_rules = [r for g in groups if "*" in g.agents for r in g.rules]
    if any("*" in g.agents for g in groups):
        return "*", wildcard_rules
    return None, []


def evaluate(groups: list[Group], agent: str, path: str) -> EvalResult:
    """Evaluate whether `agent` can access `path` per RFC 9309 longest-match rules."""
    norm_path = normalize_test_path(path)
    matched_agent, rules = _select_groups(groups, agent)
    best_rule: Rule | None = None
    best_len = -1

    for rule in rules:
        if not rule.pattern or _compile_pattern(rule.pattern).match(norm_path) is None:
            continue
        plen = len(rule.pattern)
        if plen > best_len or (
            plen == best_len and rule.directive == "allow" and best_rule and best_rule.directive == "disallow"
        ):
            best_len, best_rule = plen, rule

    if best_rule is None:
        return EvalResult(agent=agent, path=norm_path, allowed=True, matched_agent=matched_agent)
    return EvalResult(
        agent=agent,
        path=norm_path,
        allowed=(best_rule.directive == "allow"),
        matched_agent=matched_agent,
        matched_rule=f"{best_rule.directive.capitalize()}: {best_rule.pattern}",
        matched_line=best_rule.line,
    )


def build_crawler_matrix(
    groups: list[Group],
    path: str = "/",
    crawlers: tuple[tuple[str, str], ...] = DEFAULT_CRAWLERS,
) -> list[dict[str, object]]:
    """Evaluate major search and AI crawlers against `path`."""
    rows: list[dict[str, object]] = []
    for name, category in crawlers:
        res = evaluate(groups, name, path)
        rows.append(
            {
                "crawler": name,
                "category": category,
                "status": "ALLOWED" if res.allowed else "BLOCKED",
                "allowed": res.allowed,
                "matched_agent": res.matched_agent,
                "matched_rule": res.matched_rule,
                "matched_line": res.matched_line,
            }
        )
    return rows


def audit_sitemap(source: str, timeout: float = 10.0) -> SitemapResult:
    """Fetch (or read locally) and validate an XML sitemap or sitemap index."""
    status: int | None = None
    try:
        if is_url(source):
            status, content = fetch_url(source, timeout=timeout)
            if status >= 400:
                return SitemapResult(source=source, ok=False, status=status, error=f"HTTP {status}")
        else:
            content = Path(source).read_text(encoding="utf-8")
    except Exception as exc:
        return SitemapResult(source=source, ok=False, status=status, error=str(exc))

    try:
        root = ET.fromstring(content.lstrip("\ufeff").strip())
    except ET.ParseError as exc:
        return SitemapResult(source=source, ok=False, status=status, error=f"Invalid XML: {exc}")

    tag = root.tag.rsplit("}", 1)[-1].lower()
    if tag == "urlset":
        count = sum(1 for c in root if c.tag.rsplit("}", 1)[-1].lower() == "url")
        return SitemapResult(source=source, ok=True, status=status, kind="urlset", url_count=count)
    if tag == "sitemapindex":
        count = sum(1 for c in root if c.tag.rsplit("}", 1)[-1].lower() == "sitemap")
        return SitemapResult(source=source, ok=True, status=status, kind="sitemapindex", url_count=count)
    return SitemapResult(source=source, ok=False, status=status, error=f"Unexpected root element <{tag}>")


def audit_robots(
    target: str,
    *,
    test_path: str = "/",
    agent: str | None = None,
    sitemap_source: str | None = None,
    check_sitemaps: bool = False,
    timeout: float = 10.0,
    stdin_text: str | None = None,
) -> AuditReport:
    """Run a full robots.txt + optional sitemap audit."""
    status_code: int | None = None
    issues: list[Issue] = []
    norm_path = normalize_test_path(test_path)

    if target == "-":
        source, text = "<stdin>", stdin_text or ""
    elif is_url(target):
        source = normalize_robots_url(target)
        try:
            status_code, text = fetch_url(source, timeout=timeout)
        except Exception as exc:
            issues.append(Issue("error", "FETCH_ERROR", f"Failed to fetch {source}: {exc}"))
            return AuditReport(source, None, [], [], [], issues, [], norm_path)
        if status_code == 404:
            issues.append(Issue("warning", "ROBOTS_NOT_FOUND", f"{source} returned HTTP 404 (all crawlers allowed by default)."))
            text = ""
        elif status_code >= 400:
            issues.append(Issue("error", "HTTP_ERROR", f"{source} returned HTTP {status_code}."))
            text = ""
    else:
        source = target
        try:
            text = Path(target).read_text(encoding="utf-8")
        except OSError as exc:
            issues.append(Issue("error", "READ_ERROR", f"Cannot read {target}: {exc}"))
            return AuditReport(source, None, [], [], [], issues, [], norm_path)

    groups, sitemaps, parse_issues = parse_robots(text)
    if status_code is None or status_code < 400:
        issues.extend(parse_issues)

    sitemap_results: list[SitemapResult] = []
    to_check = (list(sitemaps) if check_sitemaps else []) + ([sitemap_source] if sitemap_source else [])
    for sm in to_check:
        res = audit_sitemap(sm, timeout=timeout)
        sitemap_results.append(res)
        if not res.ok:
            issues.append(Issue("error", "SITEMAP_ERROR", f"Sitemap '{sm}': {res.error}"))

    matrix = build_crawler_matrix(groups, norm_path)
    test_result = evaluate(groups, agent, norm_path) if agent else None
    return AuditReport(source, status_code, groups, sitemaps, sitemap_results, issues, matrix, norm_path, test_result)
