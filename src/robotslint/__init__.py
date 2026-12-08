"""Zero-dependency CLI and library to audit robots.txt, AI crawler rules, and sitemaps."""

from .core import (
    DEFAULT_CRAWLERS,
    AuditReport,
    EvalResult,
    Group,
    Issue,
    Rule,
    SitemapResult,
    audit_robots,
    audit_sitemap,
    evaluate,
    parse_robots,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "DEFAULT_CRAWLERS",
    "AuditReport",
    "EvalResult",
    "Group",
    "Issue",
    "Rule",
    "SitemapResult",
    "audit_robots",
    "audit_sitemap",
    "evaluate",
    "parse_robots",
]
