"""Unit tests for robotslint (zero live network calls)."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from robotslint import audit_robots, audit_sitemap, evaluate, parse_robots
from robotslint.cli import main


class TestParserAndLinter(unittest.TestCase):
    def test_clean_robots_with_bom_and_comments(self) -> None:
        text = (
            "\ufeff# Site rules\n"
            "User-agent: *\n"
            "Disallow: /admin/ # private area\n"
            "Allow: /admin/login\n"
            "Crawl-delay: 2\n"
            "\n"
            "User-agent: GPTBot\n"
            "User-agent: ClaudeBot\n"
            "Disallow: /\n"
            "\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        groups, sitemaps, issues = parse_robots(text)
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0].agents, ["*"])
        self.assertEqual(groups[0].crawl_delay, 2.0)
        self.assertEqual(groups[1].agents, ["GPTBot", "ClaudeBot"])
        self.assertEqual(sitemaps, ["https://example.com/sitemap.xml"])
        self.assertEqual(issues, [])

    def test_syntax_orphan_and_directive_errors(self) -> None:
        text = (
            "Disallow: /before-agent\n"
            "Crawl-delay: 5\n"
            "This line has no colon\n"
            "User-agent:\n"
            "User-agent: *\n"
            "Crawl-delay: -3\n"
            "Crawl-delay: abc\n"
            "Crawl-delay: 60\n"
            "Sitemap: /relative/sitemap.xml\n"
            "Unknown-Field: foo\n"
        )
        _, _, issues = parse_robots(text)
        codes = [i.code for i in issues]
        self.assertEqual(codes.count("ORPHAN_RULE"), 2)
        self.assertIn("SYNTAX_ERROR", codes)
        self.assertIn("EMPTY_USER_AGENT", codes)
        self.assertEqual(codes.count("INVALID_CRAWL_DELAY"), 2)
        self.assertIn("HIGH_CRAWL_DELAY", codes)
        self.assertIn("INVALID_SITEMAP_URL", codes)
        self.assertIn("UNKNOWN_DIRECTIVE", codes)
        self.assertIn("MISSING_SITEMAP", codes)

    def test_wildcard_path_and_full_site_block_warnings(self) -> None:
        text = (
            "User-agent: *\n"
            "Disallow: /\n"
            "Disallow: relative-path\n"
            "Disallow: /docs/**.pdf\n"
            "Disallow: /*.pdf$extra\n"
            "User-agent: *\n"
            "Allow: /public/\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        _, _, issues = parse_robots(text)
        codes = {i.code for i in issues}
        self.assertIn("FULL_SITE_BLOCK", codes)
        self.assertIn("INVALID_PATH", codes)
        self.assertIn("REDUNDANT_WILDCARD", codes)
        self.assertIn("MISPLACED_ANCHOR", codes)
        self.assertIn("DUPLICATE_USER_AGENT", codes)

    def test_empty_robots_warns(self) -> None:
        _, _, issues = parse_robots("# Only comments\n\n")
        codes = {i.code for i in issues}
        self.assertIn("EMPTY_ROBOTS", codes)
        self.assertIn("MISSING_SITEMAP", codes)


class TestRFC9309Evaluation(unittest.TestCase):
    def test_longest_match_and_allow_tiebreaker(self) -> None:
        text = (
            "User-agent: *\n"
            "Disallow: /private/\n"
            "Allow: /private/public/\n"
            "Disallow: /tie\n"
            "Allow: /tie\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        groups, _, _ = parse_robots(text)
        self.assertFalse(evaluate(groups, "Googlebot", "/private/secret").allowed)
        self.assertTrue(evaluate(groups, "Googlebot", "/private/public/index.html").allowed)
        self.assertTrue(evaluate(groups, "Googlebot", "/tie").allowed)

    def test_wildcards_and_end_anchor(self) -> None:
        text = (
            "User-agent: *\n"
            "Disallow: /*.pdf$\n"
            "Disallow: /blog/*/draft\n"
            "Allow: /blog/2026/draft-preview\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        groups, _, _ = parse_robots(text)
        self.assertFalse(evaluate(groups, "Googlebot", "/docs/report.pdf").allowed)
        self.assertTrue(evaluate(groups, "Googlebot", "/docs/report.pdf?download=1").allowed)
        self.assertFalse(evaluate(groups, "Googlebot", "/blog/2026/draft").allowed)
        self.assertTrue(evaluate(groups, "Googlebot", "/blog/2026/draft-preview").allowed)

    def test_empty_disallow_allows_all(self) -> None:
        groups, _, _ = parse_robots("User-agent: *\nDisallow:\n")
        res = evaluate(groups, "GPTBot", "/anything")
        self.assertTrue(res.allowed)
        self.assertIsNone(res.matched_rule)

    def test_specific_agent_and_prefix_matching(self) -> None:
        text = (
            "User-agent: *\n"
            "Disallow: /admin/\n"
            "\n"
            "User-agent: GPTBot\n"
            "Disallow: /\n"
            "\n"
            "User-agent: Googlebot\n"
            "Allow: /admin/public\n"
            "Disallow: /secret/\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        groups, _, _ = parse_robots(text)
        # Case-insensitive exact match for GPTBot
        gpt = evaluate(groups, "gptbot", "/")
        self.assertFalse(gpt.allowed)
        self.assertEqual(gpt.matched_agent, "GPTBot")

        # Prefix match: Googlebot-Image inherits Googlebot group
        gimg = evaluate(groups, "Googlebot-Image", "/secret/pic.png")
        self.assertFalse(gimg.allowed)
        self.assertEqual(gimg.matched_agent, "Googlebot")

        # Full URL normalization in --test
        bing = evaluate(groups, "Bingbot", "https://example.com/admin/panel?tab=1")
        self.assertFalse(bing.allowed)
        self.assertEqual(bing.path, "/admin/panel?tab=1")
        self.assertEqual(bing.matched_agent, "*")


class TestLocalAndMockHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_local_sitemap_urlset_and_index(self) -> None:
        urlset = self.tmp_dir / "sitemap.xml"
        urlset.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://example.com/</loc></url>"
            "<url><loc>https://example.com/about</loc></url>"
            "</urlset>",
            encoding="utf-8",
        )
        res = audit_sitemap(str(urlset))
        self.assertTrue(res.ok)
        self.assertEqual(res.kind, "urlset")
        self.assertEqual(res.url_count, 2)

        smindex = self.tmp_dir / "index.xml"
        smindex.write_text(
            '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<sitemap><loc>https://example.com/s1.xml</loc></sitemap>"
            "</sitemapindex>",
            encoding="utf-8",
        )
        res_idx = audit_sitemap(str(smindex))
        self.assertTrue(res_idx.ok)
        self.assertEqual(res_idx.kind, "sitemapindex")
        self.assertEqual(res_idx.url_count, 1)

        bad_xml = self.tmp_dir / "bad.xml"
        bad_xml.write_text("<urlset><unclosed></urlset>", encoding="utf-8")
        self.assertFalse(audit_sitemap(str(bad_xml)).ok)

        wrong_root = self.tmp_dir / "wrong.xml"
        wrong_root.write_text("<html><body>not a sitemap</body></html>", encoding="utf-8")
        self.assertFalse(audit_sitemap(str(wrong_root)).ok)

    def test_mock_http_server_robots_and_sitemaps(self) -> None:
        routes: dict[str, tuple[int, str]] = {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                status, body = routes.get(self.path, (404, "Not Found"))
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(body.encode("utf-8"))

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        routes["/robots.txt"] = (
            200,
            f"User-agent: *\nDisallow: /private/\n"
            f"User-agent: GPTBot\nDisallow: /\n"
            f"Sitemap: {base}/sitemap.xml\n",
        )
        routes["/sitemap.xml"] = (
            200,
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://example.com/</loc></url>"
            "</urlset>",
        )
        routes["/500.txt"] = (500, "Internal Error")

        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            report = audit_robots(base, check_sitemaps=True, timeout=5.0)
            self.assertEqual(report.status_code, 200)
            self.assertEqual(report.errors, [])
            self.assertEqual(report.warnings, [])
            self.assertEqual(len(report.sitemap_results), 1)
            self.assertTrue(report.sitemap_results[0].ok)
            self.assertEqual(report.sitemap_results[0].url_count, 1)

            matrix_by_name = {r["crawler"]: r["status"] for r in report.matrix}
            self.assertEqual(matrix_by_name["Googlebot"], "ALLOWED")
            self.assertEqual(matrix_by_name["GPTBot"], "BLOCKED")
            self.assertEqual(len(matrix_by_name), 9)

            # 404 robots.txt -> warning only
            r404 = audit_robots(f"{base}/missing.txt", timeout=5.0)
            self.assertEqual(r404.status_code, 404)
            self.assertEqual(r404.errors, [])
            self.assertEqual([w.code for w in r404.warnings], ["ROBOTS_NOT_FOUND"])

            # 500 robots.txt -> error
            r500 = audit_robots(f"{base}/500.txt", timeout=5.0)
            self.assertEqual(r500.status_code, 500)
            self.assertEqual([e.code for e in r500.errors], ["HTTP_ERROR"])
        finally:
            server.shutdown()
            server.server_close()


class TestCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(argv)
        return code, buf.getvalue()

    def test_cli_clean_json_and_url_test(self) -> None:
        robots = self.tmp_dir / "robots.txt"
        robots.write_text(
            "User-agent: *\nDisallow: /admin\n"
            "User-agent: GPTBot\nDisallow: /\n"
            "Sitemap: https://example.com/sitemap.xml\n",
            encoding="utf-8",
        )
        code, out = self._run_cli([str(robots), "--test", "/admin", "--agent", "GPTBot", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["errors"], 0)
        self.assertEqual(data["summary"]["warnings"], 0)
        self.assertFalse(data["test_result"]["allowed"])
        self.assertEqual(data["test_result"]["matched_agent"], "GPTBot")
        self.assertEqual(len(data["matrix"]), 9)

    def test_cli_exit_codes_strict_and_errors(self) -> None:
        warn_file = self.tmp_dir / "warn.txt"
        warn_file.write_text("User-agent: *\nDisallow: /private/\n", encoding="utf-8")

        code_normal, out_text = self._run_cli([str(warn_file), "--no-color"])
        self.assertEqual(code_normal, 0)
        self.assertIn("MISSING_SITEMAP", out_text)
        self.assertIn("AI & Search Crawler Matrix", out_text)

        code_strict, _ = self._run_cli([str(warn_file), "--strict", "--no-color"])
        self.assertEqual(code_strict, 2)

        err_file = self.tmp_dir / "err.txt"
        err_file.write_text("Disallow: /orphan\n", encoding="utf-8")
        code_err, _ = self._run_cli([str(err_file), "--strict", "--no-color"])
        self.assertEqual(code_err, 1)


if __name__ == "__main__":
    unittest.main()
