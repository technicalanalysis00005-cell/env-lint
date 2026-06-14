#!/usr/bin/env python3
"""Tests for env-lint."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from env_lint import lint_line, lint_file, diff_env_files, LintIssue


class TestLintLine(unittest.TestCase):
    def setUp(self):
        self.seen = {}

    def test_comment_line(self):
        issues = lint_line("test.env", 1, "# this is a comment", self.seen)
        self.assertEqual(len(issues), 0)

    def test_blank_line(self):
        issues = lint_line("test.env", 1, "", self.seen)
        self.assertEqual(len(issues), 0)

    def test_valid_variable(self):
        issues = lint_line("test.env", 1, "DATABASE_URL=postgres://localhost/db", self.seen)
        self.assertEqual(len(issues), 0)

    def test_empty_value(self):
        issues = lint_line("test.env", 1, "EMPTY_VAR=", self.seen)
        self.assertTrue(any(i.code == "ENV014" for i in issues))

    def test_lowercase_key(self):
        issues = lint_line("test.env", 1, "lowercase_var=value", self.seen)
        self.assertTrue(any(i.code == "ENV012" for i in issues))

    def test_duplicate_key(self):
        self.seen["MY_KEY"] = 1
        issues = lint_line("test.env", 2, "MY_KEY=again", self.seen)
        self.assertTrue(any(i.code == "ENV013" for i in issues))

    def test_unclosed_quote(self):
        issues = lint_line("test.env", 1, 'KEY="value', self.seen)
        self.assertTrue(any(i.code == "ENV015" for i in issues))

    def test_sensitive_variable(self):
        issues = lint_line("test.env", 1, "API_TOKEN=abc123", self.seen)
        self.assertTrue(any(i.code == "ENV001" for i in issues))

    def test_weak_password(self):
        issues = lint_line("test.env", 1, "DB_PASSWORD=password", self.seen)
        self.assertTrue(any(i.code == "ENV002" for i in issues))

    def test_trailing_whitespace(self):
        issues = lint_line("test.env", 1, "KEY=value   ", self.seen)
        self.assertTrue(any(i.code == "ENV010" for i in issues))


class TestLintFile(unittest.TestCase):
    def test_valid_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env", delete=False) as f:
            f.write("DB_HOST=localhost\n")
            f.write("DB_PORT=5432\n")
            f.write("DB_NAME=myapp\n")
            f.flush()
            result = lint_file(f.name)
            self.assertEqual(result.var_count, 3)
            self.assertEqual(len(result.issues), 0)
            os.unlink(f.name)

    def test_file_with_issues(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env", delete=False) as f:
            f.write("API_TOKEN=sk-1234567890\n")
            f.write("DB_PASSWORD=password\n")
            f.write("EMPTY_VAR=\n")
            f.flush()
            result = lint_file(f.name)
            self.assertGreater(len(result.issues), 0)
            os.unlink(f.name)

    def test_nonexistent_file(self):
        result = lint_file("/nonexistent/.env")
        self.assertTrue(any(i.code == "ENV099" for i in result.issues))


class TestDiffEnvFiles(unittest.TestCase):
    def test_diff(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env", delete=False) as f1:
            f1.write("A=1\nB=2\nC=3\n")
            f1.flush()
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env", delete=False) as f2:
            f2.write("A=1\nB=changed\nD=4\n")
            f2.flush()

        diff = diff_env_files(f1.name, f2.name)
        self.assertIn("C", diff["only_in_first"])
        self.assertIn("D", diff["only_in_second"])
        self.assertIn("B", diff["different"])
        self.assertIn("A", diff["same"])
        os.unlink(f1.name)
        os.unlink(f2.name)


if __name__ == "__main__":
    unittest.main()
