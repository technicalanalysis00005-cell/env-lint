#!/usr/bin/env python3
"""
env-lint: A CLI tool that lints .env files for common mistakes and security issues.

Usage:
    python env_lint.py [file1.env] [file2.env] ...
    python env_lint.py --dir /path/to/project
    python env_lint.py --diff file1.env file2.env
"""

import sys
import os
import re
import argparse
import json
from pathlib import Path
from dataclasses import dataclass, field


@dataclass
class LintIssue:
    file: str
    line_num: int
    severity: str  # "error", "warning", "info"
    code: str
    message: str


@dataclass
class LintResult:
    file: str
    issues: list = field(default_factory=list)
    var_count: int = 0
    empty_count: int = 0


# Patterns for common mistakes
SENSITIVE_PATTERNS = [
    (r"^[A-Z_]*(TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH)[^=]*=", "ENV001"),
    (r"^[A-Z_]*_KEY=", "ENV001"),
    (r"^(DB_PASSWORD|API_KEY|API_SECRET)=", "ENV001"),
]

UNSAFE_VALUE_PATTERNS = [
    (r'=\s*["\']?(password|123456|admin|root|test|changeme|default)["\']?$', "ENV002"),
    (r'=\s*["\']?[a-zA-Z0-9+/]{40,}={0,2}["\']?\s*$', "ENV003"),
]

QUOTE_MISMATCH_RE = re.compile(r'^[A-Z_][A-Z0-9_]*=\s*["\'][^"\']*$')
LEADING_SPACE_RE = re.compile(r'^[A-Z_][A-Z0-9_]*=\s+\S')
TRAILING_WS_RE = re.compile(r'\s+$')
EMPTY_VALUE_RE = re.compile(r'^[A-Z_][A-Z0-9_]*=\s*$')
COMMENT_RE = re.compile(r'^\s*#')
BLANK_RE = re.compile(r'^\s*$')
VAR_RE = re.compile(r'^([A-Z_][A-Z0-9_]*)=')
EXPORT_RE = re.compile(r'^export\s+([A-Z_][A-Z0-9_]*)=')
INVALID_NAME_RE = re.compile(r'^([a-z_][a-z0-9_]*)=')


def lint_line(file_path, line_num, line, seen_keys):
    """Lint a single line of a .env file."""
    issues = []
    stripped = line.rstrip("\n")

    if COMMENT_RE.match(stripped) or BLANK_RE.match(stripped):
        return issues

    # Trailing whitespace
    if TRAILING_WS_RE.search(stripped) and stripped != stripped.rstrip():
        issues.append(LintIssue(file_path, line_num, "warning", "ENV010",
                                "Trailing whitespace"))

    # Extract key
    key_match = VAR_RE.match(stripped) or EXPORT_RE.match(stripped)
    if not key_match:
        # Check for lowercase key (valid Python but not convention)
        invalid_match = INVALID_NAME_RE.match(stripped)
        if invalid_match:
            key = invalid_match.group(1)
            issues.append(LintIssue(file_path, line_num, "warning", "ENV012",
                                    f"Variable '{key}' should use UPPERCASE naming convention"))
            if key in seen_keys:
                issues.append(LintIssue(file_path, line_num, "warning", "ENV013",
                                        f"Duplicate key '{key}' (first defined at line {seen_keys[key]})"))
            else:
                seen_keys[key] = line_num
            return issues
        if "=" in stripped and not stripped.startswith("="):
            issues.append(LintIssue(file_path, line_num, "error", "ENV011",
                                    "Invalid variable name (must start with uppercase letter)"))
        return issues

    key = key_match.group(1)

    # Duplicate key
    if key in seen_keys:
        issues.append(LintIssue(file_path, line_num, "warning", "ENV013",
                                f"Duplicate key '{key}' (first defined at line {seen_keys[key]})"))
    else:
        seen_keys[key] = line_num

    # Empty value
    if EMPTY_VALUE_RE.match(stripped):
        issues.append(LintIssue(file_path, line_num, "info", "ENV014",
                                f"Variable '{key}' has an empty value"))
        return issues

    # Quote mismatch
    if QUOTE_MISMATCH_RE.match(stripped):
        issues.append(LintIssue(file_path, line_num, "error", "ENV015",
                                "Unclosed quote in value"))

    # Leading space in value
    if LEADING_SPACE_RE.match(stripped):
        issues.append(LintIssue(file_path, line_num, "warning", "ENV016",
                                "Leading space in value (may be unintentional)"))

    # Sensitive key without protection
    for pattern, code in SENSITIVE_PATTERNS:
        if re.match(pattern, stripped, re.IGNORECASE):
            issues.append(LintIssue(file_path, line_num, "warning", code,
                                    f"Sensitive variable '{key}' - ensure it is not committed to version control"))
            break

    # Unsafe default values
    for pattern, code in UNSAFE_VALUE_PATTERNS:
        if re.search(pattern, stripped, re.IGNORECASE):
            issues.append(LintIssue(file_path, line_num, "error", code,
                                    f"Variable '{key}' appears to have an unsafe/weak value"))
            break

    return issues


def lint_file(file_path):
    """Lint an entire .env file."""
    result = LintResult(file=file_path)
    seen_keys = {}

    try:
        with open(file_path, "r") as f:
            for line_num, line in enumerate(f, 1):
                stripped = line.strip()
                if VAR_RE.match(stripped) or EXPORT_RE.match(stripped):
                    result.var_count += 1
                if EMPTY_VALUE_RE.match(stripped):
                    result.empty_count += 1
                issues = lint_line(file_path, line_num, line, seen_keys)
                result.issues.extend(issues)
    except FileNotFoundError:
        result.issues.append(LintIssue(file_path, 0, "error", "ENV099",
                                       f"File not found: {file_path}"))
    except PermissionError:
        result.issues.append(LintIssue(file_path, 0, "error", "ENV098",
                                       f"Permission denied: {file_path}"))

    return result


def diff_env_files(file1, file2):
    """Compare two .env files and show differences."""
    def parse_env(path):
        vars_dict = {}
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        key, _, value = line.partition("=")
                        key = key.replace("export ", "").strip()
                        vars_dict[key] = value.strip().strip("\"'")
        except FileNotFoundError:
            pass
        return vars_dict

    env1 = parse_env(file1)
    env2 = parse_env(file2)

    all_keys = sorted(set(env1.keys()) | set(env2.keys()))
    diff = {"only_in_first": [], "only_in_second": [], "different": [], "same": []}

    for key in all_keys:
        if key in env1 and key not in env2:
            diff["only_in_first"].append(key)
        elif key not in env1 and key in env2:
            diff["only_in_second"].append(key)
        elif env1[key] != env2[key]:
            diff["different"].append(key)
        else:
            diff["same"].append(key)

    return diff


def find_env_files(directory):
    """Recursively find all .env files in a directory."""
    env_files = []
    path = Path(directory)
    for p in path.rglob("*.env"):
        if ".git" not in str(p) and "node_modules" not in str(p):
            env_files.append(str(p))
    return sorted(env_files)


def format_result(result, use_color=True):
    """Format a lint result for terminal output."""
    colors = {
        "error": "\033[91m" if use_color else "",
        "warning": "\033[93m" if use_color else "",
        "info": "\033[94m" if use_color else "",
        "reset": "\033[0m" if use_color else "",
        "bold": "\033[1m" if use_color else "",
    }

    lines = []
    lines.append(f"{colors['bold']}File: {result.file}{colors['reset']}")
    lines.append(f"   Variables: {result.var_count} | Empty: {result.empty_count}")

    if not result.issues:
        lines.append(f"   {colors['info']}No issues found{colors['reset']}")
    else:
        for issue in result.issues:
            sev = issue.severity
            icon = {"error": "X", "warning": "!", "info": "i"}.get(sev, "?")
            lines.append(
                f"   {colors[sev]}{icon} L{issue.line_num}: [{issue.code}] {issue.message}{colors['reset']}"
            )

    return "\n".join(lines)


def format_diff(diff, file1, file2, use_color=True):
    """Format diff results."""
    colors = {
        "red": "\033[91m" if use_color else "",
        "green": "\033[92m" if use_color else "",
        "yellow": "\033[93m" if use_color else "",
        "reset": "\033[0m" if use_color else "",
        "bold": "\033[1m" if use_color else "",
    }

    lines = []
    lines.append(f"{colors['bold']}Diff: {file1} vs {file2}{colors['reset']}")
    lines.append(f"   Same: {len(diff['same'])} | Different: {len(diff['different'])}")
    lines.append(f"   Only in {Path(file1).name}: {len(diff['only_in_first'])}")
    lines.append(f"   Only in {Path(file2).name}: {len(diff['only_in_second'])}")
    lines.append("")

    if diff["only_in_first"]:
        lines.append(f"   {colors['red']}--- Only in {Path(file1).name}:{colors['reset']}")
        for k in diff["only_in_first"]:
            lines.append(f"   {colors['red']}  - {k}{colors['reset']}")

    if diff["only_in_second"]:
        lines.append(f"   {colors['green']}+++ Only in {Path(file2).name}:{colors['reset']}")
        for k in diff["only_in_second"]:
            lines.append(f"   {colors['green']}  + {k}{colors['reset']}")

    if diff["different"]:
        lines.append(f"   {colors['yellow']}~~~ Different values:{colors['reset']}")
        for k in diff["different"]:
            lines.append(f"   {colors['yellow']}  ~ {k}{colors['reset']}")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        prog="env-lint",
        description="Lint .env files for common mistakes and security issues.",
    )
    parser.add_argument("files", nargs="*", help=".env files to lint")
    parser.add_argument("--dir", "-d", help="Recursively find and lint all .env files in directory")
    parser.add_argument("--diff", nargs=2, metavar=("FILE1", "FILE2"),
                        help="Compare two .env files")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--strict", action="store_true",
                        help="Exit with error code if any warnings or errors found")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")

    args = parser.parse_args()
    use_color = not args.no_color and sys.stdout.isatty()

    if args.diff:
        diff = diff_env_files(args.diff[0], args.diff[1])
        if args.json:
            print(json.dumps(diff, indent=2))
        else:
            print(format_diff(diff, args.diff[0], args.diff[1], use_color))
        return

    files = args.files or []
    if args.dir:
        files.extend(find_env_files(args.dir))

    if not files:
        if os.path.exists(".env"):
            files = [".env"]
        else:
            parser.print_help()
            print("\nNo .env files specified or found. Try: python env_lint.py .env")
            sys.exit(1)

    all_results = [lint_file(f) for f in files]

    if args.json:
        output = []
        for r in all_results:
            output.append({
                "file": r.file,
                "var_count": r.var_count,
                "empty_count": r.empty_count,
                "issues": [
                    {"line": i.line_num, "severity": i.severity,
                     "code": i.code, "message": i.message}
                    for i in r.issues
                ]
            })
        print(json.dumps(output, indent=2))
    else:
        total_errors = 0
        total_warnings = 0
        for result in all_results:
            print(format_result(result, use_color))
            print()
            total_errors += sum(1 for i in result.issues if i.severity == "error")
            total_warnings += sum(1 for i in result.issues if i.severity == "warning")

        total = len(all_results)
        total_vars = sum(r.var_count for r in all_results)
        print(f"{'=' * 50}")
        print(f"Summary: {total} file(s), {total_vars} variables")
        if total_errors or total_warnings:
            print(f"   {total_errors} error(s), {total_warnings} warning(s)")
        else:
            print("   All clean!")

    if args.strict and any(i.severity in ("error", "warning") for r in all_results for i in r.issues):
        sys.exit(1)


if __name__ == "__main__":
    main()
