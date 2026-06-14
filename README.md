# env-lint

A fast, lightweight CLI tool that lints `.env` files for common mistakes, security issues, and inconsistencies.

## Features

- **Security checks** — detects sensitive variables with weak/default values
- **Syntax validation** — catches unclosed quotes, invalid variable names, leading spaces
- **Convention enforcement** — flags lowercase keys, trailing whitespace, empty values
- **Duplicate detection** — warns when a key is defined more than once
- **Environment diff** — compare two `.env` files side by side
- **Recursive scanning** — lint all `.env` files in a project directory
- **JSON output** — machine-readable output for CI/CD pipelines
- **Zero dependencies** — pure Python 3.7+, no pip install needed

## Quick Start

```bash
# Lint a single file
python env_lint.py .env

# Lint all .env files in a project
python env_lint.py --dir /path/to/project

# Compare two environments
python env_lint.py --diff .env .env.production

# JSON output for CI/CD
python env_lint.py --json .env

# Strict mode (exit 1 on any issue)
python env_lint.py --strict .env
```

## Issue Codes

| Code    | Severity | Description |
|---------|----------|-------------|
| ENV001  | Warning  | Sensitive variable — ensure not committed to VCS |
| ENV002  | Error    | Unsafe/weak default value detected |
| ENV003  | Error    | Possible raw secret (base64 blob) in value |
| ENV010  | Warning  | Trailing whitespace |
| ENV011  | Error    | Invalid variable name |
| ENV012  | Warning  | Lowercase variable name (should be UPPERCASE) |
| ENV013  | Warning  | Duplicate key definition |
| ENV014  | Info     | Empty value |
| ENV015  | Error    | Unclosed quote in value |
| ENV016  | Warning  | Leading space in value |

## Example Output

```
File: .env
   Variables: 12 | Empty: 1
   X L4: [ENV002] Variable 'DB_PASSWORD' appears to have an unsafe/weak value
   X L5: [ENV001] Sensitive variable 'API_TOKEN' - ensure it is not committed to version control
   ! L8: [ENV001] Sensitive variable 'SECRET_KEY' - ensure it is not committed to version control
   i L9: [ENV014] Variable 'EMPTY_VAR' has an empty value
   ! L10: [ENV012] Variable 'lowercase_bad' should use UPPERCASE naming convention

==================================================
Summary: 1 file(s), 12 variables
   2 error(s), 3 warning(s)
```

## Diff Example

```
Diff: .env vs .env.production
   Same: 8 | Different: 3
   Only in .env: 2
   Only in .env.production: 1

   --- Only in .env:
     - DEBUG
     - LOG_LEVEL
   +++ Only in .env.production:
     + CDN_URL
   ~~~ Different values:
     ~ APP_ENV
     ~ DATABASE_URL
     ~ SECRET_KEY
```

## CI/CD Integration

```yaml
# GitHub Actions
- name: Lint env files
  run: python env_lint.py --strict --no-color .env.example
```

```bash
# Pre-commit hook
#!/bin/bash
python env_lint.py --strict .env || exit 1
```

## Running Tests

```bash
python -m pytest tests/ -v
# or
python -m unittest discover tests/
```

## Requirements

- Python 3.7+
- No external dependencies

## License

MIT
