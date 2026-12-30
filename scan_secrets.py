#!/usr/bin/env python3
"""
AI Secrets Scanner
------------------
Scans text files, prompt logs, traces, and config files for leaked API keys
and secrets — the kind that end up pasted into AI prompts, chat transcripts,
SQL queries, and observability platforms.

Usage:
    python3 scan_secrets.py <file-or-dir> [<file-or-dir> ...]
    cat app.log | python3 scan_secrets.py -

Options:
    --json        Output findings as JSON (for pipelines)
    --min-score   Minimum confidence (0-100) to report a finding (default 60)

Exit codes: 0 = clean, 1 = findings, 2 = usage/IO error.
Findings are always REDACTED in output — the scanner never prints a full secret.
"""

import json
import math
import os
import re
import sys

# ---------------------------------------------------------------- patterns
# Each pattern: (name, regex, base confidence)
PATTERNS = [
    ("OpenAI API key",        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"), 95),
    ("Anthropic API key",     re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), 95),
    ("AWS access key ID",     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 95),
    ("GitHub token",          re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), 95),
    ("Slack token",           re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), 90),
    ("Google API key",        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), 90),
    ("Azure connection string", re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}|SharedAccessSignature=[A-Za-z0-9%\-._~]{20,}"), 90),
    ("Private key block",     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), 98),
    ("JWT",                   re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), 80),
    ("Bearer token",          re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}={0,2}"), 70),
]

# key = value style assignments, scored by entropy of the value
ASSIGNMENT = re.compile(
    r"""(?ix)\b(?:api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|client[_-]?secret)
        \s*[:=]\s*["']?([A-Za-z0-9\-._~+/=]{12,})["']?"""
)

PLACEHOLDER_HINTS = ("example", "your-", "your_", "xxx", "placeholder", "dummy",
                     "sample", "test-key", "changeme", "redacted", "<", "todo")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return secret[:2] + "…REDACTED"
    return f"{secret[:4]}…REDACTED…{secret[-2:]}"


def scan_text(text: str, source: str, min_score: int):
    findings = []
    seen = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        for name, rx, score in PATTERNS:
            for m in rx.finditer(line):
                secret = m.group(0)
                key = (lineno, secret)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "source": source, "line": lineno, "type": name,
                    "confidence": score, "match": redact(secret),
                })
        for m in ASSIGNMENT.finditer(line):
            value = m.group(1)
            low = value.lower()
            if any(h in low for h in PLACEHOLDER_HINTS):
                continue
            ent = shannon_entropy(value)
            # long + high-entropy assigned values look like real secrets
            if ent >= 3.8 and len(value) >= 16:
                key = (lineno, value)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "source": source, "line": lineno,
                    "type": "High-entropy assigned secret",
                    "confidence": 65 if ent < 4.3 else 75,
                    "match": redact(value),
                })
    return [f for f in findings if f["confidence"] >= min_score]


def iter_files(paths):
    for p in paths:
        if p == "-":
            yield "-", sys.stdin.read()
        elif os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                if ".git" in root.split(os.sep):
                    continue
                for fn in sorted(files):
                    fp = os.path.join(root, fn)
                    try:
                        with open(fp, "r", errors="ignore") as fh:
                            yield fp, fh.read()
                    except OSError:
                        continue
        elif os.path.isfile(p):
            with open(p, "r", errors="ignore") as fh:
                yield p, fh.read()
        else:
            print(f"warning: not found: {p}", file=sys.stderr)


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    as_json = "--json" in argv
    min_score = 60
    for a in argv:
        if a.startswith("--min-score="):
            min_score = int(a.split("=", 1)[1])
    if not args:
        print(__doc__)
        return 2
    all_findings = []
    for source, text in iter_files(args):
        all_findings.extend(scan_text(text, source, min_score))
    if as_json:
        print(json.dumps(all_findings, indent=2))
    else:
        for f in all_findings:
            print(f"{f['source']}:{f['line']}  [{f['type']}]  "
                  f"confidence {f['confidence']}  {f['match']}")
        if all_findings:
            print(f"\n{len(all_findings)} potential secret(s) found. "
                  "Rotate anything real — deleting the line is not enough once it has been logged.")
        else:
            print("No secrets found.")
    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
