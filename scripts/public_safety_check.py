#!/usr/bin/env python3
"""Fail closed when tracked or staged content is unsafe for a public repository.

This is a deterministic guardrail, not a substitute for full-history secret
scanning (gitleaks/TruffleHog) in CI. It intentionally checks local paths,
personal identifiers, machine fingerprints, raw session UUIDs, and common
credential shapes.

Usage:
  python3 scripts/public_safety_check.py --staged
  python3 scripts/public_safety_check.py --all
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Files whose job is to contain detector patterns, not real secrets.
ALLOWLIST = {
    "scripts/public_safety_check.py",
    "src/myceline/floor.py",
}

FORBIDDEN_NAMES = (
    re.compile(r"(^|/)\.env($|\.)"),
    re.compile(r"(^|/)\.private-evidence(/|$)"),
    re.compile(r"\.(pem|key|p12|pfx|jks|kdbx)$", re.IGNORECASE),
    re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$", re.IGNORECASE),
)

LOCAL_PATH_PATTERNS = (
    re.compile(r"/mnt/development(?:/|\b)"),
    re.compile(r"/home/(?!model(?:/|\b))[A-Za-z0-9._-]+(?:/|\b)"),
    re.compile(r"/Users/[A-Za-z0-9._-]+(?:/|\b)"),
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+", re.IGNORECASE),
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
ALLOWED_EMAIL_DOMAINS = {"example.com", "example.test", "example.org", "users.noreply.github.com", "nexus.local"}
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
ZERO_UUID = "00000000-0000-4000-8000-000000000000"

MACHINE_FINGERPRINT_PATTERNS = (
    re.compile(r"\bRTX\s*[0-9]{4}\b", re.IGNORECASE),
    re.compile(r"\bRyzen\s*9\b", re.IGNORECASE),
    re.compile(r"\bX870\b", re.IGNORECASE),
    re.compile(r"\b128\s*GB\s*DDR5\b", re.IGNORECASE),
    re.compile(r"\b20\s+threads\b", re.IGNORECASE),
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, text=True, capture_output=True, check=True).stdout


def candidate_files(staged: bool) -> list[str]:
    if staged:
        out = git("diff", "--cached", "--name-only", "--diff-filter=ACMR")
    else:
        out = git("ls-files")
    return [line.strip() for line in out.splitlines() if line.strip()]


def scan_text(path: str, text: str) -> list[str]:
    if path in ALLOWLIST:
        return []
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pattern in LOCAL_PATH_PATTERNS:
            if pattern.search(line):
                findings.append(f"{path}:{lineno}: local absolute path")
        for match in EMAIL_RE.finditer(line):
            if match.group(1).lower() not in ALLOWED_EMAIL_DOMAINS:
                findings.append(f"{path}:{lineno}: personal email address")
        for match in UUID_RE.finditer(line):
            if match.group(0).lower() != ZERO_UUID and not path.startswith("tests/"):
                findings.append(f"{path}:{lineno}: UUID/session identifier")
        for pattern in MACHINE_FINGERPRINT_PATTERNS:
            if pattern.search(line):
                findings.append(f"{path}:{lineno}: local machine fingerprint")
        for pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(f"{path}:{lineno}: credential-shaped secret")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--staged", action="store_true", help="scan files staged for commit")
    group.add_argument("--all", action="store_true", help="scan all tracked files")
    args = parser.parse_args()

    files = candidate_files(args.staged)
    findings: list[str] = []
    for path in files:
        if any(pattern.search(path) for pattern in FORBIDDEN_NAMES):
            findings.append(f"{path}: forbidden public-repository filename")
            continue
        file_path = REPO / path
        if not file_path.exists():
            continue
        data = file_path.read_bytes()
        if b"\x00" in data[:4096]:
            findings.append(f"{path}: binary file requires explicit review")
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(f"{path}: non-UTF-8 file requires explicit review")
            continue
        findings.extend(scan_text(path, text))

    if findings:
        print("PUBLIC SAFETY CHECK FAILED", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1
    print(f"PUBLIC SAFETY CHECK PASS ({len(files)} files scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
