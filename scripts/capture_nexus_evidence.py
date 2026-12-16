#!/usr/bin/env python3
"""Capture native Fireworks Nexus usage evidence for the current Codex/ChatGPT session.

Raw usage output stays in .private-evidence/ (git-ignored, mode 0600).
A sanitized public ledger row (opaque run reference; no raw session ID or local path) is appended to docs/hackathon/evidence/nexus-usage-ledger.csv.
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter
import hashlib
import json
import os
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PRIVATE = REPO / '.private-evidence'
LEDGER = REPO / 'docs/hackathon/evidence/nexus-usage-ledger.csv'


def run_json(args: list[str]) -> dict:
    proc = subprocess.run(args, text=True, capture_output=True, check=True)
    return json.loads(proc.stdout)


def public_run_ref(session_id: str) -> str:
    digest = hashlib_sha256(session_id)
    return f'run-{digest[:12]}'


def hashlib_sha256(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def session_start_utc(path: str) -> str:
    try:
        epoch = int(subprocess.run(['stat', '-c', '%W', path], text=True, capture_output=True, check=True).stdout.strip())
        if epoch > 0:
            return datetime.fromtimestamp(epoch, timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    except Exception:
        pass
    return ''


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--session', default=os.environ.get('CODEX_SESSION_ID', ''))
    parser.add_argument('--feature', default='Myceline build work')
    parser.add_argument('--artifact', default='Repository changes')
    parser.add_argument('--commit', default='')
    args = parser.parse_args()

    if not args.session:
        print('No session ID. Pass --session or set CODEX_SESSION_ID.', file=sys.stderr)
        return 2

    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    os.chmod(PRIVATE, 0o700)

    status = run_json(['nexus', 'chatgpt', 'status', '--json'])
    usage = run_json(['nexus', 'chatgpt', 'usage', '--json', '--session', args.session])

    captured = utc_now()
    stamp = captured.replace(':', '').replace('-', '')
    raw_path = PRIVATE / f'nexus-usage-{args.session}-{stamp}.json'
    raw_path.write_text(json.dumps(usage, indent=2) + '\n')
    os.chmod(raw_path, 0o600)

    summary = {
        'captured_at_utc': captured,
        'provider': status.get('provider'),
        'baseUrl': status.get('baseUrl'),
        'configuredModel': (status.get('current') or {}).get('main'),
        'sessionId': usage.get('sessionId'),
        'sessionPath': usage.get('path'),
        'sessionName': usage.get('sessionName'),
        'requests': usage.get('requests'),
        'currentTurnModel': usage.get('currentTurnModel'),
        'totals': usage.get('totals'),
        'estimated': usage.get('estimated'),
        'unpriced': usage.get('unpriced'),
        'modelRoutes': [
            {'count': count, 'requestedModel': requested, 'servedModel': served, 'fireworks': fireworks}
            for (requested, served, fireworks), count in Counter(
                (r.get('requestedModel', ''), r.get('model', ''), r.get('fireworks'))
                for r in usage.get('rows', [])
            ).most_common()
        ],
    }
    summary_path = PRIVATE / f'nexus-usage-{args.session}-{stamp}.summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    os.chmod(summary_path, 0o600)

    row = {
        'date': captured[:10],
        'start_utc': session_start_utc(usage.get('path', '')),
        'end_utc': captured,
        'run_ref': public_run_ref(str(usage.get('sessionId') or args.session)),
        'feature': args.feature,
        'artifact': args.artifact,
        'source_commit': args.commit,
        'attribution_scope': 'session-aggregate',
    }
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if LEDGER.exists():
        with LEDGER.open(newline='') as f:
            existing = list(csv.DictReader(f))
    key = (row['run_ref'], row['feature'], row['source_commit'])
    if not any((r.get('run_ref'), r.get('feature'), r.get('source_commit')) == key for r in existing):
        new_file = not LEDGER.exists() or LEDGER.stat().st_size == 0
        with LEDGER.open('a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=list(row.keys()), lineterminator="\n")
            if new_file:
                writer.writeheader()
            writer.writerow(row)

    print(json.dumps(summary, indent=2))
    print(f'\nPrivate raw evidence: {raw_path}')
    print(f'Private summary:      {summary_path}')
    print(f'Ledger:               {LEDGER}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
