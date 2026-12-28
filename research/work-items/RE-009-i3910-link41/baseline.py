#!/usr/bin/env python3
"""Validate the historical ownership rows and input digests via git show."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from subprocess import check_output

BASE = 'a75b51a99d25661bbe74bc854e1bbaf11841283f'
HERE = Path(__file__).resolve().parent
parser = ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
root = parser.parse_args().root.resolve()


def source(path):
    return check_output(['git', '-C', root, 'show', BASE+':'+path])


def need(ok, explanation):
    if not ok:
        raise ValueError(explanation)


previous = json.loads((HERE/'previous.json').read_bytes())
shards = {}
for item in previous.values():
    path = item['shard']
    if path not in shards:
        doc = json.loads(source(path))
        rows = doc if type(doc) is list else doc['windows']
        shards[path] = {row['id']: row for row in rows}
    row = item['row']
    need(shards[path][row['id']] == row, 'prior mismatch '+row['id'])
print('PASS', BASE, len(previous), 'original rows from', len(shards), 'shards')
checked = set()
for line in (HERE/'INPUTS.sha256').read_text(encoding="utf-8").splitlines():
    digest, name = line.split('  ')
    need(sha256(source(name)).hexdigest() == digest, 'input mismatch '+name)
    checked.add(name)
print('PASS', len(checked), 'historical source files')
