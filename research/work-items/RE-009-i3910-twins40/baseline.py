#!/usr/bin/env python3
"""Validate the historical ownership rows and input digests via git show."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from subprocess import check_output

BASE = '49bd592fdcd0d9d4d4c80d981ad292c909b182c2'
HERE = Path(__file__).resolve().parent
parser = ArgumentParser(description=__doc__, allow_abbrev=False)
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
for line in (HERE/'INPUTS.sha256').read_text().splitlines():
    digest, name = line.split('  ')
    need(sha256(source(name)).hexdigest() == digest, 'input mismatch '+name)
    checked.add(name)
print('PASS', len(checked), 'historical source files')
