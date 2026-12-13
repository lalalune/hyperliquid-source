#!/usr/bin/env python3
"""Verify every evidence-packet manifest hashes exactly its referenced bytes.

`make verify` authenticates the pinned binaries and imports, but the packets
under research/work-items/ are the unit CONTRIBUTING.md asks researchers to
commit. Without this check a packet file can drift or vanish while every
tooling gate stays green. Each manifest line must be sha256sum format
(`<64 lowercase hex digits>  <relative path>`); rows resolve against the
manifest directory, then its ancestors up to the repository root, matching
the spellings the packets actually use; a row that resolves anywhere must
name an existing file whose digest matches, duplicated entries and empty
manifests are rejected, and no path may leave the repository. Rows that
resolve nowhere — historical snapshots whose payload was never committed —
are grandfathered: they are counted and reported, since inventing an anchor
would falsify what the packet attests. A row whose payload was committed
and later deleted is not grandfathered: git history distinguishes a
vanished payload from one that was never committed, and the vanish fails.
"""

import hashlib
import os
import re
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKETS = 'research/work-items'
MANIFEST_NAMES = ('MANIFEST.sha256', 'manifest.sha256')
ENTRY = re.compile(r'^([0-9a-f]{64})  (\S.*)$')


def digest(path):
    hasher = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            hasher.update(block)
    return hasher.hexdigest()


def resolved(root, packet, relative):
    """Resolve a manifest path the way the packets spell it.

    Candidates join the relative path onto the manifest directory, then
    each ancestor up to the repository root, so both packet-local names
    and repository-root spellings resolve. A lexically existing candidate
    (including a dangling symlink) stops the fallback: a broken packet
    symlink must fail, not fall through to an ancestor file of the same
    name. Any candidate leaving the repository is rejected outright.
    """
    for ancestor in (packet, *packet.parents):
        if not ancestor.is_relative_to(root):
            break
        candidate = Path(os.path.normpath(ancestor / relative))
        if not candidate.is_relative_to(root):
            raise ValueError(f'Packet path escapes repository: {relative}')
        if os.path.lexists(candidate):
            return candidate
    return None


def ever_tracked(root, packet, relative):
    """True when git history shows a candidate join was once committed.

    A dangling row is grandfathered only when its payload was never
    committed. Without this check, deleting a committed packet file
    turns its row dangling and the vanish passes as a historical
    snapshot. Outside a git checkout (unit fixtures) history is
    unavailable and rows keep the grandfathered reading.
    """
    for ancestor in (packet, *packet.parents):
        if not ancestor.is_relative_to(root):
            break
        candidate = Path(os.path.normpath(ancestor / relative))
        if not candidate.is_relative_to(root):
            continue
        pathspec = f':(literal){candidate.relative_to(root).as_posix()}'
        try:
            result = subprocess.run(
                ['git', '-C', str(root), 'log', '--all', '-1',
                 '--format=%H', '--', pathspec],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return False
        if result.returncode == 0 and result.stdout.strip():
            return True
    return False


def verify(root):
    root = Path(root).resolve()
    manifests = []
    for name in MANIFEST_NAMES:
        manifests.extend((root / PACKETS).rglob(name))
    if not manifests:
        raise ValueError(f'No evidence-packet manifests under {PACKETS}')
    entries = 0
    dangling = 0
    for manifest in sorted(manifests):
        seen = set()
        rows = 0
        for number, line in enumerate(manifest.read_text().splitlines(), 1):
            if not line.strip():
                continue
            match = ENTRY.match(line)
            if match is None:
                raise ValueError(
                    f'{manifest.relative_to(root)}:{number}: '
                    f'not sha256sum format: {line!r}')
            expected, relative = match.groups()
            if relative in seen:
                raise ValueError(
                    f'{manifest.relative_to(root)}:{number}: '
                    f'duplicate entry: {relative}')
            seen.add(relative)
            rows += 1
            if Path(relative).is_absolute():
                raise ValueError(f'Packet path escapes repository: {relative}')
            target = resolved(root, manifest.parent, relative)
            if target is None:
                if ever_tracked(root, path.parent, relative):
                    raise ValueError(f'Packet file vanished: {relative}')
                dangling += 1  # Historical snapshot row; payload never committed.
                continue
            if not target.is_file():
                raise ValueError(f'Packet entry is not a file: {relative}')
            if digest(target) != expected:
                raise ValueError(
                    f'Packet digest mismatch: '
                    f'{manifest.relative_to(root)}:{number}: {relative}')
            entries += 1
        if rows == 0:
            raise ValueError(f'Empty evidence-packet manifest: {manifest}')
    return len(manifests), entries, dangling


def main():
    try:
        manifests, entries, dangling = verify(ROOT)
    except (OSError, ValueError) as error:
        print(f'Packet verification failed: {error}', file=sys.stderr)
        return 1
    print(f'Verified {manifests} evidence-packet manifests and {entries} '
          f'entries ({dangling} grandfathered rows reference no committed '
          f'file)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
