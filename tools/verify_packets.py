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
The probe reads HEAD's history only, and only as far as the checkout
fetched it: in a shallow checkout a vanish older than the shallow
boundary still reads as grandfathered.
"""
import hashlib
import os
from pathlib import Path
import re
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


def manifests_under(root):
    packets = root / PACKETS
    if not packets.is_dir():
        raise ValueError(f'Missing packet tree: {PACKETS}')
    seen = set()
    for name in MANIFEST_NAMES:
        for path in sorted(packets.rglob(name)):
            # Both spellings denote one file on a case-insensitive host;
            # dedupe that alias only, never distinct case-differing paths.
            info = path.stat()
            key = (str(path.parent), info.st_dev, info.st_ino)
            if key in seen:
                continue
            seen.add(key)
            yield path


def resolved(root, packet, relative):
    """First existing (ancestor, relative) join inside the repository.

    Spellings in the wild anchor at the manifest's own directory (generator
    packets), at the packet root one or more levels above (bridge/evidence),
    at review-session ancestors whose snapshots reference their live twins,
    or at the repository root (tool/test rows); the digest binds whichever
    bytes the first existing join yields. Returns None when no join exists.
    """
    for ancestor in (packet, *packet.parents):
        if not ancestor.is_relative_to(root):
            break
        candidate = ancestor / relative
        # lexists, not exists: a broken symlink is a committed packet
        # entry whose payload vanished, not a grandfathered row that
        # resolves nowhere. It must stop the ancestor fallback and
        # fail the is_file check in verify().
        if os.path.lexists(candidate):
            absolute = candidate.resolve()
            if not absolute.is_relative_to(root):
                raise ValueError(f'Manifest path outside the repository: {relative}')
            return absolute
    return None


def parse_manifest(path):
    """Return [(digest, relative)] for readable, duplicate-free entries."""
    rows, seen = [], set()
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        text = line.strip()
        if not text or text.startswith('#'):
            continue
        match = ENTRY.match(text)
        if not match:
            raise ValueError(f'Malformed manifest entry in {path}: {line}')
        want, relative = match.groups()
        if relative in seen:
            raise ValueError(f'Duplicate manifest entry: {relative}')
        seen.add(relative)
        rows.append((want, relative))
    if not rows:
        raise ValueError(f'Empty packet manifest: {path}')
    return rows


def ever_tracked(root, packet, relative):
    """True when HEAD's history shows a candidate join was once committed.

    A dangling row is grandfathered only when its payload was never
    committed on this line of history. Without this check, deleting a
    committed packet file turns its row dangling and the vanish passes
    as a historical snapshot. Only HEAD's ancestry is probed: a payload
    committed solely on a side branch was never part of this packet's
    history, so its row stays grandfathered. The probe sees only the
    history the checkout fetched, so in a shallow checkout a vanish
    older than the shallow boundary still reads as grandfathered.
    Outside a git work tree (unit fixtures) history is unavailable and
    rows keep the grandfathered reading; any other probe failure inside
    a checkout raises, so a broken probe cannot silently grandfather a
    committed deletion.
    """
    candidates, seen = [], set()
    for ancestor in (packet, *packet.parents):
        if not ancestor.is_relative_to(root):
            break
        candidate = Path(os.path.normpath(ancestor / relative))
        if not candidate.is_relative_to(root):
            continue
        # resolved() follows symlinks, so probe the resolved spelling
        # too: a payload reached through a symlinked ancestor directory
        # is tracked under its real path.
        for spelling in (candidate, candidate.resolve()):
            if not spelling.is_relative_to(root):
                continue
            rel = spelling.relative_to(root).as_posix()
            if rel not in seen:
                seen.add(rel)
                candidates.append(rel)
    if not candidates:
        return False
    try:
        inside = subprocess.run(
            ['git', '-C', str(root), 'rev-parse', '--is-inside-work-tree'],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(
            f'Packet history probe failed: {relative}: {error}') from None
    if inside.returncode != 0:
        if ('not a git repository' in inside.stderr
                or 'not a git work tree' in inside.stderr):
            return False
        raise ValueError(
            f'Packet history probe failed: {relative}: '
            f'{inside.stderr.strip() or inside.returncode}')
    if inside.stdout.strip() != 'true':
        return False
    failures = []
    for rel in candidates:
        pathspec = f':(literal){rel}'
        try:
            result = subprocess.run(
                ['git', '-C', str(root), 'log', '-1',
                 '--format=%H', '--', pathspec],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as error:
            failures.append(str(error))
            continue
        if result.returncode != 0:
            failures.append(
                result.stderr.strip() or f'git log exited {result.returncode}')
            continue
        if result.stdout.strip():
            return True
    if failures:
        raise ValueError(
            f'Packet history probe failed: {relative}: {failures[0]}')
    return False


def verify(root):
    """Hash every resolvable manifest entry against the bytes it references."""
    root = root.resolve()
    checked = total = dangling = 0
    for path in manifests_under(root):
        checked += 1
        for want, relative in parse_manifest(path):
            target = resolved(root, path.parent, relative)
            if target is None:
                if ever_tracked(root, path.parent, relative):
                    raise ValueError(f'Packet file vanished: {relative}')
                dangling += 1  # Historical snapshot row; payload never committed.
                continue
            if not target.is_file():
                raise ValueError(f'Manifest lists a missing file: {relative}')
            if digest(target) != want:
                raise ValueError(f'Packet file digest mismatch: {relative}')
            total += 1
    print(f'Verified {checked} evidence-packet manifests and {total} entries '
          f'({dangling} grandfathered rows reference no committed file).')


if __name__ == '__main__':
    try:
        verify(ROOT)
    except (ValueError, OSError) as error:
        print(f'verify_packets: {error}', file=sys.stderr)
        sys.exit(1)
