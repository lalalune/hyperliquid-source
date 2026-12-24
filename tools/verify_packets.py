#!/usr/bin/env python3
"""Verify every evidence-packet manifest hashes exactly its referenced bytes.

`make verify` authenticates the pinned binaries and imports, but the packets
under research/work-items/ are the unit CONTRIBUTING.md asks researchers to
commit. Without this check a packet file can drift or vanish while every
tooling gate stays green. Each manifest line must be sha256sum format
(`<64 lowercase hex digits>  <relative path>`); rows resolve against the
manifest directory, then its ancestors up to the repository root, matching
the spellings the packets actually use; a row that resolves anywhere must
name an existing file whose digest matches, duplicated entries -- under
any accepted spelling or alias of the same file -- and empty manifests
are rejected, and no path may leave the repository. Rows that
resolve nowhere — historical snapshots whose payload was never committed —
are grandfathered: they are counted and reported, since inventing an anchor
would falsify what the packet attests.
"""
import hashlib
import os
import re
import unicodedata
from pathlib import Path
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
    # A symlinked component on the way to the tree (research/ or
    # research/work-items itself) is followed by is_dir()/os.walk,
    # so every manifest would be hashed from outside the attested
    # tree. Refuse it before walking, like a nested link below.
    component = root
    for part in Path(PACKETS).parts:
        component = component / part
        if component.is_symlink():
            raise ValueError(
                'Packet tree contains a symlinked directory: '
                + str(component.relative_to(root)))
    if not packets.is_dir():
        raise ValueError(f'Missing packet tree: {PACKETS}')
    # rglob does not descend into a symlinked directory, so a packet
    # reached only through one would be omitted from the inventory
    # and its manifest never hashed. Refuse the link rather than
    # attest a partial tree (run_tests.py refuses them likewise).
    for current, dirnames, _ in os.walk(packets):
        for name in dirnames:
            path = Path(current) / name
            if path.is_symlink():
                raise ValueError(
                    'Packet tree contains a symlinked directory: '
                    + str(path.relative_to(root)))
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
    # entry_key() already treats 'a.txt/../a.txt' as the same entry
    # as 'a.txt', but the raw join lexists nowhere (a.txt is not a
    # directory), so that spelling was grandfathered with the digest
    # unchecked. Retry with the lexically collapsed spelling when the
    # raw one resolves nowhere; the raw spelling still wins first, so
    # a symlinked intermediate keeps its filesystem meaning.
    spellings = [relative]
    collapsed = os.path.normpath(relative)
    if collapsed != relative:
        spellings.append(collapsed)
    for spelling in spellings:
        for ancestor in (packet, *packet.parents):
            if not ancestor.is_relative_to(root):
                break
            candidate = ancestor / spelling
            # lexists, not exists: a broken symlink is a committed packet
            # entry whose payload vanished, not a grandfathered row that
            # resolves nowhere. It must stop the ancestor fallback and
            # fail the is_file check in verify().
            if os.path.lexists(candidate):
                absolute = candidate.resolve()
                if not absolute.is_relative_to(root):
                    raise ValueError(
                        f'Manifest path outside the repository: {relative}')
                return absolute
    return None


def entry_key(relative):
    """Identity of one manifest entry, across its accepted spellings.

    Packets spell entries from several anchors ('./README.md',
    '../sibling/records.json', 'tools/probe.py'), so those spellings stay
    readable; what must not happen is one file entering a manifest twice
    under two of them. The key therefore collapses the lexical aliases
    ('./a.txt', 'sub/../a.txt', 'sub//b.txt', 'a.txt/') and NFC/NFD twins
    to one identity. Spellings that only alias on another platform -- a
    backslash or drive/ADS colon that separates on Windows, a segment
    Windows strips trailing dots/spaces from, an absolute path -- and
    control characters are refused rather than grandfathered as rows
    that resolve nowhere on this host. Case is deliberately preserved:
    case-differing entries are distinct files on POSIX, and verify()
    still catches the alias on hosts where they are one file, through
    the resolved target.
    """
    if type(relative) is not str:
        raise ValueError(f'Invalid manifest entry path: {relative!r}')
    if (relative.startswith('/') or '\\' in relative or ':' in relative
            or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in relative)):
        raise ValueError(f'Invalid manifest entry path: {relative!r}')
    for segment in relative.split('/'):
        if segment in ('', '.', '..'):
            continue  # '//' and a trailing '/' collapse in the key below.
        if segment != segment.strip() or segment.endswith('.'):
            raise ValueError(f'Invalid manifest entry path: {relative!r}')
    return unicodedata.normalize('NFC', os.path.normpath(relative))


def parse_manifest(path):
    """Return [(digest, relative)] for readable, duplicate-free entries."""
    try:
        text = path.read_bytes().decode('utf-8')
    except UnicodeDecodeError:
        # errors='replace' mangled the row into a spelling that resolves
        # nowhere, so an unreadable entry was grandfathered unchecked.
        raise ValueError(f'Manifest is not valid UTF-8: {path}') from None
    rows, seen = [], set()
    # Split on LF only: splitlines() also breaks at form feeds,
    # vertical tabs and Unicode line separators, so an entry
    # spelled after one inside a comment line was parsed and
    # attested as a manifest row. A CR is only a CRLF ending.
    for line in text.split('\n'):
        if line.endswith('\r'):
            line = line[:-1]
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        # Match the raw line: stripping first let '  <digest>  a.txt  '
        # attest a.txt while spelling a different, space-padded name.
        match = ENTRY.match(line)
        if not match:
            raise ValueError(f'Malformed manifest entry in {path}: {line}')
        want, relative = match.groups()
        key = entry_key(relative)
        if key in seen:
            raise ValueError(f'Duplicate manifest entry: {relative}')
        seen.add(key)
        rows.append((want, relative))
    if not rows:
        raise ValueError(f'Empty packet manifest: {path}')
    return rows


def verify(root):
    """Hash every resolvable manifest entry against the bytes it references."""
    root = root.resolve()
    checked = total = dangling = 0
    for path in manifests_under(root):
        checked += 1
        seen_targets = set()
        for want, relative in parse_manifest(path):
            target = resolved(root, path.parent, relative)
            if target is None:
                dangling += 1  # Historical snapshot row; payload never committed.
                continue
            if not target.is_file():
                raise ValueError(f'Manifest lists a missing file: {relative}')
            # Lexical identity cannot see anchor, symlink or hardlink
            # aliases ('a.txt' beside 'research/work-items/pkt/a.txt',
            # '../pkt/a.txt', a link to a.txt): the resolved file is
            # the identity those spellings share.
            info = target.stat()
            identity = (info.st_dev, info.st_ino)
            if identity in seen_targets:
                raise ValueError(
                    f'Duplicate manifest entry: {relative} '
                    f'resolves to a file an earlier entry already lists')
            seen_targets.add(identity)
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
