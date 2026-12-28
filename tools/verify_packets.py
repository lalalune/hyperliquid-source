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

In a git checkout, every committed file of a packet that has a manifest must
also be listed in one: a dropped line would otherwise leave its file unpinned
without a trace. The packets that already had unlisted files when this rule
was added are named in research/packets-with-unlisted-files.txt.
"""
import hashlib
import os
import re
import subprocess
import unicodedata
from pathlib import Path
import sys
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



ROOT = Path(__file__).resolve().parents[1]
PACKETS = 'research/work-items'
MANIFEST_NAMES = ('MANIFEST.sha256', 'manifest.sha256')
UNLISTED = 'research/packets-with-unlisted-files.txt'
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
        stripped = _strip_strict(line)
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


def packet_name(root, path):
    """The packet a path under research/work-items/ belongs to."""
    return path.relative_to(root / PACKETS).parts[0]


def unlisted_files(root, manifested, pinned):
    """Committed files that no manifest lists, of the packets that have one.

    None outside a git checkout, where committed files cannot be told apart.
    """
    query = subprocess.run(['git', '-C', str(root), 'ls-files', '-z', '--', PACKETS],
                           capture_output=True)
    if query.returncode:
        return None
    found = []
    for name in query.stdout.split(b'\0'):
        path = root / os.fsdecode(name)
        if (name and path.name not in MANIFEST_NAMES and os.path.lexists(path)
                and packet_name(root, path) in manifested and path.resolve() not in pinned):
            found.append(path)
    return found


def verify(root):
    """Hash every resolvable manifest entry against the bytes it references."""
    root = root.resolve()
    checked = total = dangling = 0
    manifested, pinned = set(), set()
    for path in manifests_under(root):
        checked += 1
        manifested.add(packet_name(root, path))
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
            pinned.add(target)
            total += 1
    known = root / UNLISTED
    known = set(known.read_text().split('\n')) if known.is_file() else set()
    for path in unlisted_files(root, manifested, pinned) or ():
        if packet_name(root, path) not in known:
            raise ValueError(f'No manifest lists the committed file {path.relative_to(root)}')
    print(f'Verified {checked} evidence-packet manifests and {total} entries '
          f'({dangling} grandfathered rows reference no committed file).')


if __name__ == '__main__':
    try:
        verify(ROOT)
    except (ValueError, OSError) as error:
        print(f'verify_packets: {error}', file=sys.stderr)
        sys.exit(1)
