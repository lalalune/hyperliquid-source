#!/usr/bin/env python3
"""Index captured ELF64-LE unwind starts without executing or disassembling code."""
import argparse
import bisect
import csv
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]

# The retained inventories have one validated reader (reproduce.py, the
# reproduction gate). This module used to carry a second, weaker copy --
# duplicate keys refused, but NaN/Infinity/1e999, invalid UTF-8, a
# top-level list and truncated or mistyped documents all loaded, so an
# inventory reproduce would reject could still supply the unwind count
# this gate compares against. Route through the one reader instead.
from reproduce import load_inventory  # noqa: E402,F401  (re-exported)
import tempfile


def _atomic_write_text(path, data, **kwargs):
    """Write text via a same-directory temp file + os.replace.

    Path.write_text truncates the destination in place first, so a crash,
    kill or disk-full mid-write destroys the previous evidence file and
    leaves a partial one behind. This keeps the old file intact until the
    new content is complete, then swaps it in atomically.
    """
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", **kwargs) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


def _atomic_write_bytes(path, data):
    """Bytes twin of _atomic_write_text (see its docstring)."""
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


# One identity table for the sections this reader trusts by name: the
# name table is a string table, and the unwind sections are the loaded
# PROGBITS sections their names claim -- a NOTE or non-alloc section
# answering for .eh_frame_hdr/.eh_frame is not the unwind image.
_SHT_PROGBITS = 1
_SHT_STRTAB = 3
_SHT_NOBITS = 8
_SHF_ALLOC = 2
_SHF_EXECINSTR = 4


def _is_alloc_progbits(section):
    return (section is not None and section['type'] == _SHT_PROGBITS
            and section['flags'] & _SHF_ALLOC)


def sections(data):
    # Callers mmap the pinned image; a buffer view of the same bytes is
    # the same input, so normalise exact buffer types before parsing.
    if type(data) in (bytearray, mmap.mmap):
        data = bytes(data)
    elif type(data) is memoryview:
        data = data.tobytes()
    if type(data) is not bytes or data[:6] != b'\x7fELF\x02\x01' or len(data) < 64:
        raise ValueError('Expected ELF64 little-endian input')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, names_index = struct.unpack_from('<HHH', data, 58)
    if (entsize < 64 or not count or names_index >= count or shoff < 64
            or shoff + entsize * count > len(data)):
        raise ValueError('Invalid or unsupported ELF section table')
    rows = []
    for index in range(count):
        name, typ, flags, addr, off, size, link, info, align, entry = struct.unpack_from('<IIQQQQIIQQ', data, shoff + index * entsize)
        if addr + size > (1 << 64):
            raise ValueError('Section span outside address space')
        if typ != 8 and off + size > len(data):
            raise ValueError('Section outside file')
        rows.append(dict(name_offset=name, type=typ, flags=flags, address=addr, offset=off, size=size))
    names = rows[names_index]
    if names['type'] == _SHT_NOBITS:
        raise ValueError('Section name table is NOBITS')
    if names['type'] != _SHT_STRTAB:
        raise ValueError('Section name table is not a string table')
    table = data[names['offset']:names['offset'] + names['size']]
    for row in rows:
        off = row.pop('name_offset')
        if off >= len(table):
            raise ValueError('Invalid section name offset')
        end = table.find(b'\0', off)
        if end < 0:
            raise ValueError('Unterminated section name')
        try:
            row['name'] = table[off:end].decode('utf-8')
        except UnicodeDecodeError:
            raise ValueError('Invalid section name encoding')
    return rows


def entry_file_offset(data):
    """Resolve the linked entry VA to source bytes, independently of loader rebasing."""
    secs = sections(data)
    entry = struct.unpack_from('<Q', data, 24)[0]
    offsets = {s['offset'] + entry - s['address'] for s in secs
               if s['type'] != _SHT_NOBITS and s['flags'] & _SHF_ALLOC and s['flags'] & _SHF_EXECINSTR and s['address'] <= entry < s['address'] + s['size']}
    if len(offsets) != 1:
        raise ValueError('ELF entry does not have one unambiguous executable file mapping')
    return offsets.pop()


def unwind_index(data):
    secs = sections(data)
    # The next() lookups below take the first section of a given name, so a
    # duplicate would silently decide which bytes the index reads. Refuse
    # the ambiguity for every name this function looks up.
    for name in ('.eh_frame_hdr', '.eh_frame'):
        if sum(s['name'] == name for s in secs) > 1:
            raise ValueError(f'Duplicate section: {name}')
    header = next((s for s in secs if s['name'] == '.eh_frame_hdr'), None)
    if not _is_alloc_progbits(header):
        raise ValueError('No .eh_frame_hdr')
    frame = next((s for s in secs if s['name'] == '.eh_frame'), None)
    if not _is_alloc_progbits(frame):
        raise ValueError('No .eh_frame')
    off, base = header['offset'], header['address']
    if header['size'] < 12 or data[off:off + 4] != bytes([1, 0x1b, 0x03, 0x3b]):
        raise ValueError('Unsupported .eh_frame_hdr encodings; do not guess')
    # eh_frame_ptr (DW_EH_PE_pcrel|sdata4, relative to its own field)
    # is the header's own claim about which .eh_frame it indexes; it
    # was never read, so a header naming another or no .eh_frame still
    # supplied the index the gates compare against.
    eh_frame_ptr = base + 4 + struct.unpack_from('<i', data, off + 4)[0]
    if not frame['address'] <= eh_frame_ptr < frame['address'] + frame['size']:
        raise ValueError('.eh_frame_hdr does not name the .eh_frame section')
    count = struct.unpack_from('<I', data, off + 8)[0]
    if 12 + count * 8 > header['size']:
        raise ValueError('Unwind table is truncated')
    executable = [s for s in secs if s['type'] != _SHT_NOBITS and s['flags'] & _SHF_ALLOC and s['flags'] & _SHF_EXECINSTR and s['size']]
    # Rows name their section, so two executable sections sharing a
    # name would make every such row ambiguous about which bytes it
    # measured, exactly as a duplicate .eh_frame would.
    exec_names = [s['name'] for s in executable]
    for name in exec_names:
        if exec_names.count(name) > 1:
            raise ValueError(f'Duplicate executable section: {name}')
    entries = []
    for i in range(count):
        start_delta, fde_delta = struct.unpack_from('<ii', data, off + 12 + i * 8)
        start, fde = base + start_delta, base + fde_delta
        matches = [s for s in executable if s['address'] <= start < s['address'] + s['size']]
        if len(matches) > 1:
            raise ValueError(f'Ambiguous executable section for unwind start: {start:#x}')
        section = matches[0] if matches else None
        if section is None:
            raise ValueError(f'Unwind start outside executable sections: {start:#x}')
        if not frame['address'] <= fde < frame['address'] + frame['size']:
            raise ValueError('FDE pointer outside .eh_frame')
        entries.append({'index': i, 'start': start, 'fde': fde, 'section': section['name']})
    starts = [e['start'] for e in entries]
    if starts != sorted(starts):
        raise ValueError('Unwind index is not ordered')
    if any(b <= a for a, b in zip(starts, starts[1:])):
        raise ValueError('Unwind index has duplicate starts')
    for row in entries:
        sec = next(s for s in executable if s['address'] <= row['start'] < s['address'] + s['size'])
        following = bisect.bisect_right(starts, row['start'])
        upper = sec['address'] + sec['size']
        if following < len(starts):
            upper = min(upper, starts[following])
        row['next_index_upper_bound'] = upper
    return secs, entries


def _path(value, what):
    if not isinstance(value, (str, os.PathLike)) or not os.fspath(value):
        raise ValueError(f'Invalid {what} path: {value!r}')
    return Path(value)


def _check_expected(expected_count, expected_artifact):
    # The retained count and artifact identity are exact values, never
    # bool/float spellings of them, and a malformed artifact record is
    # a ValueError here, not a bare KeyError traceback in main().
    if expected_count is not None and (type(expected_count) is not int
                                       or expected_count < 0):
        raise ValueError(f'Invalid expected unwind count: {expected_count!r}')
    if expected_artifact is None:
        return
    # Exact shapes only: a dict/str subclass can spell the validated
    # size/digest through get()/accessors while generate() compares the
    # stored artifact identity below. Plain shapes only.
    size = expected_artifact.get('size') if type(expected_artifact) is dict else None
    digest = expected_artifact.get('sha256') if type(expected_artifact) is dict else None
    if (type(size) is not int or size < 0 or type(digest) is not str
            or len(digest) != 64
            or any(ch not in '0123456789abcdef' for ch in digest)):
        raise ValueError('Invalid expected artifact identity')


def generate(binary, prefix, *, expected_count=None, expected_artifact=None):
    binary = _path(binary, 'binary')
    prefix = _path(prefix, 'output prefix')
    if not prefix.name:
        raise ValueError(f'Invalid output prefix path: {prefix}')
    _check_expected(expected_count, expected_artifact)
    # Append the suffixes instead of replacing one: with_suffix dropped
    # a dotted prefix's last component, so 'a.b' and 'a.c' wrote the
    # same a.tsv/a.json, and a prefix naming the binary overwrote it.
    tsv = prefix.with_name(prefix.name + '.tsv')
    summary_path = prefix.with_name(prefix.name + '.json')
    if binary.resolve() in (tsv.resolve(), summary_path.resolve()):
        raise ValueError('Unwind output would overwrite the binary')
    # resolve() compares spellings, not files: a hardlink alias of the
    # binary at the .tsv/.json name resolves to a different path yet is
    # the same inode, so writing the output overwrote the binary the
    # check above exists to protect. The two outputs hardlinked to each
    # other likewise let the summary overwrite the TSV. Compare
    # (st_dev, st_ino) for outputs that already exist.
    def _same_file(left, right):
        try:
            a, b = left.stat(), right.stat()
        except OSError:
            return False
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
    if _same_file(binary, tsv) or _same_file(binary, summary_path):
        raise ValueError('Unwind output would overwrite the binary')
    if _same_file(tsv, summary_path):
        raise ValueError('Unwind outputs alias each other')
    data = binary.read_bytes()
    if expected_artifact is not None and (len(data) != expected_artifact['size']
            or hashlib.sha256(data).hexdigest() != expected_artifact['sha256']):
        raise ValueError(f'Artifact size/SHA-256 mismatch: {binary}')
    secs, entries = unwind_index(data)
    if expected_count is not None and len(entries) != expected_count:
        raise ValueError('Parsed unwind count differs from retained inventory')
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with tsv.open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['index', 'start_va', 'fde_va', 'section', 'next_index_upper_bound_va'])
        for row in entries:
            writer.writerow([row['index'], hex(row['start']), hex(row['fde']), row['section'], hex(row['next_index_upper_bound'])])
    summary = {'binary_sha256': hashlib.sha256(data).hexdigest(), 'unwind_entries': len(entries),
               'unique_starts': len({e['start'] for e in entries}), 'executable_sections': [s for s in secs if s['flags'] & _SHF_EXECINSTR],
               'limitations': 'Unwind index entries are not a complete function census. The next-index upper bound is not a decoded FDE function extent. No component ownership or equivalence is established.'}
    _atomic_write_bytes(summary_path, (json.dumps(summary, indent=2) + '\n').encode())
    return summary


def target_for(release):
    """Map a release label to its artifact path, inventory path and unwind prefix."""
    if release == 'visor':
        return ('artifacts/visor/captured/hl-visor',
                'research/imported/hl-visor.inventory.json',
                'visor-unwind')
    # A release label is one canonical path component, never a
    # traversal or respelling that names a different artifact tree.
    if (type(release) is not str or not release.isascii()
            or not release.isdigit() or str(int(release)) != release):
        raise ValueError(f'Unknown release: {release!r}')
    return (f'artifacts/node/{release}/hl-node',
            f'research/imported/hl-node-{release}.inventory.json',
            f'node-{release}-unwind')


def expected_unwind_count(path):
    """Retained unwind count from one inventory, through the one reader.

    fde_count_eh_frame_hdr is optional in the writer's contract (an ELF
    without .eh_frame_hdr has none), so a valid inventory may lack it;
    the index gates cannot run without it and must say so as a
    ValueError, not leak a KeyError traceback. When present, the reader
    has already enforced an exact non-negative int -- never true, 1.0
    or a negative spelling of the count.
    """
    inventory = load_inventory(path)
    if 'fde_count_eh_frame_hdr' not in inventory:
        raise ValueError(f'Invalid inventory {path}: missing fde_count_eh_frame_hdr')
    return inventory['fde_count_eh_frame_hdr']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--release', choices=['115', 'visor'], required=True)
    p.add_argument('--output-dir', type=Path, default=ROOT / 'work/index')
    args = p.parse_args()
    from artifacts import check, manifest_item
    rel, inventory, prefix = target_for(args.release)
    item = manifest_item(ROOT, rel)
    check(ROOT / rel, item)
    expected = expected_unwind_count(ROOT / inventory)
    summary = generate(ROOT / rel, args.output_dir / prefix,
                       expected_count=expected, expected_artifact=item)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, struct.error) as error:
        print(f'elf_index: {error}', file=sys.stderr)
        raise SystemExit(1)
