#!/usr/bin/env python3
"""Inventory the 92-way action-wire variant dispatcher in node #115."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_index import sections

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, TABLE = 0x36c3180, 0x36c5348, 0x79b120
TAG_BASE, COUNT, DEFAULT = 0x86, 92, 0x14


def _exact_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    Evidence packets must not silently rewrite what the analysis
    produced: json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.  Only
    exact JSON values are accepted here; anything else is refused
    before any packet text is produced.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_json_value(item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact JSON "
        "form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced first.

    Well-formed packets render byte-for-byte as json.dumps rendered
    them; fabricated values are refused with ValueError instead of
    being written as invalid or lossy JSON.  A default= stringifier
    is dropped: after exact validation it could only mask a value
    that should have been refused.
    """
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_json_value(value), **kwargs)


def load(path):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != DIGEST:
        raise ValueError(f'wrong node #115 digest: {digest}')
    secs = sections(data)
    chunks = [(s['address'], data[s['offset']:s['offset'] + s['size']])
              for s in secs if s['type'] != 8 and s.get('flags', 2) & 2
              and s['name'] in ('.text', '.rodata')]

    def read(va, size):
        matches = [blob[va-base:va-base+size] for base, blob in chunks
                   if base <= va and va + size <= base + len(blob)]
        if len(matches) != 1:
            raise ValueError(f'unmapped/ambiguous bytes at {va:#x}+{size:#x}')
        return matches[0]

    rela = next((s for s in secs if s['name'] == '.rela.dyn'), None)
    if rela is None or rela['size'] % 24:
        raise ValueError('unsupported .rela.dyn')
    relocs = {}
    for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
        where, info, addend = struct.unpack_from('<QQq', data, off)
        if info & 0xffffffff == 8:
            relocs[where] = addend & ((1 << 64) - 1)
    return data, read, relocs


def check_arm_classes(rows):
    """Check the recorded 20/72/0 classes and distinct call slots and addends.

    Counting distinct GOT slots instead would miscount arms whenever two arms
    call through one slot, and lumping zero-byte and other prefixes together
    would credit an inventory whose other-prefix count is nonzero.
    """
    if type(rows) is not list or any(
            type(r) is not list or len(r) != 8 or type(r[0]) is not int
            or any(type(v) is not str for v in r[1:])
            or (r[3] == 'indirect-call' and (not r[6] or not r[7]))
            for r in rows):
        raise ValueError('check_arm_classes requires exact rows: a list of '
                         '[int, str, str, str, str, str, str, str] with '
                         'non-empty slot/target on indirect-call arms')
    # The inventory is the 92 table arms in order: row i is index i
    # with tag hex(TAG_BASE + i), a known arm class, and call
    # site/slot/target fields only on indirect-call arms. Before,
    # 92 rows all claiming index 0 with bogus tags -- or a
    # zero-byte arm carrying a GOT slot -- passed as the recorded
    # 20/72/0 inventory as long as the class counts matched.
    # Each arm target is likewise the canonical hex VA generate()
    # records for a table entry inside the dispatcher extent, all
    # 92 distinct, and the prefix column is the 12 target bytes as
    # 24 lowercase hex digits: before, duplicate/outside/
    # non-canonical targets and empty/non-hex prefixes also passed
    # as the recorded inventory.
    def _target_va(text):
        try:
            value = int(text, 16)
        except ValueError:
            return False
        return text == hex(value) and START <= value < END

    if len(rows) != COUNT or len({r[2] for r in rows}) != COUNT or any(
            r[0] != i or r[1] != hex(TAG_BASE + i)
            or not _target_va(r[2])
            or len(r[4]) != 24
            or any(c not in '0123456789abcdef' for c in r[4])
            or r[3] not in ('indirect-call', 'zero-byte-local-prefix',
                            'other-prefix')
            or (r[3] != 'indirect-call' and (r[5] or r[6] or r[7]))
            for i, r in enumerate(rows)):
        raise ValueError('check_arm_classes requires exact rows: the '
                         '92 arms in index/tag order with distinct '
                         'in-extent target VAs, 12-byte hex prefixes, '
                         'and call fields only on indirect-call arms')
    call_rows = [r for r in rows if r[3] == 'indirect-call']
    calls = len(call_rows)
    zero = sum(r[3] == 'zero-byte-local-prefix' for r in rows)
    other = sum(r[3] == 'other-prefix' for r in rows)
    if calls != 20 or zero != 72 or other != 0:
        raise ValueError(f'unexpected arm classes: {calls} calls / {zero} zero-byte / {other} other')
    slots = len({r[6] for r in call_rows})
    targets = len({r[7] for r in call_rows})
    if slots != calls or targets != calls:
        raise ValueError(f'unexpected distinct call counts: {slots} slots / {targets} targets')
    return calls, zero, other


def generate(path, out):
    data, read, relocs = load(path)
    prologue = read(START, 0x48)
    if bytes.fromhex('488b06482d86000000bf14000000480f43f8') not in prologue:
        raise ValueError('dispatch tag/index sequence changed')
    if bytes.fromhex('488d05637f0dfd48633cb84801c7ffe7') not in prologue:
        raise ValueError('dispatch table/jump sequence changed')
    rows = []
    targets = []
    for i in range(COUNT):
        rel = struct.unpack('<i', read(TABLE + 4*i, 4))[0]
        target = TABLE + rel
        if not START <= target < END:
            raise ValueError(f'table target {target:#x} escapes recorded FDE extent')
        targets.append(target)
        head = read(target, 64)
        call = None
        for pos in range(len(head)-6):
            if head[pos:pos+2] == b'\xff\x15':
                disp = struct.unpack_from('<i', head, pos+2)[0]
                slot = target + pos + 6 + disp
                if slot in relocs:
                    call = (target + pos, slot, relocs[slot])
                    break
        if call:
            site, slot, method = call
            kind = 'indirect-call'
            site_s, slot_s, method_s = map(hex, call)
        elif head.startswith(b'\xc6\x84\x24'):
            kind = 'zero-byte-local-prefix'
            site_s = slot_s = method_s = ''
        else:
            kind = 'other-prefix'
            site_s = slot_s = method_s = ''
        rows.append([i, hex(TAG_BASE+i), hex(target), kind,
                     read(target, 12).hex(), site_s, slot_s, method_s])
    if len(set(targets)) != COUNT:
        raise ValueError('dispatch table targets are not unique')
    call_arms, zero_arms, other_arms = check_arm_classes(rows)
    out.mkdir(parents=True, exist_ok=True)
    with (out/'arms.tsv').open('w', newline='') as f:
        w = csv.writer(f, delimiter='\t', lineterminator='\n')
        w.writerow(['index','tag_value','target_va','observed_arm_class','target_prefix_12_bytes_hex','call_site_va','got_slot_va','relative_relocation_addend_va'])
        w.writerows(rows)
    summary = {'binary_sha256': DIGEST, 'fde_extent_va': [hex(START), hex(END)],
               'table_va': hex(TABLE), 'tag_values': [hex(TAG_BASE), hex(TAG_BASE+COUNT-1)],
               'default_index_from_dispatch_bytes': hex(DEFAULT), 'entries': COUNT,
               'unique_targets': len(set(targets)), 'indirect_call_arms': call_arms,
               'zero_byte_local_prefix_arms': zero_arms,
               'other_prefix_arms': other_arms,
               'limitations': 'FDE is an unwind extent, not a proven function boundary. Tags are numeric table indices, not recovered source enum names. A relocation addend identifies a static slot target, not the target method semantics; no acceptance domain or runtime behavior is established.'}
    (out/'summary.json').write_text(_exact_json_text(summary, indent=2)+'\n')
    return summary


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--binary', type=Path, default=TARGET)
    p.add_argument('--out', type=Path, default=ROOT/'research/work-items/action-wire-variant-methods-115')
    a = p.parse_args()
    print(json.dumps(generate(a.binary, a.out), indent=2))

if __name__ == '__main__':
    main()
