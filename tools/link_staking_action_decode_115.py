#!/usr/bin/env python3
"""Bind the LinkStakingUser Action enum decoder arm in node #115."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_index import sections
from fde_extents import fde_extents

TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DECODER = (0x2bd6140, 0x2bd8476)
TABLE = 0x609c20
INDEX = 11
ARM = 0x2bd6d56
HELPER = 0x2046db0
ACTION_NAME = 0x616d3b
ACTION_NAME_BYTES = b'LinkStakingUserAction'
DESCRIPTOR = 0x6450ed8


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


def _relative_relocations(data, secs):
    """RELATIVE addends by slot from the unique .rela.dyn.

    A second .rela.dyn section must not be ignored by taking
    the first, and a second RELATIVE record for one slot
    with a different addend must not spell the descriptor
    name the first record bound (last-wins dict store).
    Identical duplicates resolve as before.
    """
    # ELF64 section rows from sections() are an exact list of exact
    # dicts with exact str names and qword offset/size fields over
    # exact bytes. Anything else (bool/int-subclass fields, a
    # negative offset struct would wrap from the end of the buffer,
    # a negative or out-of-file size, bytearray/subclass data)
    # cannot spell a native .rela.dyn span and must not be read.
    if type(data) is not bytes or type(secs) is not list or any(
            type(s) is not dict or type(s.get('name')) is not str
            for s in secs):
        raise ValueError('unsupported .rela.dyn')
    rela = [s for s in secs if s['name'] == '.rela.dyn']
    if len(rela) != 1:
        raise ValueError('unsupported .rela.dyn')
    rela = rela[0]
    offset, size = rela.get('offset'), rela.get('size')
    if (type(offset) is not int or type(size) is not int
            or not 0 <= offset < (1 << 64)
            or not 0 <= size < (1 << 64) or size % 24
            or offset + size > len(data)):
        raise ValueError('unsupported .rela.dyn')
    relocations = {}
    for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
        where, info, addend = struct.unpack_from('<QQq', data, off)
        if (info & 0xffffffff) == 8:
            addend &= (1 << 64) - 1
            if where in relocations and relocations[where] != addend:
                raise ValueError(
                    f'conflicting relative relocations for slot {where:#x}')
            relocations[where] = addend
    return relocations


def parse(binary):
    data = binary.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != DIGEST:
        raise ValueError(f'wrong node #115 digest: {digest}')
    _, fdes, _ = fde_extents(data)
    secs = sections(data)
    def fde(start):
        matches = [x for x in fdes if x['start'] == start]
        if len(matches) != 1:
            raise ValueError(f'expected one FDE at {start:#x}')
        return matches[0]
    def read(va, n):
        matches = [data[s['offset'] + va - s['address']:s['offset'] + va - s['address'] + n]
                   for s in secs if s['type'] != 8 and s['address'] <= va
                   and va + n <= s['address'] + s['size']]
        if len(matches) != 1:
            raise ValueError(f'unmapped or ambiguous VA {va:#x}+{n:#x}')
        return matches[0]
    # This decoder table is based at TABLE: each signed rel32 is added to TABLE,
    # as shown by the instruction sequence at DECODER+0xfb..+0x109.
    prologue = read(DECODER[0], 0x110)
    if bytes.fromhex('488d0dde39a3fd486304814801c8ffe0') not in prologue:
        raise ValueError('decoder table dispatch bytes changed')
    rel = struct.unpack('<i', read(TABLE + INDEX * 4, 4))[0]
    table_entry = read(TABLE + INDEX * 4, 4)
    target = TABLE + rel
    if target != ARM:
        raise ValueError(f'variant index {INDEX} routes to {target:#x}, expected {ARM:#x}')
    arm = read(ARM, 0x62)
    expected = bytes.fromhex(
        '488d15deffa3fd4c8d0574a18703488d7c24204889e6b91500000041b905000000'
        'e8340047ff488d4308807c245d020f849c1300000f104424200f104c24300f10'
        '5424400f105c24500f1158300f1150200f1148100f1100b891000000e9bb150000'
    )
    if arm != expected:
        raise ValueError('LinkStakingUser decoder arm bytes changed')
    if read(ACTION_NAME, len(ACTION_NAME_BYTES)) != ACTION_NAME_BYTES:
        raise ValueError('variant struct name changed')
    decoder_fde = fde(DECODER[0])
    if decoder_fde['end'] != DECODER[1]:
        raise ValueError(f'decoder FDE extent changed: {decoder_fde["end"]:#x}')
    arm_fdes = [x for x in fdes if x['start'] <= ARM < x['end']]
    if len(arm_fdes) != 1 or arm_fdes[0]['start'] != DECODER[0]:
        raise ValueError('dispatch arm is not uniquely contained by the Action decoder FDE')
    relocations = _relative_relocations(data, secs)
    descriptor_rows = []
    field_names = []
    for i in range(10):
        slot = DESCRIPTOR + 16 * i
        length = struct.unpack('<Q', read(slot + 8, 8))[0]
        if slot not in relocations:
            raise ValueError(f'missing relative relocation for descriptor slot {slot:#x}')
        raw_name = read(relocations[slot], length)
        try:
            name = raw_name.decode('ascii')
        except UnicodeDecodeError as exc:
            raise ValueError(f'non-ASCII descriptor bytes at {slot:#x}') from exc
        if not name or b'\0' in raw_name:
            raise ValueError(f'invalid descriptor bytes at {slot:#x}')
        consumed = i < 5
        descriptor_rows.append([i, hex(slot), hex(relocations[slot]), length,
                                name, str(consumed).lower()])
        if consumed:
            field_names.append(name)
    expected_fields = ['signatureChainId', 'hyperliquidChain', 'user',
                       'isFinalize', 'nonce']
    if field_names != expected_fields:
        raise ValueError(f'five-entry decoder field slice changed: {field_names!r}')
    return {
        'binary_sha256': digest,
        'decoder_fde': [hex(decoder_fde['start']), hex(decoder_fde['end'])],
        'dispatch_table_va': hex(TABLE), 'variant_index': INDEX,
        'table_entry_bytes_hex': table_entry.hex(),
        'table_entry_signed_rel32': rel,
        'dispatch_sequence_bytes_hex': bytes.fromhex('488d0dde39a3fd486304814801c8ffe0').hex(),
        'dispatch_arm_va': hex(target), 'payload_helper_va': hex(HELPER),
        'variant_name_va': hex(ACTION_NAME), 'variant_name': ACTION_NAME_BYTES.decode(),
        'variant_name_bytes_hex': ACTION_NAME_BYTES.hex(),
        'arm_bytes_hex': arm.hex(),
        'field_count_argument': 5, 'name_length_argument': 21,
        'field_names': field_names,
        'field_names_interpretation': 'The first five relocation-backed pointer/length pairs are treated as the count-5 string slice passed in r8/r9; their field semantics are unresolved.',
        'result_internal_tag': '0x91', 'copied_payload_bytes': 64,
        'status_test': 'byte [rsp+0x5d] == 2 branches to decoder block 0x2bd8127',
        'descriptor_va': hex(DESCRIPTOR), 'descriptor_relocation_pairs': len(descriptor_rows),
        'limits': 'Static decoder-arm evidence only. The field names and order are observed as helper arguments, but their payload semantics, runtime acceptance, signer verdict and transaction persistence are not established here.'
    }, descriptor_rows


def generate(binary, out):
    if not isinstance(binary, Path) or not str(binary):
        raise ValueError("generate requires an exact binary path")
    try:
        str(binary).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("generate requires an exact binary path")
    if not isinstance(out, Path) or not str(out):
        raise ValueError("generate requires an exact out path")
    try:
        str(out).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("generate requires an exact out path")
    summary, rows = parse(binary)
    out.mkdir(parents=True, exist_ok=True)
    (out/'summary.json').write_text(_exact_json_text(summary, indent=2) + '\n')
    with (out/'descriptor-relocations.tsv').open('w', newline='') as f:
        w = csv.writer(f, delimiter='\t', lineterminator='\n')
        w.writerow(['slot_index','slot_va','relative_addend_va','paired_length_qword','raw_name_ascii','inside_count_5_slice'])
        w.writerows(rows)
    return summary


def main(argv=None):
    if argv is not None and (type(argv) not in (list, tuple) or any(type(arg) is not str or not arg for arg in argv)):
        raise ValueError("main requires an exact argv list of strings")
    if argv is not None:
        try:
            for arg in argv:
                arg.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("main requires an exact argv list of strings")
    p = argparse.ArgumentParser()
    p.add_argument('--binary', type=Path, default=TARGET)
    p.add_argument('--out', type=Path, default=ROOT/'research/work-items/link-staking-action-decode-115')
    a = p.parse_args(argv)
    print(json.dumps(generate(a.binary, a.out), indent=2))

if __name__ == '__main__':
    main()
