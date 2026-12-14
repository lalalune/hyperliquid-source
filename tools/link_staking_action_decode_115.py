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


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    if type(value) not in (Path, type(Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value



def _exact_tables():
    _exact_int(ACTION_NAME, "action name", 1 << 64, -(1 << 63))
    _exact_bytes(ACTION_NAME_BYTES, "action name bytes")
    _exact_int(ARM, "arm", 1 << 64, -(1 << 63))
    _exact_tuple(DECODER, "decoder")
    _exact_pinned(DECODER, "decoder")
    _exact_int(DESCRIPTOR, "descriptor", 1 << 64, -(1 << 63))
    _exact_str(DIGEST, "digest")
    _exact_int(HELPER, "helper", 1 << 64, -(1 << 63))
    _exact_int(INDEX, "index", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_int(TABLE, "table", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")


def parse(binary):
    _exact_path(binary, "binary")
    _exact_tables()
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
    rela = next((s for s in secs if s['name'] == '.rela.dyn'), None)
    if rela is None or rela['size'] % 24:
        raise ValueError('unsupported .rela.dyn')
    relocations = {}
    for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
        where, info, addend = struct.unpack_from('<QQq', data, off)
        if (info & 0xffffffff) == 8:
            relocations[where] = addend & ((1 << 64) - 1)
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
    _exact_path(binary, "binary")
    _exact_path(out, "output")
    _exact_tables()
    summary, rows = parse(binary)
    out.mkdir(parents=True, exist_ok=True)
    (out/'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    with (out/'descriptor-relocations.tsv').open('w', newline='') as f:
        w = csv.writer(f, delimiter='\t', lineterminator='\n')
        w.writerow(['slot_index','slot_va','relative_addend_va','paired_length_qword','raw_name_ascii','inside_count_5_slice'])
        w.writerows(rows)
    return summary


def main():
    _exact_tables()
    p = argparse.ArgumentParser()
    p.add_argument('--binary', type=Path, default=TARGET)
    p.add_argument('--out', type=Path, default=ROOT/'research/work-items/link-staking-action-decode-115')
    a = p.parse_args()
    print(json.dumps(generate(a.binary, a.out), indent=2))

if __name__ == '__main__':
    main()
