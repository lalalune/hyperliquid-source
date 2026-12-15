#!/usr/bin/env python3
"""Bind the node #115 ExchangeMisc pmc update in begin_block A and the tce range check (stage 94).

Continues #6103 (ExchangeMisc readers). This tool binds:

1. begin_block A 0x54b66b0 copies a 12-byte date-time from [[rsp+0x2e8]+0x8]
   to rsp+0x1b8, then to rsp+0x430 (the pmc candidate);
2. pmc (box +0x39f0) is reset to the unset value 0xf6401a / 0 when box
   +0x4270 == 0 or box +0x710 == 0;
3. otherwise a loop stores a 20-byte cursor at box +0x42b1 and sets box
   +0x42b0 = 1; the cursor seen at entry is saved at rsp+0x310;
4. when pmc is set, pmc + 600.0 s is computed with the #5861 helpers
   (seconds 0x15ed960, time add 0x162a9a0, date add 0x16290d0) and the date-add
   result is not stored: eax is overwritten by the next instruction;
5. when +0x42b0 bit 0 is set and memcmp(box+0x42b1, saved cursor, 20) <= 0, the
   candidate date-time at rsp+0x430 is written to pmc;
6. tce handler 0x57c9f60: [arg+0x48] must be in 5..=10080 (else error tag
   0xd1 with the value); [arg+0x38] / 10000 must be below Locus cls length
   (box +0x7d0), indexing 0x510-byte elements at box +0x7c8.

The captured binary is not executed. Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import fixed, read_va, relative_relocations, rip_target

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-misc-deadlines-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

FIXED = {
    # candidate date-time from the begin_block argument
    0x54b8b86: '488b8424e8020000',      # mov rax, [rsp+0x2e8]
    0x54b8b8e: '488b4008',              # mov rax, [rax+0x8]
    0x54b8b92: '8b4808',                # mov ecx, [rax+0x8]
    0x54b8b9c: '488b08',                # mov rcx, [rax]
    0x54bfdd7: '8b8424c0010000',        # mov eax, [rsp+0x1c0]
    0x54bfdde: '89842438040000',        # mov [rsp+0x438], eax
    0x54bfded: '4889842430040000',      # mov [rsp+0x430], rax
    # reset gate
    0x54bfdf5: '4983bf7042000000',      # cmp qword [r15+0x4270], 0
    0x54bfdfd: '743d',                  # je reset
    0x54bfdff: '4983bf1007000000',      # cmp qword [r15+0x710], 0
    0x54bfe07: '7433',                  # je reset
    0x54bfe10: '4d8db7b1420000',        # lea r14, [r15+0x42b1]
    0x54bfe17: '4180bfb042000001',      # cmp byte [r15+0x42b0], 1
    0x54bfe31: '660f29842410030000',    # movapd [rsp+0x310], xmm0 (saved cursor)
    # reset
    0x54bfe3c: '41c787f839000000000000',  # mov dword [r15+0x39f8], 0
    0x54bfe47: '49c787f03900001a40f600',  # mov qword [r15+0x39f0], 0xf6401a
    # cursor store
    0x54c008f: 'c680b042000001',        # mov byte [rax+0x42b0], 1
    0x54c009d: '41894610',              # mov [r14+0x10], eax
    # pmc + 600 s
    0x54c018d: '8b99f0390000',          # mov ebx, [rcx+0x39f0]
    0x54c01a1: '81f21a40f600',          # xor edx, 0xf6401a (unset test)
    0x54c01ab: '0f84c3000000',          # je 0x54c0274 (unset -> skip)
    0x54c01d6: 'b900ca9a3b',            # mov ecx, 1000000000
    0x54c0274: '488b442418',            # mov rax, [rsp+0x18] (date-add result dropped)
    # conditional pmc store
    0x54c0279: 'f680b042000001',        # test byte [rax+0x42b0], 1
    0x54c028a: 'ba14000000',            # mov edx, 20
    0x54c028f: '4c89f7',                # mov rdi, r14
    0x54c0298: '85c0',                  # test eax, eax
    0x54c029a: '7f20',                  # jg skip (store when <= 0)
    0x54c02a1: '4805f0390000',          # add rax, 0x39f0
    0x54c02ae: '894808',                # mov [rax+0x8], ecx
    0x54c02b9: '488908',                # mov [rax], rcx
    # tce handler range check and index
    0x57c9f71: '80b9fd39000000',        # cmp byte [rcx+0x39fd], 0
    0x57c9f7a: '488b4648',              # mov rax, [rsi+0x48]
    0x57c9f7e: '4c8d809fd8ffff',        # lea r8, [rax-0x2761]
    0x57c9f85: '4981f8a4d8ffff',        # cmp r8, -0x275c
    0x57c9f8c: '7318',                  # jae ok
    0x57c9f8e: '66c707d100',            # mov word [rdi], 0xd1
    0x57c9f93: '48894708',              # mov [rdi+0x8], rax
    0x57c9fb0: '488b5e38',              # mov rbx, [rsi+0x38]
    0x57c9fb4: '48ba4b598638d6c56d34',  # movabs rdx, 0x346dc5d63886594b (/10000)
    0x57c9fc7: '49c1ec0b',              # shr r12, 11
    0x57c9fcb: '4c3ba1d0070000',        # cmp r12, [rcx+0x7d0]
    0x57c9ff9: '4c8bb9c8070000',        # mov r15, [rcx+0x7c8]
    0x57ca000: '4d69f410050000',        # imul r14, r12, 0x510
}
REFERENCES = (
    (0x54c01c6, b'\xf2\x0f\x10\x05', 8, 0x459568),   # 600.0
    (0x54c01ce, b'\xff\x15', 6, 0x64e0f70),
    (0x54c022b, b'\xff\x15', 6, 0x64e0f78),
    (0x54c026e, b'\xff\x15', 6, 0x64e0aa0),
    (0x54c0292, b'\xff\x15', 6, 0x64dfb50),           # memcmp GLOB_DAT
)
SLOTS = {0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0}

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
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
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
            if type(key) not in (str, int, bytes, tuple, float, bool):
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




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_tables():
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_path(TARGET, "target")

def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 128, -(1 << 128))
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def in_range(x):
    """Model of 0x57c9f7e..0x57c9f8c: accept when (x - 0x2761) mod 2^64 >= 2^64 - 0x275c."""
    _exact_int(x, "range value", 1 << 128, -(1 << 128))
    x = _exact(x, "range value")
    return ((x - 0x2761) % (1 << 64)) >= (1 << 64) - 0x275c


def bind(data, fdes):
    _exact_data(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'slot {slot:#x} changed')
    seconds = struct.unpack('<d', read_va(data, 0x459568, 8))[0]
    if seconds != 600.0:
        raise ValueError('600 s constant changed')
    if 0x346dc5d63886594b != -(-(1 << 75) // 10000):
        raise ValueError('divisor model changed')
    accepted = [x for x in range(0, 10100) if in_range(x)]
    if (accepted[0], accepted[-1], len(accepted)) != (5, 10080, 10076):
        raise ValueError('range model changed')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'pmc_begin_block_a': {
            'candidate': '[[rsp+0x2e8]+0x8] 12-byte date-time -> rsp+0x1b8 (0x54b8b86) -> rsp+0x430 (0x54bfded)',
            'reset': 'box +0x4270 == 0 or box +0x710 == 0 -> pmc = 0xf6401a / 0 (0x54bfe3c, 0x54bfe47)',
            'cursor': '20 bytes at box +0x42b1, flag box +0x42b0 = 1 (0x54c008f); entry value saved at rsp+0x310',
            'deadline': 'pmc set -> pmc + %.1f s via 0x15ed960 / 0x162a9a0 / 0x16290d0; date-add result '
                        'not stored (eax overwritten at 0x54c0274)' % seconds,
            'store': 'box +0x42b0 bit0 and memcmp(box+0x42b1, saved cursor, 20) <= 0 -> pmc = candidate '
                     '(0x54c02ae, 0x54c02b9)',
        },
        'tce_handler': {
            'fn': '0x57c9f60',
            'gate': 'box +0x39fd == 0 -> tag 0xdd',
            'range': '[arg+0x48] in %d..=%d else tag 0xd1 with the value at [out+0x8]'
                     % (accepted[0], accepted[-1]),
            'index': '[arg+0x38] / 10000 < box +0x7d0 (Locus cls length); element = box +0x7c8 + idx*0x510',
        },
        'gates_changed': False,
    }


def render(result):
    _exact_result(result)
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(result['tce_handler']['range'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
