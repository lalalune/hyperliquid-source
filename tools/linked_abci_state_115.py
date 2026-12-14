#!/usr/bin/env python3
"""Bind the node #115 linked abci state step after the snapshot label (32nd stage).

Continues RE-008-freeze-snapshot-115 (#5970) and RE-008-fast-abci-engine-115
(#5925). After 0x5a08720 picks its snapshot label it calls 0x5485f80 at
0x5a0887e. This tool binds:

1. the label argument: r13b set selects `freeze` (0x93a687, 6 bytes), clear
   selects `periodic` (0x458f30, 8 bytes); the length is (r13b ^ 1) * 2 + 6;
2. in 0x5485f80: the label is stored at rsp+0x160/0x168, the height is
   [[rsi]+0x28], and the function calls in order
   - 0x38d8240 (slot 0x64e4f30) with the height: it formats `{}/data/{}`
     with `periodic_abci_state_statuses` and `{}/{}/{}`;
   - 0x5942870 with `abci_state` (10 bytes): it formats
     `{}/hyperliquid_data/{}` and `{}.{}` with `rmp` or `json`;
   - 0x4e45a30 with edx = 1; its 0x38-byte result is what 0x5485f80 returns;
   - 0x1505a50 (slot 0x64e09e0) with Location l1/src/abci/state.rs:201:9;
     a non-zero result panics with Result::unwrap at state.rs:201:32;
   - 0x38d7f20 (slot 0x64e4f38) with the periodic path and the abci_state
     path; it formats `utils_hard_link_and_replace/{}`; a returned boxed
     error is dropped through its vtable, not reported;
   - the WARN template 0x448ef9 through slot 0x64e0ae8, whose [desc: ]
     argument is the label, [periodic_fln: ] the 0x38d8240 path, [fln: ] the
     abci_state path and [height: ] the height.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import json
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import direct_calls, fixed, frame, read_va, relative_relocations, rip_target

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-linked-abci-state-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

STEP = 0x5a08720
LINKED = 0x5485f80
PERIODIC_PATH = 0x38d8240
DATA_PATH = 0x5942870
BLOCKING = 0x4e45a30
STATE_CALL = 0x1505a50
HARD_LINK = 0x38d7f20
LOGGER = 0x5c9b830

LABELS = {'freeze': 0x93a687, 'periodic': 0x458f30}
STRINGS = {
    0x929ae3: b'abci_state',
    0x929aed: b'%Y-%m-%dT%H:%M:%S%.3fZ',
    0x929b03: b'linked abci stateassertion failed: ',  # one 0x23-byte slice
    0x7a1586: b'periodic_abci_state_statuses',
    0x9382b9: b'rmp',
    0x459f60: b'json',
}
TEMPLATES = {
    0x448b77: b'\xc0\x06/data/\xc0\x00',
    0x440e47: b'\xc0\x01/\xc0\x01/\xc0\x00',
    0x44f615: b'\xc0\x12/hyperliquid_data/\xc0\x00',
    0x43d024: b'\xc0\x01.\xc0\x00',
    0x439e43: b'\x1cutils_hard_link_and_replace/\xc0\x00',
    0x448ef9: (b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\x0b @@ [desc: \xc0\x13] @ [periodic_fln: \xc0\n]'
               b' @ [fln: \xc0\r] @ [height: \xc0\x03]\n\n'),
}
STATE_RS = 0x443168
LOCATIONS = {0x64aa230: (201, 9), 0x64aa248: (201, 32)}
SLOTS = {0x64e4f30: PERIODIC_PATH, 0x64e09e0: STATE_CALL, 0x64e4f38: HARD_LINK, 0x64e0ae8: LOGGER,
         0x646ea00: 0x7a1586, 0x64aa220: 0x929ae3, 0x64aa230: STATE_RS, 0x64aa248: STATE_RS}

FIXED = {
    # caller 0x5a08720: label choice
    0x5a08853: '4489e8',                # mov eax, r13d
    0x5a08856: '3401',                  # xor al, 1
    0x5a08858: '0fb6c0',                # movzx eax, al
    0x5a0885b: '488d0c4506000000',      # lea rcx, [rax*2+6]            (len 6 or 8)
    0x5a08871: '4584ed',                # test r13b, r13b
    0x5a08874: '480f45d0',              # cmovne rdx, rax               (set -> freeze)
    0x5a08878: '4889e7',                # mov rdi, rsp                  (out)
    0x5a0887b: '4c89e6',                # mov rsi, r12
    # 0x5485f80: label, height
    0x5485f97: '4889942460010000',      # mov [rsp+0x160], rdx          (label ptr)
    0x5485f9f: '48898c2468010000',      # mov [rsp+0x168], rcx          (label len)
    0x5485fa7: '488b06',                # mov rax, [rsi]
    0x5485faa: '488b7028',              # mov rsi, [rax+0x28]           (height)
    0x5485fae: '4889b424e8000000',      # mov [rsp+0xe8], rsi
    0x5486046: 'ba01000000',            # mov edx, 1
    0x54860a6: '4885c0',                # test rax, rax
    0x54860a9: '0f857f020000',          # jne 0x548632e                 (unwrap panic)
    0x54860af: '488b7c2428',            # mov rdi, [rsp+0x28]           (periodic path ptr)
    0x54860b4: '488b742430',            # mov rsi, [rsp+0x30]           (len)
    0x54860b9: '488b9424d8000000',      # mov rdx, [rsp+0xd8]           (abci_state path ptr)
    0x54860c1: '488b8c24e0000000',      # mov rcx, [rsp+0xe0]
    0x54860cf: '4885c0',                # test rax, rax
    0x54860d2: '7408',                  # je 0x54860dc
    0x54860d4: '488b08',                # mov rcx, [rax]
    0x54860d7: '4889c7',                # mov rdi, rax
    0x54860da: 'ff11',                  # call [rcx]                    (drop boxed error)
    0x548612b: '48c784243801000016000000',  # len 0x16 of the time format
    0x548617b: '48c78424c800000023000000',  # len 0x23 of the 0x929b03 slice
    0x5486187: '488d842460010000',      # lea rax, [rsp+0x160]          (label)
    0x548618f: '48898424f0000000',      # mov [rsp+0xf0], rax           (desc arg)
    0x5486197: '4889ac24f8000000',      # mov [rsp+0xf8], rbp           (periodic_fln arg)
    0x548619f: '48899c2400010000',      # mov [rsp+0x100], rbx          (fln arg)
    0x54861a7: '488d8424e8000000',      # lea rax, [rsp+0xe8]           (height)
    0x54861af: '4889842408010000',      # mov [rsp+0x108], rax          (height arg)
    0x548634d: 'be2b000000',            # mov esi, 0x2b                 (unwrap message len)
    # return: the 0x38-byte result of 0x4e45a30
    0x548629b: '488b0424',
    0x548629f: '498907',
    0x54862a7: '49894708',
    0x54862b3: '410f114710',
    0x54862bd: '49894720',
    0x54862c9: '410f114728',
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x5a08863, b'\x48\x8d\x05', 7, LABELS['freeze']),
    (0x5a0886a, b'\x48\x8d\x15', 7, LABELS['periodic']),
    (0x5a0887e, b'\xe8', 5, LINKED),
    (0x5485fbb, b'\xff\x15', 6, 0x64e4f30),
    (0x5485fee, b'\x48\x8d\x35', 7, 0x64aa220),
    (0x5486000, b'\xe8', 5, DATA_PATH),
    (0x548604b, b'\xe8', 5, BLOCKING),
    (0x5486091, b'\x48\x8d\x15', 7, 0x64aa230),
    (0x54860a0, b'\xff\x15', 6, 0x64e09e0),
    (0x54860c9, b'\xff\x15', 6, 0x64e4f38),
    (0x548611c, b'\x48\x8d\x05', 7, 0x929aed),
    (0x548616c, b'\x48\x8d\x05', 7, 0x929b03),
    (0x5486267, b'\x48\x8d\x3d', 7, 0x448ef9),
    (0x5486273, b'\xff\x15', 6, 0x64e0ae8),
    (0x5486341, b'\x4c\x8d\x05', 7, 0x64aa248),
    (0x38d82c0, b'\x48\x8d\x05', 7, 0x646ea00),
    (0x38d82d8, b'\x48\x8d\x35', 7, 0x448b77),
    (0x38d8328, b'\x48\x8d\x35', 7, 0x440e47),
    (0x38d7fc7, b'\x48\x8d\x35', 7, 0x439e43),
    (0x59428b4, b'\x48\x8d\x15', 7, 0x9382b9),
    (0x59428bb, b'\x48\x8d\x0d', 7, 0x459f60),
    (0x594293f, b'\x48\x8d\x35', 7, 0x43d024),
    (0x5942979, b'\x48\x8d\x35', 7, 0x44f615),
)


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
    _exact_int(BLOCKING, "blocking", 1 << 64, -(1 << 63))
    _exact_int(DATA_PATH, "data path", 1 << 64, -(1 << 63))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(HARD_LINK, "hard link", 1 << 64, -(1 << 63))
    _exact_dict(LABELS, "labels")
    _exact_pinned(LABELS, "labels")
    _exact_int(LINKED, "linked", 1 << 64, -(1 << 63))
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_int(LOGGER, "logger", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_int(PERIODIC_PATH, "periodic path", 1 << 64, -(1 << 63))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_int(STATE_CALL, "state call", 1 << 64, -(1 << 63))
    _exact_int(STATE_RS, "state rs", 1 << 64, -(1 << 63))
    _exact_int(STEP, "step", 1 << 64, -(1 << 63))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_dict(TEMPLATES, "templates")
    _exact_pinned(TEMPLATES, "templates")


def location(data, va):
    """Rust core::panic::Location: (&'static str file, line u32, col u32); file pointer by relocation."""
    _exact_data(data)
    _exact_int(va, "address")
    _exact_tables()
    raw = read_va(data, va, 24)
    length = int.from_bytes(raw[8:16], 'little')
    line = int.from_bytes(raw[16:20], 'little')
    col = int.from_bytes(raw[20:24], 'little')
    return length, line, col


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
            raise ValueError(f'relocation at {slot:#x} changed')
    for va, text in {**STRINGS, **TEMPLATES}.items():
        if read_va(data, va, len(text)) != text:
            raise ValueError(f'string at {va:#x} changed')
    for name, va in LABELS.items():
        if read_va(data, va, len(name)) != name.encode():
            raise ValueError(f'label {name} changed')
    if read_va(data, STATE_RS, 20) != b'l1/src/abci/state.rs':
        raise ValueError('state.rs path changed')
    for va, (line, col) in LOCATIONS.items():
        if location(data, va) != (20, line, col):
            raise ValueError(f'Location {va:#x} changed')
    # &str lengths stored beside the two relocated string pointers
    if int.from_bytes(read_va(data, 0x64aa228, 8), 'little') != 10:
        raise ValueError('abci_state length changed')
    if int.from_bytes(read_va(data, 0x646ea08, 8), 'little') != 28:
        raise ValueError('periodic_abci_state_statuses length changed')
    for va, fn in ((0x5a0887e, STEP), (0x5486000, LINKED), (0x38d82d8, PERIODIC_PATH),
                   (0x38d7fc7, HARD_LINK), (0x5942979, DATA_PATH)):
        if frame(fdes, va) != fn:
            raise ValueError(f'{va:#x} left its function')
    callers = direct_calls(data, LINKED)

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'label_choice': {
            'site': hex(0x5a0887e),
            'freeze': '%s (6 bytes) when r13b != 0' % hex(LABELS['freeze']),
            'periodic': '%s (8 bytes) when r13b == 0' % hex(LABELS['periodic']),
            'length': 'rcx = (r13b ^ 1) * 2 + 6',
        },
        'linked_state_fn': {
            'fn': hex(LINKED),
            'direct_callers': [hex(v) for v in callers],
            'args': 'rdi = 0x38-byte result, rsi = holder whose [0] is the box, (rdx, rcx) = label',
            'height': '[[rsi]+0x28] at 0x5485faa, kept at rsp+0xe8',
            'calls_in_order': [
                '%s slot 0x64e4f30 (height): {}/data/{} with periodic_abci_state_statuses, then {}/{}/{}'
                % hex(PERIODIC_PATH),
                '%s (abci_state): {}/hyperliquid_data/{} and {}.{} with rmp or json' % hex(DATA_PATH),
                '%s (edx = 1): its 0x38-byte result is returned at 0x548629b..0x54862cd' % hex(BLOCKING),
                '%s slot 0x64e09e0, Location state.rs:201:9; non-zero -> Result::unwrap panic state.rs:201:32'
                % hex(STATE_CALL),
                '%s slot 0x64e4f38 (periodic path, abci_state path): utils_hard_link_and_replace/{}; '
                'a returned boxed error is dropped via its vtable at 0x54860da' % hex(HARD_LINK),
                '%s slot 0x64e0ae8 with WARN template 0x448ef9' % hex(LOGGER),
            ],
            'warn_args': {
                'desc': 'label (rsp+0x160)',
                'periodic_fln': 'rsp+0x20, the 0x38d8240 path',
                'fln': 'rsp+0xd0, the abci_state path',
                'height': 'rsp+0xe8',
                'time_format': '0x929aed %Y-%m-%dT%H:%M:%S%.3fZ (0x16 bytes)',
                'slice_0x929b03': '0x23 bytes: "linked abci state" then "assertion failed: "',
            },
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
    print('linked callers=%s' % result['linked_state_fn']['direct_callers'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
