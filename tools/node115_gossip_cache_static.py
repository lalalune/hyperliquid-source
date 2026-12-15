"""Digest-specific static cache update/storage-family observations for node115.
No captured process, CPU interpreter, networking, or helper execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import decimal_scaled_u64 as elf
from elf_index import sections
from fde_extents import eh_frame_records
import capstone

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-014-gossip-cache-update-115'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BODIES = {
    'update': (0x5a5d5a0, 0x5a5d950, '6c875979df1c9d8fa13ebe3038048e85d1a9014b6fb6ed3f84b6ede69c0f296c'),
    'clear': (0x4dc0950, 0x4dc0ac0, 'b8cf0bf4058c9f335a752cab9cbab8b5ea811451d4c27610a089e7fc0b9dbb83'),
    'insert': (0x4ddb720, 0x4ddbc4f, 'f052f6887c37e0672b50555f8604d10a3f099b76ce82dc593292fe3accd1a0f9'),
    'pop': (0x4de4340, 0x4de4551, '064ffd707b844e22b2977d28fdb3b75d8bbfb7516b15806e407727e9627b0ae9'),
}
ANCHORS = [
    ('shared-pointer', 0x5a5d5c1, '488b6f30'),
    ('lock', 0x5a5d5d2, 'f00fb04d10'),
    ('tree-tag-plus-one', 0x5a5d5dd, '49b80100000000000080'),
    ('tree-key-last', 0x5a5d6ee, '4805b0000000'),
    ('ring-last-sum', 0x5a5d703, '4801d1'),
    ('ring-last-minus-one', 0x5a5d706, '48ffc9'),
    ('ring-capacity-compare', 0x5a5d70b, '4839c1'),
    ('ring-single-wrap', 0x5a5d70e, '480f43d0'),
    ('ring-row-three-words', 0x5a5d715, '488d0449'),
    ('ring-row-times-eight', 0x5a5d719, '48c1e003'),
    ('fallback', 0x5a5d725, '4983c438'),
    ('incoming-tag', 0x5a5d738, '498b4728'),
    ('incoming-second-shape', 0x5a5d751, '498d97b8000000'),
    ('incoming-shape-select', 0x5a5d75f, '490f44d5'),
    ('comparison-field', 0x5a5d767, '48394a30'),
    ('comparison-keep', 0x5a5d76b, '7418'),
    ('clear-call', 0x5a5d772, 'e8d93136ff'),
    ('derived-key-field', 0x5a5d797, '488b4210'),
    ('derived-key-increment', 0x5a5d79b, '48ffc0'),
    ('derived-key-saturation', 0x5a5d7a5, '480f45f0'),
    ('insert-call', 0x5a5d7b4, 'e867df37ff'),
    ('initial-limit', 0x5a5d7f0, '48817d60f1490200'),
    ('initial-unsigned-branch', 0x5a5d7f8, '727c'),
    ('repeat-limit', 0x5a5d820, '48817d60f0490200'),
    ('repeat-unsigned-branch', 0x5a5d828, '764c'),
    ('pop-call', 0x5a5d830, 'e80b6b38ff'),
    ('clear-capacity', 0x4dc0a41, '48c70300000000'),
    ('clear-empty-pointer', 0x4dc0a48, '48c7430808000000'),
    ('clear-head-length', 0x4dc0a53, '0f114310'),
    ('insert-tree-conversion-cutoff', 0x4ddb767, '4883f820'),
    ('insert-ring-conversion-cutoff', 0x4ddb8a1, '4883fe40'),
    ('pop-tree-conversion-cutoff', 0x4de4385, '4883f820'),
    ('pop-head', 0x4de441a, '49894e10'),
    ('pop-length', 0x4de4421, '49894618'),
    ('source-location-reference', 0x5a5d8a8, '488d3d21aca500'),
]
LOCATION = 0x64b84d0
LOCATION_PATH = 0x44af16
UPDATE_SLOT = 0x64e76f0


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



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition



def _exact_tables():
    _exact_list(ANCHORS, "anchors")
    _exact_pinned(ANCHORS, "anchors")
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_int(LOCATION, "location", 1 << 64, -(1 << 63))
    _exact_int(LOCATION_PATH, "location path", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_path(TARGET, "target")
    _exact_int(UPDATE_SLOT, "update slot", 1 << 64, -(1 << 63))

def need(ok, message):
    _exact_condition(ok, message)
    if not ok:
        raise ValueError(message)


def sha(data):
    _exact_image_data(data)
    _exact_tables()
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    _exact_dict(value, "value")
    _exact_value(value, "value")
    _exact_tables()
    return json.dumps(value, sort_keys=True, indent=2) + '\n'


def core(data, identity=True, body_hashes=True, _layout=None):
    _exact_image_data(data)
    _exact_tables()
    _exact_bool(identity, "identity")
    _exact_bool(body_hashes, "body hashes")
    if _layout is not None:
        _exact_tuple(_layout, "layout", 2)
        if not (callable(getattr(_layout[0], "file_offset", None)) and
                callable(getattr(_layout[0], "fde_of", None))):
            raise ValueError("layout image must be an exact image object")
        _exact_list(_layout[1], "fdes")
        for row in _layout[1]:
            _exact_dict(row, "fdes row")
            _exact_value(row, "fdes row")
    if identity:
        need(len(data) == 105896032 and sha(data) == SHA, 'target identity')
    if _layout is None:
        image = elf.Image(data)
        _, fdes = eh_frame_records(data, sections(data))
    else:
        image, fdes = _layout
    bodies = []
    for role, (lo, hi, digest) in BODIES.items():
        matches = [row for row in fdes if row['start'] == lo]
        need(len(matches) == 1 and matches[0]['end'] == hi and image.fde_of(lo) == (lo, hi), 'FDE ' + role)
        raw = data[image.file_offset(lo):image.file_offset(hi)]
        if body_hashes:
            need(sha(raw) == digest, 'body ' + role)
        bodies.append({'role': role, 'start': hex(lo), 'end': hex(hi), 'bytes': hi-lo,
                       'file_offset': hex(image.file_offset(lo)), 'sha256': sha(raw), 'fde': matches[0]})
    anchors = []
    for label, va, raw in ANCHORS:
        actual = data[image.file_offset(va):image.file_offset(va)+len(bytes.fromhex(raw))]
        need(actual.hex() == raw, 'instruction obligation: ' + label)
        anchors.append({'label': label, 'va': hex(va), 'raw_hex': raw})
    raw, length, line, column = struct.unpack_from('<QQII', data, image.file_offset(LOCATION))
    need(raw == 0 and image.slots.get(LOCATION) == LOCATION_PATH, 'Location relocation')
    need((length, line, column) == (22, 245, 43), 'Location coordinates')
    need(data[image.file_offset(LOCATION_PATH):image.file_offset(LOCATION_PATH)+22] == b'node/src/gossip_rpc.rs', 'source path')
    need(image.slots.get(UPDATE_SLOT) == 0x5a5d5a0, 'update slot')
    return image, {'target_sha256': SHA, 'bodies': bodies, 'anchors': anchors,
                   'location': {'va': hex(LOCATION), 'relative_addend': hex(LOCATION_PATH), 'raw_pointer': raw,
                                'path': 'node/src/gossip_rpc.rs', 'length': length, 'line': line, 'column': column},
                   'update_slot': hex(UPDATE_SLOT)}


def observe(data):
    _exact_image_data(data)
    _exact_tables()
    image, result = core(data)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); cs.detail = True
    exports = {}; all_rows = []
    for body in result['bodies']:
        lo, hi = int(body['start'],16), int(body['end'],16)
        rows = list(cs.disasm(data[image.file_offset(lo):image.file_offset(hi)], lo))
        need(sum(row.size for row in rows) == hi-lo and rows[-1].address+rows[-1].size == hi, 'complete Capstone extent')
        command = ['objdump', '-d', '-Mintel', '--insn-width=16', f'--start-address={lo}', f'--stop-address={hi}', str(TARGET.relative_to(ROOT))]
        text = subprocess.check_output(command, cwd=ROOT, text=True)
        gnu = []
        for line in text.splitlines():
            match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)', line)
            if match:
                gnu.append((int(match[1],16), bytes.fromhex(match[2])))
        need(gnu == [(row.address, bytes(row.bytes)) for row in rows], 'GNU/Capstone boundary mismatch')
        exports[body['role']+'.objdump.txt'] = text
        body['instructions'] = len(rows); body['gnu_command'] = command; body['calls'] = []
        for ins in rows:
            row = {'va': hex(ins.address), 'raw_hex': ins.bytes.hex(), 'mnemonic': ins.mnemonic, 'operands': ins.op_str}
            all_rows.append(row)
            if ins.mnemonic == 'call' or ins.mnemonic == 'jmp':
                raw = bytes(ins.bytes)
                if raw[0] in (0xe8,0xe9):
                    row = {'site': hex(ins.address), 'kind': ins.mnemonic, 'direct_target': hex(ins.address+ins.size+struct.unpack_from('<i',raw,1)[0])}
                elif raw[:2] in (b'\xff\x15',b'\xff\x25'):
                    slot=ins.address+ins.size+struct.unpack_from('<i',raw,2)[0]
                    row = {'site': hex(ins.address), 'kind': ins.mnemonic, 'slot': hex(slot), 'relative_target': hex(image.slots[slot]) if slot in image.slots else None}
                else:
                    if ins.mnemonic != 'call': continue
                    row = {'site': hex(ins.address), 'kind': 'register call', 'operand': ins.op_str}
                body['calls'].append(row)
    # Whole-text FF15 candidate census for this one relocation slot; not register calls.
    text = data[image.text_off:image.text_off+image.text_size]; at=text.find(b'\xff\x15'); callers=[]
    while at >= 0:
        va=image.text_va+at
        if at+6 <= len(text) and va+6+struct.unpack_from('<i',text,at+2)[0] == UPDATE_SLOT:
            lo,hi=image.fde_of(va); decoded=list(cs.disasm(data[image.file_offset(lo):image.file_offset(hi)],lo))
            boundary=next((x for x in decoded if x.address==va),None)
            callers.append({'site':hex(va),'owner_start':hex(lo),'owner_end':hex(hi),
                            'instruction_start':boundary is not None and bytes(boundary.bytes)==text[at:at+6]})
        at=text.find(b'\xff\x15',at+1)
    result.update(primary_bytes=sum(x['bytes'] for x in result['bodies']),
                  primary_instructions=sum(x['instructions'] for x in result['bodies']),
                  callers=callers, captured_process_executed=False, helper_execution=False,
                  tools={'capstone':capstone.__version__, 'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]})
    exports['instructions.json'] = encoded(all_rows)
    return result,exports


def controls(data):
    _exact_image_data(data)
    _exact_tables()
    image, baseline = core(data)
    _, fdes = eh_frame_records(data, sections(data))
    mutations = [(image.file_offset(va)+len(bytes.fromhex(raw))-1,label) for label,va,raw in ANCHORS]
    mutations += [(image.file_offset(LOCATION)+8, 'Location length'), (image.file_offset(LOCATION)+16, 'Location line')]
    out=[]
    for offset,label in mutations:
        # These edits cannot affect section/FDE/relocation layout. Reuse only
        # already authenticated metadata, keeping the byte obligations live.
        need(image.text_off <= offset < image.text_off+image.text_size or
             offset in (image.file_offset(LOCATION)+8, image.file_offset(LOCATION)+16),
             'layout-changing mutation requires fresh parse')
        changed=bytearray(data); changed[offset]^=1
        try: core(bytes(changed), identity=False, body_hashes=False, _layout=(image,fdes))
        except ValueError as error: out.append({'obligation':label,'file_offset':hex(offset),'rejection':str(error)})
        else: raise ValueError('corruption escaped: '+label)
    # A layout corruption always reparses both independent FDE views.
    fde = baseline['bodies'][0]['fde']['fde']
    offset = image.file_offset(fde)+12
    changed=bytearray(data); changed[offset]^=1
    try: core(bytes(changed), identity=False, body_hashes=False)
    except ValueError as error: out.append({'obligation':'FDE extent','file_offset':hex(offset),'rejection':str(error)})
    else: raise ValueError('FDE corruption escaped')
    _, rel_offset, rel_size = image.sections['.rela.dyn']
    for slot, label in ((LOCATION, 'Location relocation'), (UPDATE_SLOT, 'update relocation')):
        entries = [at for at in range(rel_offset,rel_offset+rel_size,24)
                   if struct.unpack_from('<Q',data,at)[0] == slot]
        need(len(entries)==1, 'unique relocation control row')
        offset=entries[0]+16; changed=bytearray(data); changed[offset]^=1
        try: core(bytes(changed),identity=False,body_hashes=False)
        except ValueError as error:out.append({'obligation':label,'file_offset':hex(offset),'rejection':str(error)})
        else:raise ValueError('relocation corruption escaped')
    return {'target_and_body_hash_checks_bypassed':True,'layout_reuse':'only unchanged-layout instruction/Location coordinate edits; FDE edit freshly parsed','rejected':out,'survived':[]}


def main():
    _exact_tables()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--controls',action='store_true')
    args=parser.parse_args();data=TARGET.read_bytes();record,exports=observe(data)
    exports['records.json']=encoded(record)
    if args.controls:exports['controls.json']=encoded(controls(data))
    for name,text in exports.items():
        path=PACKET/name
        if args.write:path.write_text(text)
        else:need(path.read_text()==text,'regeneration differs: '+name)
    print(json.dumps({'bodies':len(record['bodies']),'bytes':record['primary_bytes'],'instructions':record['primary_instructions'],'callers':record['callers']}))


if __name__=='__main__':main()
