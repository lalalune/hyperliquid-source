#!/usr/bin/env python3
"""Bind the #115 four-limb subtraction leaf by static ELF inspection."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x564c830
END = 0x564c861
FDE = {'fde': 0xf8b80c, 'cie': 0xca6ed8, 'start': START, 'end': END, 'lsda': None}
CALLS = (0x5600943, 0x56009a7, 0x56009ea, 0x56017b3, 0x5601817, 0x560185a)
# Exact opcode and ModR/M forms, in entry-to-return order. No operand bytes are masked.
OPS = (
 ('488b02', 'mov rax, [rdx]'), ('482906', 'sub [rsi], rax'),
 ('488b4208', 'mov rax, [rdx+8]'), ('48194608', 'sbb [rsi+8], rax'),
 ('488b4210', 'mov rax, [rdx+16]'), ('48194610', 'sbb [rsi+16], rax'),
 ('488b4218', 'mov rax, [rdx+24]'), ('48194618', 'sbb [rsi+24], rax'),
 ('0f1006', 'movups xmm0, [rsi]'), ('0f1107', 'movups [rdi], xmm0'),
 ('0f104610', 'movups xmm0, [rsi+16]'), ('0f114710', 'movups [rdi+16], xmm0'),
 ('0f924720', 'setb byte [rdi+32]'), ('c3', 'ret'),
)
VERIFY = '''#!/usr/bin/env python3
"""Verify the packet whitelist, hashes and independent regeneration."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NAMES = ("README.md", "records.json", "verify.py")
if {p.name for p in HERE.iterdir()} != set(NAMES) | {"MANIFEST.sha256"}:
    raise SystemExit("Unexpected packet contents")
manifest = "".join(hashlib.sha256((HERE / n).read_bytes()).hexdigest() + "  " + n + "\\n" for n in NAMES)
if (HERE / "MANIFEST.sha256").read_text() != manifest:
    raise SystemExit("Manifest mismatch")
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run([sys.executable, str(ROOT / "tools/node115_limb_subtract.py"), "--out", tmp], check=True)
    for name in (*NAMES, "MANIFEST.sha256"):
        if (HERE / name).read_bytes() != (Path(tmp) / name).read_bytes():
            raise SystemExit("Regenerated packet mismatch: " + name)
print("Packet whitelist, hashes and regeneration verified")
'''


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
    _exact_tuple(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_dict(FDE, "fde")
    _exact_pinned(FDE, "fde")
    _exact_tuple(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_str(VERIFY, "verify")

def decode_body(body):
    """Strictly decode only the exact observed x86 forms; reject every other encoding."""
    _exact_image_data(body, "body")
    _exact_tables()
    pos = 0
    rows = []
    for encoding, mnemonic in OPS:
        raw = bytes.fromhex(encoding)
        if body[pos:pos + len(raw)] != raw:
            raise ValueError('Unexpected instruction at offset %#x' % pos)
        rows.append({'va': START + pos, 'bytes': encoding, 'instruction': mnemonic})
        pos += len(raw)
    if pos != len(body):
        raise ValueError('Unexpected body length')
    return rows


def check_fde(rows):
    _exact_list(rows, "rows")
    for row in rows:
        _exact_dict(row, "fde row")
        _exact_value(row, "fde row")
    _exact_tables()
    matches = [r for r in rows if r['start'] == START or r['fde'] == FDE['fde']]
    if matches != [FDE]:
        raise ValueError('Function FDE changed or is ambiguous')


def decode_call(raw, address, target=START):
    _exact_image_data(raw, "raw")
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    if len(raw) != 5 or raw[0] != 0xe8:
        raise ValueError('Not a direct call rel32')
    dest = address + 5 + struct.unpack_from('<i', raw, 1)[0]
    if dest != target:
        raise ValueError('Call target changed')
    return dest


def scan_calls(data, text, target=START):
    """Exhaustive byte-offset scan, including overlapping potential instructions."""
    _exact_image_data(data)
    _exact_dict(text, "section")
    _exact_value(text, "section")
    for _k in ("address", "offset", "size"):
        _exact_int(text.get(_k), "section " + _k, 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    first, limit = text['offset'], text['offset'] + text['size']
    hits = []
    for opcode in (0xe8, 0xe9):
        pos = first
        while True:
            pos = data.find(bytes([opcode]), pos, limit - 4)
            if pos < 0:
                break
            va = text['address'] + pos - first
            dest = va + 5 + struct.unpack_from('<i', data, pos + 1)[0]
            if dest == target:
                hits.append({'va': va, 'opcode': '%02x' % opcode, 'bytes': data[pos:pos + 5].hex()})
            pos += 1
    return sorted(hits, key=lambda h: h['va'])


def model(a, b):
    """Value-level model for disjoint valid operands, little-endian u64 limbs."""
    _exact_list(a, "a")
    _exact_list(b, "b")
    if any(type(x) is not int for x in (*a, *b)):
        raise ValueError('Expected four unsigned 64-bit limbs per operand')
    _exact_tables()
    if len(a) != 4 or len(b) != 4 or any(
            isinstance(x, bool) or not isinstance(x, int) for x in (*a, *b)):
        raise ValueError('Expected four unsigned 64-bit limbs per operand')
    # Each limb is a qword.
    a = [x & ((1 << 64) - 1) for x in a]
    b = [x & ((1 << 64) - 1) for x in b]
    out, borrow = [], 0
    for x, y in zip(a, b):
        value = x - y - borrow
        out.append(value % (1 << 64))
        borrow = int(value < 0)
    return out, borrow



def source_locations(data, secs, text):
    """Bind caller RIP-relative LEAs to RELATIVE-relocated Rust Locations."""
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_dict(text, "section")
    _exact_value(text, "section")
    for _k in ("address", "offset", "size"):
        _exact_int(text.get(_k), "section " + _k, 1 << 128, -(1 << 128))
    _exact_tables()
    rela = next(s for s in secs if s['name'] == '.rela.dyn')
    wanted = {0x64aa398: ('l1/src/qtys/mod.rs', 835, 1),
              0x6487478: ('l1/src/qtys/impl_wei.rs', 6, 1)}
    refs = {0x56004c4: 0x64aa398, 0x5600a84: 0x6487478, 0x5600aab: 0x6487478}

    def offset(va, length):
        matches = [s for s in secs if s['type'] != 8 and s['address'] <= va and va + length <= s['address'] + s['size']]
        if len(matches) != 1:
            raise ValueError('Location VA has ambiguous file mapping')
        return matches[0]['offset'] + va - matches[0]['address']

    relocations = {}
    for i in range(rela['offset'], rela['offset'] + rela['size'], 24):
        place, info, addend = struct.unpack_from('<QQq', data, i)
        if place in wanted:
            if place in relocations or info != 8:
                raise ValueError('Location relocation changed')
            relocations[place] = (i, addend)
    if set(relocations) != set(wanted):
        raise ValueError('Missing location relocation')
    records = []
    for va, (path, line, col) in wanted.items():
        loc_off = offset(va, 24)
        pointer, size, observed_line, observed_col = struct.unpack_from('<QQII', data, loc_off)
        reloc_off, string_va = relocations[va]
        if pointer != 0 or (size, observed_line, observed_col) != (len(path), line, col):
            raise ValueError('Location metadata changed')
        if data[offset(string_va, size):offset(string_va, size) + size] != path.encode():
            raise ValueError('Location path changed')
        records.append({'va': va, 'file_offset': loc_off, 'bytes': data[loc_off:loc_off + 24].hex(),
                        'path': path, 'line': line, 'column': col,
                        'relocation_file_offset': reloc_off, 'relocation_type': 'R_X86_64_RELATIVE',
                        'path_va': string_va, 'references': []})
    for va, location in refs.items():
        off = text['offset'] + va - text['address']
        raw = data[off:off + 7]
        if raw[:3] != bytes.fromhex('488d35') or va + 7 + struct.unpack_from('<i', raw, 3)[0] != location:
            raise ValueError('Caller location reference changed')
        next(r for r in records if r['va'] == location)['references'].append({'va': va, 'bytes': raw.hex()})
    return records


def extract(data):
    _exact_image_data(data)
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Node #115 digest mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    if (text['address'], text['offset'], text['size']) != (0x1419300, 0x1418300, 0x4fd7700):
        raise ValueError('Unexpected .text mapping')
    cies, fdes = eh_frame_records(data, secs)
    check_fde(fdes)
    cie = cies[FDE['cie']]
    if cie['augmentation'] != 'zR' or cie['fde_encoding'] != 0x1b:
        raise ValueError('Unexpected CIE encoding')
    offset = text['offset'] + START - text['address']
    body = data[offset:offset + END - START]
    instructions = decode_body(body)
    if data[offset + len(body):offset + len(body) + 15] != b'\xcc' * 15:
        raise ValueError('Padding changed')
    next_rows = [x for x in fdes if x['start'] == END + 15]
    if len(next_rows) != 1:
        raise ValueError('Next FDE changed')
    calls = scan_calls(data, text)
    if tuple(x['va'] for x in calls) != CALLS or any(x['opcode'] != 'e8' for x in calls):
        raise ValueError('Direct branch census changed')
    for call in calls:
        addr = call['va']; off = text['offset'] + addr - text['address']
        decode_call(data[off:off + 5], addr)
        # These exact instruction forms frame each call: stack addresses in the
        # three argument registers, then a byte test of the returned borrow.
        before = data[off - 21:off]
        after = data[off + 5:off + 10]
        if not (before[:5] == bytes.fromhex('488d7c2420') and
                before[5:9] == bytes.fromhex('488db424') and
                before[13:17] == bytes.fromhex('488d9424') and
                after == bytes.fromhex('807c244000')):
            raise ValueError('Caller instruction context changed')
        call['context_bytes'] = (before + data[off:off + 5] + after).hex()
        containing = [f for f in fdes if f['start'] <= addr < f['end']]
        if len(containing) != 1:
            raise ValueError('Caller extent ambiguous')
        call['containing_fde'] = containing[0]
    return {'target_sha256': SHA, 'coordinate_system': 'ELF virtual address',
            'window': {'start': START, 'end': END, 'size': len(body),
                       'file_offset': offset, 'body_sha256': hashlib.sha256(body).hexdigest(),
                       'fde': FDE, 'cie': cie, 'padding_hex': 'cc' * 15,
                       'next_fde_start': END + 15},
            'instructions': instructions, 'callees': [], 'direct_branch_candidates': calls,
            'caller_locations': source_locations(data, secs, text),
            'scan': {'start': text['address'], 'end': text['address'] + text['size'],
                     'opcodes': ['e8', 'e9'], 'method': 'each byte offset; signed rel32'},
            'rule': 'four little-endian 64-bit limbs: difference modulo 2^256 and unsigned borrow'}


def readme(r):
    _exact_dict(r, "record")
    _exact_value(r, "record")
    _exact_tables()
    w = r['window']; calls = r['direct_branch_candidates']; ins = r['instructions']
    walk = '\n'.join('`%#x` | `%s` | `%s`' % (x['va'], x['bytes'], x['instruction']) for x in ins)
    sites = ', '.join('`%#x`' % c['va'] for c in calls)
    return f'''# RE-001: four-limb unsigned subtraction with borrow

- Component: RE-001 function mapping; arithmetic context unassigned.
- Target: Linux x86-64 node #115, SHA-256 `{SHA}`.
- Reference revision: `8fd8db680ec4bfef40996e5616bce3d5156d0b86`; no source used or recovered. Claim: static observation and value-level inference.
- Bounded question: what does the leaf at `0x564c830` compute on valid, disjoint input/output regions?

**Answer.** Treat the four little-endian qwords at RSI and RDX as unsigned 256-bit integers A and B. The leaf updates the four qwords at RSI to `(A - B) mod 2^256`, copies those 32 bytes to RDI, and stores at RDI+32 the byte 1 exactly when A < B, otherwise 0. The four subtract instructions propagate the carry flag as a borrow. The intervening moves, including the SIMD copies, do not alter flags, so SETB captures the final borrow. This describes machine behavior on normal return under the memory preconditions below; it does not establish a native type or business meaning.

## Evidence and scope

All addresses are original ELF virtual addresses; `.text` file offset is VA minus `0x1000`. The body is `0x{w['start']:x}..0x{w['end']:x}`, {w['size']} bytes, file offset `0x{w['file_offset']:x}`, SHA-256 `{w['body_sha256']}`. FDE at `.eh_frame` VA and file offset `0x{w['fde']['fde']:x}` references CIE `0x{w['fde']['cie']:x}` (`zR`, pcrel-sdata4); it has no LSDA. The end is followed by {len(bytes.fromhex(w['padding_hex']))} `cc` bytes until the next FDE entry `0x{w['next_fde_start']:x}`. The unwind extent, entry-to-return walk and post-body padding support this particular boundary; FDEs alone do not establish all functions.

Complete instruction walk, {len(ins)} instructions; bytes and operand widths are unmasked:

VA | bytes | decoded instruction
--- | --- | ---
{walk}

The body has {len(r['callees'])} direct or indirect calls or tail calls, and thus no callee identity or extent to resolve. A full `.text` byte-by-byte scan for E8/E9 signed rel32 transfers to the entry found {len(calls)} candidates: {sites}. Each is an E8 call framed by decoded stack-address argument setup and a post-call test of byte `[rsp+0x40]`, corresponding to output+32. The containing FDE records and complete context bytes are retained in `records.json`. The scan includes overlapping byte positions; these local instruction contexts support these sites, but do not prove a global instruction-boundary census. It cannot detect indirect calls, data pointers, or branches to the interior.

The first enclosing caller FDE also contains RIP-relative LEAs at `0x56004c4`, `0x5600a84` and `0x5600aab`. Their resolved location objects, ELF `R_X86_64_RELATIVE` addends, path bytes and line/column values associate this caller with `l1/src/qtys/mod.rs:835:1` and `l1/src/qtys/impl_wei.rs:6:1`; raw records and reference bytes are in `records.json`. This is a caller-context association, not proof that the leaf itself originated in those files or that its values are a particular quantity type.

**Assumptions and limits.** The 32-byte A, 32-byte B and 33-byte result regions are valid and pairwise disjoint; other aliasing cases are not claimed. Reads and writes can fault and no execution has been performed. The result is a static theorem, not a recovered Rust implementation, source ownership, original function name, ABI beyond observed registers, or protocol meaning. Source comparison, source build, normalization, whole-ELF equivalence, caller semantics and component acceptance gates remain unmeasured. No normalizations or comparison masks are used. Next: resolve the two caller FDEs and trace the provenance and use of these values before assigning a domain meaning.

## Reproduction and controls

From the repository root, Python 3.10+ (stdlib) with the authenticated materialized target. Observed locally on Linux x86-64 with Python 3.13.5; initial focused inspection also used GNU objdump 2.44 as below. The generator and verifier do not invoke objdump:

```sh
objdump -d -Mintel --start-address=0x564c830 --stop-address=0x564c870 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x55ffc90 --stop-address=0x5600af9 artifacts/node/115/hl-node
python3 tools/node115_limb_subtract.py --out research/work-items/RE-001-node115-limb-subtract/
python3 -m unittest tests.test_node115_limb_subtract -v
python3 research/work-items/RE-001-node115-limb-subtract/verify.py
make verify
make catalogue-check
```

The generator checks the full target digest before parsing, uses the repository's stdlib ELF/FDE parsers and strict instruction-form decoder, and scans all `.text` offsets. The focused tests exercise instruction, FDE, direct-target and digest corruption, arithmetic boundaries and packet reproducibility. No target or visor execution, network or external state is used. No independent implementation or build comparison is claimed. New code is MIT.

Novelty check before selection: the following searches returned no matches (exit status 1) in `research/` or the three local PR title lists:

```sh
rg -in '564c830' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
rg -n '90490928' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
```
'''


def generate(out, target=TARGET):
    _exact_path_or_text(out, "out")
    _exact_path_or_text(target, "target")
    _exact_tables()
    with Path(target).open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = extract(data)
    payload = {'README.md': readme(record), 'records.json': json.dumps(record, indent=2) + '\n', 'verify.py': VERIFY}
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    for name, value in payload.items():
        (out / name).write_text(value, encoding='utf-8')
    (out / 'MANIFEST.sha256').write_text(''.join(hashlib.sha256(value.encode()).hexdigest() + '  ' + name + '\n' for name, value in payload.items()), encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    generate(args.out)
