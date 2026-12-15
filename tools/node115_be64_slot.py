#!/usr/bin/env python3
"""Reproduce a bounded, static node #115 instruction and caller record."""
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
START, END = 0x29962e0, 0x299632f
TEXT_START, TEXT_END = 0x1419300, 0x63f0a00
FDE, CIE = 0xd73c58, 0xca6ed8
# Complete fixed-form decoder: each accepted byte sequence has exactly the
# instruction and operands shown. Unsupported encodings fail, rather than
# being guessed. The conditional displacement is independently checked.
FORMS = [
 ('488b4730', 'mov rax, qword [rdi+0x30]'),
 ('483dff030000', 'cmp rax, 0x3ff'),
 ('7740', 'ja 0x299632c'),
 ('488b8f18010000', 'mov rcx, qword [rdi+0x118]'),
 ('488d5001', 'lea rdx, [rax+1]'),
 ('488b7728', 'mov rsi, qword [rdi+0x28]'),
 ('48895730', 'mov qword [rdi+0x30], rdx'),
 ('488b11', 'mov rdx, qword [rcx]'),
 ('480fca', 'bswap rdx'),
 ('48c1e005', 'shl rax, 5'),
 ('48891406', 'mov qword [rsi+rax], rdx'),
 ('0f57c0', 'xorps xmm0, xmm0'),
 ('0f11440608', 'movups [rsi+rax+8], xmm0'),
 ('48c744061800000000', 'mov qword [rsi+rax+0x18], 0'),
 ('4883c108', 'add rcx, 8'),
 ('48898f18010000', 'mov qword [rdi+0x118], rcx'),
 ('31c0', 'xor eax, eax'),
 ('c3', 'ret'),
 ('b02d', 'mov al, 0x2d'),
 ('c3', 'ret'),
]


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


def _exact_blob(value, label):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)



def _exact_tables():
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_list(FORMS, "forms")
    _exact_pinned(FORMS, "forms")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

def decode(body, start=START):
    _exact_blob(body, "body")
    _exact_int(start, "start")
    _exact_tables()
    rows, pos = [], 0
    for encoded, meaning in FORMS:
        pattern = bytes.fromhex(encoded)
        actual = body[pos:pos + len(pattern)]
        if actual != pattern:
            raise ValueError('unsupported or changed instruction at offset %#x' % pos)
        rows.append({'va': start + pos, 'bytes': actual.hex(), 'instruction': meaning})
        if pattern[0] == 0x77:
            displacement = struct.unpack('b', pattern[1:])[0]
            if start + pos + 2 + displacement != start + len(body) - 3:
                raise ValueError('branch target changed')
        pos += len(pattern)
    if pos != len(body):
        raise ValueError('unconsumed function bytes')
    return rows


def check_fde(raw, start=START, end=END):
    _exact_blob(raw, "raw")
    _exact_int(start, "start")
    _exact_int(end, "end")
    _exact_tables()
    if len(raw) != 20:
        raise ValueError('truncated FDE')
    length, delta, relative, size = struct.unpack_from('<IIiI', raw)
    if (length, FDE + 4 - delta, FDE + 8 + relative, size, raw[16:]) != (16, CIE, start, end-start, b'\0'*4):
        raise ValueError('FDE or CIE binding changed')


def model(count, source, cursor=0):
    """Normal result with valid, non-overlapping memory; u64 pointer arithmetic."""
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_blob(source, "source")
    _exact_int(cursor, "cursor", 1 << 128, -(1 << 128))
    _exact_tables()
    if type(count) is not int or type(cursor) is not int:
        raise ValueError('u64 inputs required')
    count &= (1 << 64) - 1  # count and cursor are qword reads
    cursor &= (1 << 64) - 1
    if count > 1023:
        return {'al': 45, 'rax': (count & ~255) | 45, 'count': count, 'cursor': cursor, 'slot': None}
    if len(source) != 8:
        raise ValueError('success requires exactly eight source bytes')
    return {'al': 0, 'rax': 0, 'count': count+1, 'cursor': (cursor+8) % (1 << 64),
            'slot': (int.from_bytes(source, 'big').to_bytes(8, 'little') + bytes(24)).hex()}


def scan(data, text):
    _exact_blob(data, "data")
    _exact_dict(text, "text")
    _exact_int(text.get("offset"), "text offset")
    _exact_int(text.get("size"), "text size")
    _exact_value(text, "text")
    _exact_tables()
    # Byte-wise rel32 census: candidates can be embedded in other instructions.
    found = []
    lo, hi = text['offset'], text['offset'] + text['size']
    for opcode in (0xe8, 0xe9):
        p = lo
        while True:
            p = data.find(bytes([opcode]), p, hi-4)
            if p < 0:
                break
            va = TEXT_START + p-lo
            target = va+5+struct.unpack_from('<i', data, p+1)[0]
            if target == START:
                found.append({'va': va, 'opcode': hex(opcode), 'target': target})
            p += 1
    return sorted(found, key=lambda x: x['va'])


def collect(data):
    _exact_blob(data, "data")
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 digest mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    if (text['address'], text['size'], text['offset']) != (TEXT_START, TEXT_END-TEXT_START, TEXT_START-0x1000):
        raise ValueError('unexpected text mapping')
    cies, fdes = eh_frame_records(data, secs)
    exact = [x for x in fdes if x['start'] == START]
    expected = {'fde': FDE, 'cie': CIE, 'start': START, 'end': END, 'lsda': None}
    if exact != [expected]:
        raise ValueError('missing or ambiguous FDE')
    check_fde(data[FDE:FDE+20])
    cie = cies[CIE]
    if (cie['augmentation'], cie['fde_encoding'], cie['lsda_encoding']) != ('zR', 0x1b, None):
        raise ValueError('CIE changed')
    off = text['offset'] + START - TEXT_START
    body = data[off:off+END-START]
    instructions = decode(body)
    following = sorted(x['start'] for x in fdes if x['start'] >= END)
    next_start = following[0]
    padding = data[off+len(body):off+len(body)+next_start-END]
    if next_start != END+1 or padding != b'\xcc':
        raise ValueError('unexpected padding')
    callers = scan(data, text)
    return {'target_sha256': SHA, 'source_revision': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
            'window': {'start': START, 'end': END, 'size': len(body), 'file_offset': off,
                       'sha256': hashlib.sha256(body).hexdigest(), 'bytes': body.hex(),
                       'fde': expected, 'fde_bytes': data[FDE:FDE+20].hex(), 'cie': cie,
                       'cie_bytes': data[CIE:CIE+24].hex(), 'next_fde_start': next_start, 'padding': padding.hex()},
            'instructions': instructions, 'callees': [], 'direct_rel32_candidates': callers,
            'census': {'text_start': TEXT_START, 'text_end': TEXT_END,
                       'method': 'every byte e8/e9 with signed little-endian rel32 wholly inside .text',
                       'count': len(callers)}, 'normalization_masks': []}


def render(r):
    _exact_dict(r, "record")
    for key in r:
        _exact_str(key, "record key")
    _exact_tables()
    w = r['window']; lines = '\n'.join('- `0x%x` `%s` %s' % (i['va'], i['bytes'], i['instruction']) for i in r['instructions'])
    return f'''# RE-001: eight-byte big-endian value into a 32-byte slot

- Component: RE-001 function map; ownership and original name unknown.
- Target: Linux x86-64 node #115 SHA-256 `{SHA}`.
- Source revision: `{r['source_revision']}`; reference revision: none.
- Bounded question: what does the complete function at `0x{START:x}` do with its input cursor and slot array?

For valid, non-overlapping input/object/destination memory, when the unsigned
qword at `rdi+0x30` is at most 1023, the function increments it, reads eight
bytes from the pointer at `rdi+0x118`, interprets those bytes as a big-endian
u64, stores that number in little-endian form at the start of the 32-byte slot
indexed by the original count, clears the slot's remaining 24 bytes, advances
the input pointer by eight modulo 2^64, and returns zero in RAX. Otherwise it
leaves memory untouched and sets AL to 45; the upper 56 bits of RAX retain the
original count. No source-length or destination-capacity check is performed here.

## Observations and extent

ELF virtual range `0x{START:x}..0x{END:x}`, {w['size']} bytes, file offset
`0x{w['file_offset']:x}`, SHA-256 `{w['sha256']}`. The `.eh_frame` FDE at
`0x{FDE:x}` references CIE `0x{CIE:x}` (`zR`, no LSDA), and describes exactly
this range. The following byte is `cc`, before the next FDE at
`0x{w['next_fde_start']:x}`. FDE bounds alone do not prove function bounds;
the decoded entry, internal branch, and both returns support this local extent.
The body has {len(r['instructions'])} instructions, {len(r['callees'])} callees and no indirect transfers.
Raw bytes, FDE and CIE records are in `records.json`; no normalization masks are used.

## Complete instruction walk

{lines}

The unsigned `ja` skips all writes. On the success route the count store
precedes the source load, and the cursor store follows all slot stores. These
ordering details matter if memory aliases or faults: the rule above assumes
valid non-overlapping memory and makes no atomicity claim. `bswap` reverses the
loaded bytes on little-endian x86-64; it does not establish a protocol type.

## Callers and scope

A byte-wise scan of the entire `.text` range `0x{TEXT_START:x}..0x{TEXT_END:x}`
for `e8` and `e9` followed by signed rel32 found {r['census']['count']} candidates
targeting this entry. This is not a complete caller census: indirect calls,
relocations, and code outside `.text` are not resolved; byte candidates, if any,
may start within another instruction. No caller identity or first-party ownership
is claimed. No callee behavior is bound because the body calls none.

## Novelty check

Before selection, the combined hex and decimal search produced no matches (ripgrep exit 1):

```sh
rg -i '29962e0|43606752' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
```

## Reproduction and controls

From the repository root, with Python 3.10+ and the authenticated artifact:

```sh
python3 tools/node115_be64_slot.py --out research/work-items/RE-001-node115-be64-slot/
python3 -m unittest tests.test_node115_be64_slot -v
python3 research/work-items/RE-001-node115-be64-slot/verify.py
```

The stdlib-only producer hashes the input before parsing; it decodes only the
listed exact instruction forms and rejects any other encoding. It regenerates
this README, `records.json` and the manifest. The focused tests exercise count
boundaries, byte order, pointer wrap, altered instructions/branch, FDE shift,
wrong digest, truncation and README count consistency. Static analysis only; no
captured executable or network is used. Tool observation was complete within
the stated window and scan range. Analysis environment: Linux x86-64, Python
3.13.5; no native disassembler is needed for regeneration.

## Inference, non-claims and next step

The big-endian value and slot are raw layout observations, not recovered Rust
types, application meaning, source identity, or wire format. Runtime pointer
validity, faults, aliasing, indirect callers and source bounds remain unknown.
There is no reconstructed Rust implementation, build, raw or normalized binary
comparison, relocation closure, whole-node equivalence, or component gate claim.
Before this packet the address had no binding in the checked research and PR
lists; after it the local normal-return rule is byte-backed. Next, locate an
indirect reference or containing dispatch table to establish the caller and the
meaning and bounds of the eight input bytes.
'''


def produce(out, target=TARGET):
    _exact_path(out, "output")
    _exact_path(target, "target")
    _exact_tables()
    with open(target, 'rb') as f:
        if not f.seek(0, 2):
            raise ValueError('empty input')
        f.seek(0)
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            record = collect(data)
    out.mkdir(parents=True, exist_ok=True)
    (out/'records.json').write_text(json.dumps(record, indent=2)+'\n')
    (out/'README.md').write_text(render(record))
    files = ['README.md', 'records.json', 'verify.py']
    if not (out/'verify.py').is_file():
        raise ValueError('verify.py must exist in output directory')
    (out/'MANIFEST.sha256').write_text(''.join(hashlib.sha256((out/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in files))
    return record


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--target', type=Path, default=TARGET)
    args = p.parse_args()
    produce(args.out, args.target)
