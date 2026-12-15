#!/usr/bin/env python3
"""Static, digest-pinned RE-001 binding for one node #115 leaf (Python 3.10+)."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x55ff970, 0x55ff9d4
TEXT_START, TEXT_END, TEXT_OFFSET = 0x1419300, 0x63f0a00, 0x1418300
SIZE = 105896032

# Narrow instruction decoder: each opcode/operand form is independently checked.
# Relative branch destinations are calculated from signed encoded displacements.
FORMS = [
 ('8b4760','mov eax, dword [rdi+0x60]'), ('488b4f28','mov rcx, qword [rdi+0x28]'),
 ('3b87044e0000','cmp eax, dword [rdi+0x4e04]'), ('0f9cc0','setl al'),
 ('75..','jne'), ('8b4764','mov eax, dword [rdi+0x64]'),
 ('3b87084e0000','cmp eax, dword [rdi+0x4e08]'), ('0f92c0','setb al'),
 ('75..','jne'), ('8b4768','mov eax, dword [rdi+0x68]'),
 ('3b870c4e0000','cmp eax, dword [rdi+0x4e0c]'), ('73..','jae'), ('eb..','jmp'),
 ('84c0','test al, al'), ('75..','jne'), ('b002','mov al, 2'),
 ('483b8f984d0000','cmp rcx, qword [rdi+0x4d98]'), ('73..','jae'),
 ('488b4710','mov rax, qword [rdi+0x10]'), ('4889c2','mov rdx, rax'),
 ('4881ea78ecffff','sub rdx, sign-extended 0xffffec78'), ('72..','jb'),
 ('480588130000','add rax, 5000'), ('48c7c2ffffffff','mov rdx, -1'),
 ('480f43d0','cmovae rdx, rax'), ('4839d1','cmp rcx, rdx'),
 ('0f93c0','setae al'), ('c3','ret')]
BRANCHES = {0x55ff980:0x55ff99d, 0x55ff98e:0x55ff99d, 0x55ff999:0x55ff9a1,
            0x55ff99b:0x55ff9ac, 0x55ff99f:0x55ff9ac, 0x55ff9aa:0x55ff9d3,
            0x55ff9ba:0x55ff9cd}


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
    _exact_dict(BRANCHES, "branches")
    _exact_pinned(BRANCHES, "branches")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_list(FORMS, "forms")
    _exact_pinned(FORMS, "forms")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFFSET, "text offset", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

def need(value, msg):
    _exact_condition(value, msg)
    if not value:
        raise ValueError(msg)


def decode(body):
    _exact_image_data(body, "body")
    _exact_tables()
    rows, pos = [], 0
    for pattern, mnemonic in FORMS:
        tokens = [pattern[i:i+2] for i in range(0, len(pattern), 2)]
        part = body[pos:pos+len(tokens)]
        need(len(part) == len(tokens), 'truncated instruction')
        need(all(t == '..' or int(t,16) == b for t,b in zip(tokens,part)), 'unexpected instruction encoding')
        pc = START + pos
        row = {'address':hex(pc), 'bytes':part.hex(), 'operation':mnemonic}
        if '..' in tokens:
            dest = pc + len(part) + struct.unpack('b',part[-1:])[0]
            need(BRANCHES.get(pc) == dest, 'unexpected branch target')
            row['target'] = hex(dest)
        rows.append(row)
        pos += len(part)
    need(pos == len(body), 'unconsumed body bytes')
    need(set(int(r['address'],16) for r in rows) >= set(BRANCHES.values()), 'branch into instruction interior')
    return rows


def frame(data):
    _exact_image_data(data)
    _exact_tables()
    # .eh_frame_hdr uses data-relative sdata4 pairs; .eh_frame uses pcrel sdata4.
    hdr, end = 0xb9ea40, 0xca6ed4
    need(data[hdr:hdr+4] == bytes.fromhex('011b033b'), 'unwind encoding changed')
    n = struct.unpack_from('<I',data,hdr+8)[0]
    need(hdr+12+8*n <= end, 'bad unwind header size')
    lo, hi = 0, n
    while lo < hi:
        m = (lo+hi)//2
        a = hdr+struct.unpack_from('<i',data,hdr+12+8*m)[0]
        if a < START: lo = m+1
        else: hi = m
    need(0 < lo < n-1, 'missing selected FDE')
    entry = hdr+12+8*lo
    begin, delta = struct.unpack_from('<ii',data,entry)
    need(hdr+begin == START, 'shifted FDE start')
    prev = hdr+struct.unpack_from('<i',data,entry-8)[0]
    following = hdr+struct.unpack_from('<i',data,entry+8)[0]
    need(prev < START < following and following == 0x55ff9e0, 'index neighbors changed')
    fde = hdr+delta
    need(0xca6ed8 <= fde < 0x1418254, 'FDE outside frame section')
    length, cp, displacement, extent = struct.unpack_from('<IIiI',data,fde)
    need(length == 16 and fde+8+displacement == START and extent == END-START, 'FDE start or extent changed')
    need(data[fde+16] == 0, 'unexpected FDE augmentation')
    cie = fde+4-cp
    need(data[cie:cie+24] == bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'), 'unexpected CIE')
    return {'fde_va':hex(fde), 'fde_file_offset':hex(fde), 'fde_hex':data[fde:fde+length+4].hex(),
            'cie_va':hex(cie), 'cie_file_offset':hex(cie), 'cie_hex':data[cie:cie+24].hex(),
            'unwind_index_entry_offset':hex(entry), 'next_index_start':hex(following), 'lsda':None}


def caller_scan(data):
    _exact_image_data(data)
    _exact_tables()
    # Exhaustive byte-aligned candidate scan, including potential embedded opcodes.
    start = TEXT_OFFSET
    end = start + TEXT_END-TEXT_START
    result = []
    for opcode in (0xe8, 0xe9):
        p = data.find(bytes([opcode]),start,end-4)
        while p != -1:
            va = TEXT_START+p-start
            target = va+5+struct.unpack_from('<i',data,p+1)[0]
            if target == START:
                result.append({'site':hex(va), 'kind':'call' if opcode == 0xe8 else 'jmp',
                               'bytes':data[p:p+5].hex()})
            p = data.find(bytes([opcode]),p+1,end-4)
    return sorted(result,key=lambda x:int(x['site'],16))


def source_context(data):
    _exact_image_data(data)
    _exact_tables()
    # Confirm the selected call and source Location reference in the same indexed FDE.
    fde = 0x13278b0
    length, cie_delta, delta, size = struct.unpack_from('<IIiI',data,fde)
    need(length == 80 and fde+8+delta == 0x517b760 and size == 0x8dd,
         'caller FDE changed')
    site, location = 0x517bd8f, 0x64768a8
    lea = data[site-0x1000:site-0x1000+7]
    need(lea[:3] == bytes.fromhex('488d3d') and site+7+struct.unpack_from('<i',lea,3)[0] == location,
         'caller Location reference changed')
    relocation = data[0xa29d8:0xa29d8+24]
    need(struct.unpack('<QQq',relocation) == (location,8,0x437df7), 'Location relocation changed')
    need(data[0x437df7:0x437df7+19] == b'l1/src/perp_meta.rs', 'Location path changed')
    loc = data[0x64748a8:0x64748a8+24]
    need(struct.unpack('<QQII',loc) == (0,19,163,38), 'Location data changed')
    return {'caller_fde_start':'0x517b760', 'caller_fde_end':'0x517c03d',
            'caller_fde_offset':hex(fde), 'caller_fde_hex':data[fde:fde+length+4].hex(),
            'lea_site':hex(site), 'lea_bytes':lea.hex(), 'location_va':hex(location),
            'location_file_offset':'0x64748a8', 'location_hex':loc.hex(),
            'relocation_file_offset':'0xa29d8', 'relocation_hex':relocation.hex(),
            'path':'l1/src/perp_meta.rs', 'line':163, 'column':38, 'call_site':'0x517beb5'}


def derive(data):
    _exact_image_data(data)
    _exact_tables()
    fde = frame(data)
    off = TEXT_OFFSET+START-TEXT_START
    body = data[off:off+END-START]
    instructions = decode(body)
    padding = data[off+len(body):off+len(body)+12]
    need(padding == b'\xcc'*12, 'padding changed')
    callers = caller_scan(data)
    need(any(x['site'] == '0x517beb5' and x['kind'] == 'call' for x in callers), 'source-associated caller absent')
    return {'target_sha256':SHA, 'window':{'start':hex(START), 'end':hex(END), 'size':len(body),
            'file_offset':hex(off), 'sha256':hashlib.sha256(body).hexdigest(), 'padding_hex':padding.hex()},
            'frame':fde, 'caller_source_context':source_context(data), 'instructions':instructions, 'callees':[], 'direct_transfer_candidates':callers,
            'scan':{'start':hex(TEXT_START), 'end':hex(TEXT_END), 'opcodes':['e8','e9'],
                    'candidate_count':len(callers)}, 'instruction_count':len(instructions)}


def authenticate(data):
    _exact_image_data(data)
    _exact_tables()
    need(len(data)==SIZE and hashlib.sha256(data).hexdigest()==SHA, 'node #115 digest/size mismatch')


def analyze(path):
    _exact_path(path, "path")
    _exact_tables()
    with path.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        authenticate(data)
        return derive(data)


def model(a0,a1,a2,b0,b1,b2,current,other,base):
    """Raw inputs: 32-bit lexicographic limbs and three unsigned 64-bit words."""
    for limb in (a0, a1, a2, b0, b1, b2):
        _exact_int(limb, "limb", 1 << 128, -(1 << 128))
    for word in (current, other, base):
        _exact_int(word, "word", 1 << 128, -(1 << 128))
    _exact_tables()
    # Limbs are dword reads (mov/cmp eax, dword [rdi+...]) and the
    # three words are qword reads: bits above the native width never
    # participate, so a raw -1 word is u64 max and 2**32 is limb 0.
    limbs=[]
    for n in (a0,a1,a2,b0,b1,b2):
        need(type(n) is int,'limb is not an integer')
        limbs.append(n & 0xffffffff)
    a0,a1,a2,b0,b1,b2=limbs
    words=[]
    for n in (current,other,base):
        need(type(n) is int,'word is not an integer')
        words.append(n & (2**64-1))
    current,other,base=words
    signed = lambda n: n if n < 2**31 else n-2**32
    less = (signed(a0),a1,a2) < (signed(b0),b1,b2)
    if not less and current >= other:
        return 2
    return int(current >= min(2**64-1,base+5000))


def main():
    _exact_tables()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=TARGET)
    p.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    records=analyze(args.binary)
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/'records.json').write_text(json.dumps(records,indent=2)+'\n',encoding='utf-8')

if __name__ == '__main__':
    main()
