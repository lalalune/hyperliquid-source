#!/usr/bin/env python3
"""Verify the node #115 lu.rs f64-to-scaled-integer conversion packet.

Static only: the node binary is never executed. The checker pins the target
digest, the conversion and caller bodies, the two 4-entry dispatch tables,
the Location records (resolved through RELATIVE relocation addends), the
FDE records, the 4-member skeleton-family site pattern and call counts, and
the observed absence of direct references to the two contextual callers.
"""
import hashlib
import json
import struct
from pathlib import Path

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-lu-f64-scaling'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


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
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_path(TARGET, "target")

def _va_to_offset(data, secs, va):
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    for sec in secs:
        if sec['type'] != 8 and sec['address'] <= va < sec['address'] + sec['size']:
            return sec['offset'] + va - sec['address']
    raise ValueError(f'No file mapping for VA {va:#x}')


def _rela_relative(data, secs):
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_tables()
    rela = [s for s in secs if s['name'] == '.rela.dyn']
    if len(rela) != 1:
        raise ValueError('Expected exactly one .rela.dyn section')
    sec = rela[0]
    out = {}
    for i in range(sec['size'] // 24):
        off, info, add = struct.unpack_from('<QQq', data, sec['offset'] + i * 24)
        if info & 0xFFFFFFFF == 8:
            out[off] = add
    return out


def _read_cstr(data, secs, va, limit=400):
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(limit, "limit", 1 << 128, -(1 << 128))
    off = _va_to_offset(data, secs, va)
    end = data.find(b'\x00', off, off + limit)
    if end < 0:
        raise ValueError(f'Unterminated string at {va:#x}')
    return data[off:end].decode('utf-8')


def _location_at(data, secs, rel, slot):
    """Resolve a .data.rel.ro Location slot via its RELATIVE addend."""
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_rel(rel)
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    addend = rel.get(slot)
    if addend is None:
        return None
    try:
        string = _read_cstr(data, secs, addend)
        off = _va_to_offset(data, secs, slot)
    except (ValueError, UnicodeDecodeError):
        return None
    length, packed = struct.unpack_from('<QQ', data, off + 8)
    return (string, length, packed & 0xFFFFFFFF, packed >> 32)


def _lea_targets(data, secs, start, end):
    """Resolve RIP-relative lea sites inside [start, end) to target VAs.

    Byte-pattern scan for 48 8d with modrm mod=00 rm=101; a site only counts
    when its displacement lands on a VA inside the binary. Misaligned
    candidates that do not resolve to a recorded Location record are ignored
    by the callers of this helper.
    """
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    text_off = _va_to_offset(data, secs, start)
    body = data[text_off:text_off + (end - start)]
    targets = []
    i = 0
    while True:
        j = body.find(b'\x48\x8d', i)
        if j < 0 or j + 7 > len(body):
            break
        modrm = body[j + 2]
        if (modrm >> 6) == 0 and (modrm & 0x07) == 0x05:
            disp = struct.unpack_from('<i', body, j + 3)[0]
            targets.append(start + j + 7 + disp)
        i = j + 2
    return targets


def _e8_counts(data, secs, wanted):
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_targets(wanted)
    text = [s for s in secs if s['name'] == '.text']
    if len(text) != 1:
        raise ValueError('Expected exactly one .text section')
    sec = text[0]
    body = data[sec['offset']:sec['offset'] + sec['size']]
    counts = {va: 0 for va in wanted}
    i = 0
    while True:
        j = body.find(b'\xe8', i)
        if j < 0 or j + 5 > len(body):
            break
        disp = struct.unpack_from('<i', body, j + 1)[0]
        tgt = sec['address'] + j + 5 + disp
        if tgt in counts:
            counts[tgt] += 1
        i = j + 1
    return counts


def verify(data=None):
    if data is not None:
        _exact_image_data(data)
    _exact_tables()
    data = TARGET.read_bytes() if data is None else data
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Node #115 digest mismatch')
    record = json.loads((PACKET / 'records.json').read_text())
    if record['target_sha256'] != SHA:
        raise ValueError('Record target changed')
    if record['target_size'] != len(data):
        raise ValueError('Record target size changed')
    secs = sections(data)
    _, fdes = eh_frame_records(data, secs)
    by_start = {f['start']: f for f in fdes}

    # Pinned bodies and FDE records.
    hex_for_role = {'conversion': 'conversion.hex', 'caller_context': 'caller.hex',
                    'guard_context': 'guard.hex'}
    for owner in record['owners']:
        start, end = int(owner['start'], 16), int(owner['end'], 16)
        body = bytes.fromhex((PACKET / hex_for_role[owner['role']]).read_text())
        fde = by_start.get(start)
        if fde is None or fde['end'] != end:
            raise ValueError(f"Exact FDE changed for {owner['role']}")
        if fde['fde'] != int(owner['frames']['fde']['va'], 16):
            raise ValueError(f"FDE record VA changed for {owner['role']}")
        if fde['cie'] != int(owner['frames']['cie']['va'], 16):
            raise ValueError(f"CIE record VA changed for {owner['role']}")
        if fde['lsda'] != int(owner['frames']['lsda'], 16):
            raise ValueError(f"LSDA changed for {owner['role']}")
        if len(body) != owner['bytes'] or hashlib.sha256(body).hexdigest() != owner['sha256']:
            raise ValueError(f"Body reference changed for {owner['role']}")
        off = _va_to_offset(data, secs, start)
        if data[off:off + len(body)] != body:
            raise ValueError(f"Native body changed for {owner['role']}")

    # Dispatch tables: raw bytes and resolved targets.
    for table in record['dispatch_tables']:
        base = int(table['base'], 16)
        off = _va_to_offset(data, secs, base)
        raw = data[off:off + 16]
        if raw.hex() != table['raw_hex']:
            raise ValueError(f"Dispatch table raw bytes changed at {table['base']}")
        for entry in table['entries']:
            value = struct.unpack_from('<i', raw, entry['index'] * 4)[0]
            if value != entry['offset'] or base + value != int(entry['target'], 16):
                raise ValueError(f"Dispatch table entry changed at {table['base']}[{entry['index']}]")

    # Location records via RELATIVE addends.
    rel = _rela_relative(data, secs)
    for rec in record['location_records']:
        slot = int(rec['slot'], 16)
        if rel.get(slot) != int(rec['rela_addend'], 16):
            raise ValueError(f"Location relocation changed for {rec['slot']}")
        if _read_cstr(data, secs, rel[slot]) != rec['string']:
            raise ValueError(f"Location string changed for {rec['slot']}")
        off = _va_to_offset(data, secs, slot)
        length, packed = struct.unpack_from('<QQ', data, off + 8)
        if length != rec['length'] or (packed & 0xFFFFFFFF) != rec['line'] or (packed >> 32) != rec['col']:
            raise ValueError(f"Location fields changed for {rec['slot']}")
        if data[off:off + 24].hex() != rec['raw_hex']:
            raise ValueError(f"Location raw bytes changed for {rec['slot']}")

    # Skeleton family: FDE extents, lu-site pattern, direct call counts.
    family = record['skeleton_family']
    wanted = [int(m['start'], 16) for m in family]
    counts = _e8_counts(data, secs, wanted)
    for member in family:
        start, end = int(member['start'], 16), int(member['end'], 16)
        fde = by_start.get(start)
        if fde is None or fde['end'] != end:
            raise ValueError(f"Family FDE changed for {member['start']}")
        if fde['fde'] != int(member['fde_va'], 16) or fde['lsda'] != int(member['lsda_va'], 16):
            raise ValueError(f"Family frame record changed for {member['start']}")
        if counts[start] != member['e8_calls']:
            raise ValueError(f"Family call count changed for {member['start']}")
        lu_lines = []
        for tgt in _lea_targets(data, secs, start, end):
            loc = _location_at(data, secs, rel, tgt)
            if loc is not None and loc[0] == 'base/src/lu.rs' and loc[1] == 14:
                lu_lines.append((loc[2], loc[3]))
        from collections import Counter
        if Counter(lu_lines) != Counter([(75, 5), (63, 46), (63, 46), (74, 57), (74, 57)]):
            raise ValueError(f"Family lu-site pattern changed for {member['start']}")

    # Observed absence of direct E8 references to the contextual callers.
    absence = _e8_counts(data, secs, [0x15d6e00, 0x15d5b00])
    if absence[0x15d6e00] or absence[0x15d5b00]:
        raise ValueError('Unexpected direct caller appeared for a contextual caller')
    return record


def main():
    _exact_tables()
    record = verify()
    owners = ', '.join(f"{o['role']} {o['start']}..{o['end']} ({o['bytes']}B)" for o in record['owners'])
    print(f'Verified node #115 lu.rs conversion packet: {owners}')
    print(f"Dispatch tables: {len(record['dispatch_tables'])} x 4 entries; "
          f"location records: {len(record['location_records'])}; "
          f"skeleton family: {len(record['skeleton_family'])} members, "
          f"{sum(m['e8_calls'] for m in record['skeleton_family'])} direct calls")


if __name__ == '__main__':
    main()
