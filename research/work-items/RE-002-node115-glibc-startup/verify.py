#!/usr/bin/env python3
"""Qualify authenticated Ubuntu startup objects against the previously mapped node #115 entry."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
import entry_start_static as entry
from packages import RELEASES, ubuntu, require, sha

RELOC_TYPES = {2: 'R_X86_64_PC32', 41: 'R_X86_64_GOTPCRELX', 42: 'R_X86_64_REX_GOTPCRELX'}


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
        if not -(1 << 512) <= value <= (1 << 512):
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


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_path(HERE, "here")
    _exact_dict(RELEASES, "releases")
    _exact_pinned(RELEASES, "releases")
    _exact_dict(RELOC_TYPES, "reloc types")
    _exact_pinned(RELOC_TYPES, "reloc types")
    _exact_path(ROOT, "root")

def section_bytes(data, row):
    _exact_image_data(data, "data")
    _exact_dict(row, "row")
    return data[row['offset']:row['offset'] + row['size']]


def section_named(rows, name):
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    _exact_str(name, "name")
    row, = (s for s in rows if s['name'] == name)
    return row


def abi_tag(data, rows):
    _exact_image_data(data, "data")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    row = section_named(rows, '.note.ABI-tag')
    note = section_bytes(data, row)
    require(row['type'] == 7 and len(note) == 32 and note[:16] ==
            struct.pack('<III4s', 4, 16, 1, b'GNU\0'), 'Expected a single GNU NT_GNU_ABI_TAG')
    os_id, major, minor, patch = struct.unpack_from('<4I', note, 16)
    require(os_id == 0, 'Expected Linux ABI note')
    return dict(os='Linux', version=[major, minor, patch], sha256=sha(note), file_offset=row['offset'])


def startup_object(data):
    _exact_image_data(data, "data")
    rows = sections(data)
    require(struct.unpack_from('<HH', data, 16) == (1, 62), 'Expected x86-64 relocatable object')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    stride = struct.unpack_from('<H', data, 58)[0]
    for i, row in enumerate(rows):
        row['link'], row['info'], _, row['entsize'] = struct.unpack_from('<IIQQ', data, shoff + stride*i + 40)
    table = section_named(rows, '.symtab')
    require(table['type'] == 2 and table['entsize'] == 24, 'Unexpected symbol table')
    names = section_bytes(data, rows[table['link']])
    symbols = []
    for idx, info, _, section, value, size in struct.iter_unpack('<IBBHQQ', section_bytes(data, table)):
        end = names.index(0, idx)
        name = names[idx:end].decode('ascii') or (rows[section]['name'] if info & 15 == 3 else '')
        symbols.append((name, info, section, value, size))
    _, info, owner, start, size = next(s for s in symbols if s[0] == '_start')
    require(sum(s[0] == '_start' for s in symbols) == 1 and info == 0x12 and rows[owner]['name'] == '.text',
            'Expected one global _start function in .text')
    text = section_bytes(data, rows[owner])
    require(0 < size <= len(text) - start, 'Invalid startup symbol extent')
    body = text[start:start+size]
    relocations = []
    for row in rows:
        if row['type'] != 4:
            continue
        require(row['link'] == rows.index(table) and row['entsize'] == 24, 'Unexpected RELA symbol table')
        for offset, rinfo, addend in struct.iter_unpack('<QQq', section_bytes(data, row)):
            symbol, _, sym_owner, _, _ = symbols[rinfo >> 32]
            relocations.append(dict(section=rows[row['info']]['name'], offset=offset,
                                    kind=RELOC_TYPES[rinfo & 0xffffffff], symbol=symbol,
                                    undefined=sym_owner == 0, addend=addend))
    record = dict(object_sha256=sha(data), object_bytes=len(data), section_text_bytes=len(text),
                  start_section_offset=start, start_file_offset=rows[owner]['offset'] + start, start_bytes=size,
                  start_sha256=sha(body), abi=abi_tag(data, rows), relocations=relocations)
    return record, body


def authenticated_target(path):
    _exact_path(path, "path")
    data = path.read_bytes()
    require(len(data) == entry.SIZE and sha(data) == entry.SHA, 'Expected pinned node #115')
    mapped = entry.analyze(data)
    first = mapped['owners'][0]
    targets = mapped['start_handoff']
    va, end = int(first['start'], 16), int(first['end'], 16)
    off, body = entry.read(data, va, end-va)
    record = dict(node_sha256=entry.SHA, entry_va=va, file_offset=off, extent_bytes=len(body),
                  start_sha256=sha(body), abi=abi_tag(data, sections(data)),
                  main_va=int(targets['arguments']['rdi_main'], 16), libc_start_main_got=int(targets['callee_got_slot'], 16))
    return record, body


def compare(obj, raw, target, captured):
    _exact_dict(obj, "obj")
    _exact_image_data(raw, "raw")
    _exact_dict(target, "target")
    _exact_image_data(captured, "captured")
    if len(raw) != len(captured):
        return dict(outcome='different extent', candidate_bytes=len(raw), target_bytes=len(captured))
    start = obj['start_section_offset']
    rels = [r for r in obj['relocations'] if r['section'] == '.text' and start <= r['offset'] < start+len(raw)]
    require(len(rels) == 2 and {r['symbol'] for r in rels} == {'main', '__libc_start_main'},
            'Unexpected startup relocation set')
    linked = bytearray(raw)
    replay = []
    for r in rels:
        at = r['offset'] - start
        require(3 <= at <= len(raw)-4 and r['undefined'] and r['addend'] == -4 and raw[at:at+4] == bytes(4),
                'Unexpected input relocation')
        if r['symbol'] == 'main':
            require(r['kind'] == 'R_X86_64_REX_GOTPCRELX' and raw[at-3:at] == b'\x48\x8b\x3d',
                    'Unexpected relaxable main load')
            linked[at-2] = 0x8d  # REX.W MOV from the GOT relaxes to LEA of a non-preemptible local target.
            destination = target['main_va']
        else:
            require(r['kind'] == 'R_X86_64_GOTPCRELX' and raw[at-2:at] == b'\xff\x15',
                    'Unexpected libc indirect call')
            destination = target['libc_start_main_got']
        place = target['entry_va'] + at
        value = destination + r['addend'] - place
        struct.pack_into('<i', linked, at, value)
        replay.append(dict(symbol=r['symbol'], place=place, destination=destination, disp32=value))
    require(bytes(linked) == captured, 'Remaining startup bytes differ after bounded relocation replay')
    different = [i for i, (a, b) in enumerate(zip(raw, captured)) if a != b]
    return dict(outcome='equal after relocation and opcode relaxation', raw_equal_bytes=len(raw)-len(different),
                raw_difference_offsets=different, replay=replay, linked_sha256=sha(linked))


def report(cache, keyring, fetch, target_path):
    _exact_path(cache, "cache")
    _exact_path(keyring, "keyring")
    _exact_bool(fetch, "fetch")
    _exact_path(target_path, "target_path")
    target, body = authenticated_target(target_path)
    entries = {}
    for suite in RELEASES:
        provenance, objects = ubuntu(cache, suite, keyring, fetch)
        rows = {}
        for name, data in objects.items():
            obj, raw = startup_object(data)
            obj['comparison'] = compare(obj, raw, target, body)
            obj['abi_note_matches_node'] = obj['abi']['sha256'] == target['abi']['sha256']
            rows[name] = obj
        entries[suite] = dict(distribution=provenance, objects=rows)
    return dict(target=target, distributions=entries)


def main():
    _exact_tables()
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('cache', type=Path)
    cli.add_argument('--keyring', type=Path, required=True)
    cli.add_argument('--fetch', action='store_true')
    cli.add_argument('--node', type=Path, default=entry.TARGET)
    cli.add_argument('--output', type=Path, help='Write recomputed evidence instead of comparing the retained result')
    args = cli.parse_args()
    data = report(args.cache, args.keyring, args.fetch, args.node)
    if args.output:
        args.output.write_text(json.dumps(data, indent=2) + '\n')
    else:
        require(json.loads((HERE / 'result.json').read_text()) == data, 'Retained comparison differs')
        print('Verified six startup objects from two signed releases against the #115 entry extent.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, struct.error, tarfile.TarError) as exc:
        sys.exit(str(exc))
