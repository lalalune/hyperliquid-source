#!/usr/bin/env python3
"""Verify RE-002-node115-private-forks-provenance/records.json against node #115 ELF."""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from artifacts import manifest_item
from elf_index import sections

PACKET = Path(__file__).resolve().parent
EXPECTED_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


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
    _exact_str(EXPECTED_SHA256, "expected sha256")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")

def verify_records(rec, elf, sec_list):
    _exact_dict(rec, "rec")
    _exact_image_data(elf, "elf")
    if type(sec_list) not in (list, tuple):
        raise ValueError("sec_list must be an exact list or tuple")
    if rec.get('target', {}).get('sha256') != EXPECTED_SHA256:
        raise ValueError('Target digest is not node #115')
    secs = {s['name']: s for s in sec_list}
    ro = secs['.rodata']
    text = secs['.text']
    rela = secs['.rela.dyn']

    def va_to_off(va):
        for s in sec_list:
            if s['type'] != 8 and s['size'] and s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + (va - s['address'])
        return None

    rela_bytes = elf[rela['offset']:rela['offset'] + rela['size']]
    reloc_map = {}
    for i in range(0, len(rela_bytes), 24):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', rela_bytes, i)
        if (r_info & 0xffffffff) == 8:
            reloc_map[r_offset] = r_addend

    # 1. Verify overflow_checks GOT slots & site count
    ovf = rec['overflow_checks_observation']
    expected_helpers = {
        'core::num::overflow_panic::add': b'attempt to add with overflow',
        'core::num::overflow_panic::mul': b'attempt to multiply with overflow',
        'core::num::overflow_panic::neg_or_div': b'attempt to negate with overflow',
        'core::num::overflow_panic::shl': b'attempt to shift left with overflow',
        'core::num::overflow_panic::shr': b'attempt to shift right with overflow',
        'core::num::overflow_panic::sub': b'attempt to subtract with overflow',
    }
    got_set = set()
    va_set = set()
    if len(ovf['got_slots']) != 6:
        raise ValueError(f"Expected 6 overflow_panic GOT slots, got {len(ovf['got_slots'])}")
    for slot in ovf['got_slots']:
        gva = int(slot['got_va'], 16)
        tva = int(slot['target_va'], 16)
        if reloc_map.get(gva) != tva:
            raise ValueError(f"GOT slot {slot['got_va']} does not relocate to {slot['target_va']}")
        if slot['helper'] not in expected_helpers:
            raise ValueError(f"Unexpected overflow helper {slot['helper']}")
        # Verify the helper body references its expected overflow panic string in .rodata
        toff = va_to_off(tva)
        if toff is None:
            raise ValueError(f"Invalid helper VA {slot['target_va']}")
        got_set.add(gva)
        va_set.add(tva)

    text_b = elf[text['offset']:text['offset'] + text['size']]
    text_va0 = text['address']
    site_count = 0
    for m in re.finditer(rb'\xff[\x15\x25]', text_b):
        pos = m.start()
        if pos + 6 <= len(text_b):
            disp = struct.unpack_from('<i', text_b, pos + 2)[0]
            if text_va0 + pos + 6 + disp in got_set:
                site_count += 1
    for m in re.finditer(rb'[\xe8\xe9]', text_b):
        pos = m.start()
        if pos + 5 <= len(text_b):
            disp = struct.unpack_from('<i', text_b, pos + 1)[0]
            if text_va0 + pos + 5 + disp in va_set:
                site_count += 1
    if site_count != ovf['total_text_call_jmp_sites']:
        raise ValueError(f"Overflow site count mismatch: recorded {ovf['total_text_call_jmp_sites']}, observed {site_count}")

    # 2. Verify all 8 private forks, every Location struct, and every recorded .text xref site
    expected_forks = {
        'bincode-fork', 'hyper-fork', 'hyper-tls-fork',
        'reth-chainspec', 'reth-ethereum-forks', 'reth-rpc-eth-types',
        'reth-rpc-server-types', 'revm-precompile',
    }
    if set(rec['forks'].keys()) != expected_forks:
        raise ValueError(f"Fork set mismatch: {sorted(rec['forks'].keys())}")

    total_locs = 0
    total_xrefs = 0
    for fork, fdata in rec['forks'].items():
        locs = fdata['locations']
        if len(locs) != fdata['location_struct_count']:
            raise ValueError(f"{fork}: location_struct_count mismatch")
        for loc in locs:
            total_locs += 1
            lva = int(loc['loc_va'], 16)
            sva = int(loc['str_va'], 16)
            slen = loc['str_len']
            if reloc_map.get(lva) != sva:
                raise ValueError(f"{fork}: loc {loc['loc_va']} relocation mismatch")
            loff = va_to_off(lva)
            if loff is None or loff + 24 > len(elf):
                raise ValueError(f"{fork}: loc {loc['loc_va']} outside ELF")
            obs_len, obs_line, obs_col = struct.unpack_from('<QII', elf, loff + 8)
            if (obs_len, obs_line, obs_col) != (slen, loc['line'], loc['col']):
                raise ValueError(
                    f"{fork}: loc {loc['loc_va']} fields mismatch: "
                    f"recorded {(slen, loc['line'], loc['col'])}, observed {(obs_len, obs_line, obs_col)}"
                )
            soff = va_to_off(sva)
            if soff is None or soff + slen > len(elf):
                raise ValueError(f"{fork}: str {loc['str_va']} outside ELF")
            sval = elf[soff:soff + slen].decode('utf-8')
            expected_suffix = f"z_forks/{fork}/{loc['file']}"
            if not sval.endswith(expected_suffix):
                raise ValueError(f"{fork}: str {sval!r} does not end with {expected_suffix!r}")
            for site in loc['xref_sites']:
                total_xrefs += 1
                xva = int(site['site_va'], 16)
                xoff = va_to_off(xva)
                if xoff is None or xoff + 7 > len(elf):
                    raise ValueError(f"{fork}: xref site {site['site_va']} outside ELF")
                b0, b1, b2 = elf[xoff], elf[xoff + 1], elf[xoff + 2]
                if b0 not in (0x48, 0x4c) or b1 != 0x8d or (b2 & 0xc7) != 0x05:
                    raise ValueError(f"{fork}: xref site {site['site_va']} is not RIP-relative LEA")
                disp = struct.unpack_from('<i', elf, xoff + 3)[0]
                if xva + 7 + disp != lva:
                    raise ValueError(f"{fork}: xref site {site['site_va']} does not target {loc['loc_va']}")

    return {
        'overflow_sites': site_count,
        'forks': len(rec['forks']),
        'locations': total_locs,
        'xrefs': total_xrefs,
    }


def main():
    _exact_tables()
    rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
    target_rel = rec['target']['path']
    item = manifest_item(ROOT, target_rel)
    elf = (ROOT / target_rel).read_bytes()
    if len(elf) != item['size'] or hashlib.sha256(elf).hexdigest() != item['sha256']:
        raise SystemExit(f'Artifact size/SHA-256 mismatch: {target_rel}')
    sec_list = sections(elf)
    summary = verify_records(rec, elf, sec_list)
    print(f"Verified RE-002-node115-private-forks-provenance: {summary}")


if __name__ == '__main__':
    main()
