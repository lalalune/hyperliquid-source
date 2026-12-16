#!/usr/bin/env python3
"""RE-010. Order batch staging and the two preparation paths."""
import argparse
import csv
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

ARMS = (14,)
sys.path.insert(0, str(ROOT / "tools"))
import order_gate_checks_115 as c

DELAY = HERE.parent / "RE-010-node115-action-delay-seconds"
CONSUMERS = {0x2e41890: 0x2c28f20, 0x59d68f0: 0x5561980}
PREPARE = {0x2c28f20: (0x2d417c0, 0x2d40ae0), 0x5561980: (0x59308b0, 0x592fd30)}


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
    _exact_tuple(ARMS, "arms")
    _exact_pinned(ARMS, "arms")
    _exact_dict(CONSUMERS, "consumers")
    _exact_pinned(CONSUMERS, "consumers")
    _exact_dict(PREPARE, "prepare")
    _exact_pinned(PREPARE, "prepare")

def function(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _, end = image.exact_fde(start)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def check_sites(image, entry):
    _exact_obj(image, "image")
    _exact_dict(entry, "entry")
    tables, wanted = {}, {}
    with (HERE / "sites.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            start, at = int(row["fde"], 0), int(row["address"], 0)
            sites = wanted.setdefault(start, {})
            require(at not in sites, "duplicate site")
            sites[at] = row["instruction"]
    starts = {va for va, _, _ in entry.values()}
    for start in sorted(starts | wanted.keys()):
        body = function(image, start)
        ops = d.decode(body, start)
        sites = wanted.get(start, {})
        for at, text in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}".strip() == text, f"site {at:#x}")
        tables[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=len(sites))
    return tables


def entries(image):
    _exact_obj(image, "image")
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows


def group_names(image):
    _exact_obj(image, "image")
    ops = d.decode(function(image, 0x241b550), 0x241b550)
    table = d.dest(ops[0x241b563])
    require(table == 0x5eca24, "group table")
    entries = struct.unpack_from("<4i", image.blob, image.offset(table))
    rows = []
    for rel, expected, name in zip(entries, (0x241b573, 0x241b63d, 0x241b5a7, 0x241b5d7),
                                   ("na", "normalTpsl", "positionTpsl", "p"), strict=True):
        start = table + rel
        require(start == expected, "grouping destination")
        ins = next(i for i in ops.values() if i.address >= start and i.mnemonic == "lea"
                   and "rip" in i.op_str)
        ptr = d.dest(ins)
        pos = image.offset(ptr)
        require(image.blob[pos:pos+len(name)] == name.encode(), "grouping string")
        rows.append(dict(start=hex(start), literal=hex(ptr), name=name))
    return rows


def stage(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    # Three records, two shares. Distinct byte patterns expose stray
    # padding reads and incorrect strides. The allocator and memcpy
    # are host calls. No general-purpose allocator is executed.
    target, shares = c.NODES, c.VALS
    sizes = []

    def alloc(m):
        sizes.append(m.get(c.RDI, 64))
        return target if len(sizes) == 1 else shares

    def memcpy(m):
        at, src, n = (m.get(r, 64) for r in (c.RDI, c.RSI, c.RDX))
        require((at, src, n) == (shares, c.REC2, 64), "share copy")
        c.put(m, at, bytes(m.mem[src+i] for i in range(n)))
        return at

    image.slots[0x64df508] = 0x7e000020
    m = c.new_machine(image, {image.slots[0x64df480]: alloc, 0x7e000020: memcpy})
    for r, v in ((c.RDI, c.OUT), (c.RSI, c.REC1), (c.RDX, c.KEYP), (c.RCX, c.STATE)):
        m.set_reg(r, v)
    c.put(m, c.REC1, bytes(range(88)))
    c.put(m, c.TBL, bytes(range(168)))
    c.put(m, c.REC2, bytes(range(64)))
    for off, word in enumerate((12, c.TBL, 3, 6, c.REC2, 2)):
        c.put_word(m, c.REC1 + 8*off, word)
    m.pc = start
    for _ in range(260):
        if m.pc in (0x2e41a4b, 0x59d6ad9):
            require(image.fetch(m.pc).target == CONSUMERS[start], "consumer call")
            require(m.get(c.RSI, 64) == c.STATE and m.get(c.RDX, 64) == c.KEYP, "user and state")
            at = m.get(c.RCX, 64)
            header = [m.load(at+8*i, 8) for i in range(6)]
            require(header == [3, target, 3, 2, shares, 2] and sizes == [168, 64], "headers")
            require(bytes(m.mem[at+i] for i in range(48, 76)) == bytes(range(48, 76)), "builder")
            require(m.load(at+80, 8) == m.load(c.REC1+80, 8), "group copy")
            require(all(m.mem.get(target+i) == i for i in range(168) if i % 56 != 55), "row bytes")
            require(all(target+i not in m.mem for i in (55, 111, 167)), "padding written")
            require(bytes(m.mem[shares+i] for i in range(64)) == bytes(range(64)), "shares")
            return dict(call=hex(m.pc), allocated=sizes, header=header,
                        rows=[bytes(m.mem[target+56*i+j] for j in range(55)).hex() for i in range(3)])
        # The shared evaluator stops at scalar moves. Only these four
        # sites use this local interpretation, with operands pinned in sites.tsv.
        if m.pc in (0x2e4193d, 0x59d69bb, 0x2e41a0f, 0x59d6a95):
            ins = image.fetch(m.pc)
            at = m.address(m.operand(ins))
            reg = image.data[ins.modrm] >> 3 & 7
            if m.pc in (0x2e4193d, 0x59d69bb):
                require(ins.key == (0x0f, 0x10) and ins.rep == 0xf2, "movsd")
                m.xmm[reg] = m.load(at, 8).to_bytes(8, "little") + bytes(8)
            else:
                require(ins.key == (0x0f, 0x13), "movlps")
                m.store(at, 8, int.from_bytes(m.xmm[reg][:8], "little"))
            m.pc += ins.size
        else:
            m.step()
    raise ValueError("staging step bound")


def drive(image, start, asset, disabled, group, bid):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    if asset is not None:
        _exact_int(asset, "asset", 1 << 512, -(1 << 512))
    _exact_int(disabled, "disabled", 1 << 512, -(1 << 512))
    _exact_int(group, "group", 1 << 512, -(1 << 512))
    _exact_int(bid, "bid", 1 << 512, -(1 << 512))
    m = c.new_machine(image, {})
    for r, v in ((c.RDI, c.OUT), (c.RSI, c.STATE), (c.RDX, c.KEYP), (c.RCX, c.REC1)):
        m.set_reg(r, v)
    c.put(m, c.KEYP, bytes(range(20)))
    c.put(m, c.REC1, bytes(88))
    c.put(m, c.STATE+0x3858, bytes(range(64)))
    c.put_word(m, c.REC1+8, c.TBL)
    c.put_word(m, c.REC1+16, 0 if asset is None else 3)
    c.put_word(m, c.REC1+0x50, group, 4)
    c.put_word(m, c.REC1+0x54, bid, 4)
    m.mem[c.STATE+0x42ac] = disabled
    if asset is not None:
        c.put_word(m, c.TBL+0x20, asset, 4)
    m.pc, which = start, None
    for _ in range(150):
        if m.pc in (0x2c292bc, 0x2c292fa, 0x5561d23, 0x5561d64):
            at = m.get(c.cpu.RSP, 64) + (0x70 if start == 0x2c28f20 else 0x80)
            m.step()
            return m.load(at, 2), 0
        if m.pc in (0x2c28ff0, 0x2c294d2, 0x5561a51, 0x5561f4a):
            ins = m.image.fetch(m.pc)
            which = ins.target
            require(m.get(c.RCX, 64) == c.STATE, "state")
            off = m.get(c.RDX, 64)
            require(bytes(m.mem[off+i] for i in range(20)) == bytes(range(20)), "user copy")
            rsp = m.get(c.cpu.RSP, 64) - 8
            m.set_reg(c.cpu.RSP, rsp)
            m.store(rsp, 8, m.pc + ins.size)
            m.pc = which
        if m.pc in (0x2d41855, 0x2d40b72, 0x5930947, 0x592fdc8):
            require(m.image.fetch(m.pc).target == 0x3bf0630, "delay destination")
            require(m.get(c.RCX, 64) == c.TBL and m.get(c.R8, 64) == c.TBL+3*56, "span")
            off = m.get(c.RSI, 64)
            require(bytes(m.mem[off+i] for i in range(64)) == bytes(range(64)), "configuration")
            return which, m.get(c.RDX, 64)
        m.step()
    raise ValueError("routing step bound")


def paths(image):
    _exact_obj(image, "image")
    lines = ["consumer\tfirst_asset\tdisabled\tgroup\tparameter\tcallee_or_status\tpriority"]
    for start, (perp, spot) in PREPARE.items():
        for asset in (None, 0, 9999, 10000, 109999, 110000, 99999999, 100000000, 0xffffffff):
            for flag in (0, 1):
                for group in range(4):
                    bid = 0xf0000001
                    result = drive(image, start, asset, flag, group, bid)
                    if asset is None:
                        expected = (0x6e, 0)
                    elif 10000 <= asset < 110000 or asset >= 100000000:
                        expected = (0x108, 0) if flag else (spot, bid if group == 3 else 0)
                    else:
                        expected = (perp, bid if group == 3 else 0)
                    require(result == expected, "first asset route")
                    fields = (hex(start), asset, flag, group, bid, hex(result[0]), result[1])
                    lines.append("\t".join(map(str, fields)))
    return "\n".join(lines) + "\n"


def verify(write=False):
    _exact_bool(write, "write")
    _exact_tables()
    data = d.NODE.read_bytes()
    image = d.read_target(data)
    entry = entries(image)
    require(entry == {
        ("central", 14): (0x2c168e0, 0x2bdaafa, "order"),
        ("direct", 14): (0x2e41890, 0x2bdbf55, "order"),
        ("timed", 14): (0x59d68f0, 0x55f9e51, "order")}, "wrong arm")
    sites = check_sites(image, entry)
    relative = image.relative()
    require(relative[0x64df480] == 0x6355830, "allocator")
    imports = [(k, a, s) for off, k, a, s in image.relocations() if off == 0x64df508]
    (kind, addend, symbol), = imports
    sym = image.named[".dynsym"]["offset"] + symbol*24
    name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", data, sym)[0]
    require((kind, addend, data[name:name+7]) == (6, 0, b"memcpy\0"), "copy import")
    model = c.cpu.Image(data)
    staged = {hex(a): stage(model, a) for a in CONSUMERS}
    vectors = paths(model)
    packet = dict(target_sha256=d.SHA, capstone=d.capstone.__version__,
                  groups=group_names(image), checked_functions=sites, staging=staged,
                  paths_sha256=d.digest(vectors.encode()),
                  seconds_sha256=d.digest((DELAY / "seconds.tsv").read_bytes()),
                  inputs={name: d.digest((ROOT / name).read_bytes()) for name in [
                      "tools/order_gate_checks_115.py", "tools/decimal_scaled_u64.py",
                      "src/action-wire/src/delay/seconds.rs", "src/action-dispatch/src/order_batch.rs",
                      "src/action-dispatch/tests/order_batch.rs"]})
    for path, text in [(HERE / "records.json", json.dumps(packet, indent=2) + "\n"),
                       (HERE / "paths.tsv", vectors)]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")
    print(len(sites), "FDEs,", sum(f["site_count"] for f in sites.values()), "sites,",
          len(staged), "staging traces,", len(vectors.splitlines())-1, "preparation routes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    verify(parser.parse_args().write)
