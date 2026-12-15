#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-dispatch-construct.

Byte reads only; never executes the node binary. Checks:
  1. binary size + SHA-256
  2. ten exhibit byte slices + strict mnemonic counts
  3. resolver entry (strchr), append store, numeric branch
     (strtol, ud2 trap target, indirect resolver call)
  4. sibling gate (leaf +0x20 check, resolver call, NULL out_slot)
  5. FDE 6 stats.mutexes setup + loop (FDE 1 call, table end)
  6. wrapper resolve-from-root (root lea, tail jmp to resolver)
  7. mutex table + mutexes children cross-check via .rela.dyn
  8. censuses: E8/E9 scans for dispatcher, sibling, resolver,
     sweep, wrapper; lea/movabs address-taken scans
  9. disjointness vs the merged tree (excluding self and
     census/cited-only metadata subtrees)
 10. MANIFEST.sha256 entries, when the manifest exists
 11. invoke / walk-invoke / gated-helper censuses + root children
     names via .rela.dyn
Exit 0 only when every check passes.
"""

import glob
import hashlib
import json
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items", "RE-001-node115-lu-dispatch-construct")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032

EXHIBITS = [
    ("resolver_entry", 0x636E340, 0x636E380, 19),
    ("resolver_append", 0x636E5B9, 0x636E62F, 27),
    ("resolver_numeric_return", 0x636E62F, 0x636E6D6, 45),
    ("sibling_gate", 0x63A8F10, 0x63A8F4F, 20),
    ("fde6_sibl_setup", 0x63E83A5, 0x63E83D3, 9),
    ("fde6_loop", 0x63E83E4, 0x63E844E, 26),
    ("wrapper_resolve_root", 0x63A8990, 0x63A89F0, 34),
    ("helper_gate_invoke", 0x635DEE0, 0x635DF87, 49),
    ("walk_invoke_gate", 0x63A8C00, 0x63A8C48, 21),
    ("helper_resolve_root", 0x635DF90, 0x635E01F, 39),
]

ROOT_CHILDREN = [
    "version", "epoch", "background_thread", "max_background_threads",
    "thread", "config", "opt", "tcache", "arena", "arenas", "prof",
    "stats", "experimental",
]
MY_RANGES = [(s, e) for (_, s, e, _) in EXHIBITS]

EXPECT_DISP_E8 = {
    0x63DC1CB, 0x63DC299, 0x63DC360, 0x63DC428, 0x63DC4F7, 0x63DC5BE,
    0x63DC639, 0x63DDD82, 0x63DDE07, 0x63DDE84, 0x63DDF26, 0x63DDFAC,
    0x63DE043, 0x63DE0C2, 0x63E02B9, 0x63E036D, 0x63E03EA, 0x63E04B9,
    0x63E0539, 0x63E05C0, 0x63E063E, 0x63E06BC, 0x63E073B, 0x63E07BA,
    0x63E0837, 0x63E08B4, 0x63E0933, 0x63E09B2, 0x63E0A30, 0x63E0AAE,
    0x63E0B9A, 0x63E0C63, 0x63E0D25, 0x63E0DEE, 0x63E0EAE, 0x63E0F6F,
    0x63E0FF9, 0x63E31AF, 0x63E323D, 0x63E32C6, 0x63E334F, 0x63E350B,
    0x63E62E8, 0x63E6378, 0x63E6400, 0x63E6482, 0x63E650A, 0x63E658C,
    0x63E796C, 0x63E79E1, 0x63E7A5F, 0x63E7AD3, 0x63E7B5B, 0x63E7BCD,
}
EXPECT_SIBL_E8 = {
    0x63DC146, 0x63DDBAE, 0x63DDC13, 0x63DDC63, 0x63DDCBC, 0x63E00EE,
    0x63E0151, 0x63E019F, 0x63E01F8, 0x63E0B1C, 0x63E3116, 0x63E3481,
    0x63E5B71, 0x63E5BD9, 0x63E61F4, 0x63E6255, 0x63E7862, 0x63E78BA,
    0x63E83C3,
}
EXPECT_RESOLV_E8 = {0x63A891C, 0x63A8F37, 0x63A9287}
EXPECT_RESOLV_E9 = {0x63A89DB}

MUTEX_TABLE = [
    "background_thread", "max_per_bg_thd", "ctl", "prof",
    "prof_thds_data", "prof_dump", "prof_recent_alloc",
    "prof_recent_dump", "prof_stats",
]

FAILURES = []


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
    _exact_str(BINARY, "binary")
    _exact_list(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_set(EXPECT_DISP_E8, "expect disp e8")
    _exact_pinned(EXPECT_DISP_E8, "expect disp e8")
    _exact_set(EXPECT_RESOLV_E8, "expect resolv e8")
    _exact_pinned(EXPECT_RESOLV_E8, "expect resolv e8")
    _exact_set(EXPECT_RESOLV_E9, "expect resolv e9")
    _exact_pinned(EXPECT_RESOLV_E9, "expect resolv e9")
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_set(EXPECT_SIBL_E8, "expect sibl e8")
    _exact_pinned(EXPECT_SIBL_E8, "expect sibl e8")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_list(FAILURES, "failures")
    _exact_list(MUTEX_TABLE, "mutex table")
    _exact_pinned(MUTEX_TABLE, "mutex table")
    _exact_list(MY_RANGES, "my ranges")
    _exact_pinned(MY_RANGES, "my ranges")
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")
    _exact_list(ROOT_CHILDREN, "root children")
    _exact_pinned(ROOT_CHILDREN, "root children")

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_str(detail, "detail")
    _exact_tables()
    print(("%s %s %s" % ("PASS" if ok else "FAIL", name, detail)).strip())
    if not ok:
        FAILURES.append(name)


def read_binary():
    _exact_tables()
    with open(BINARY, "rb") as f:
        return f.read()


def parse_rela(data):
    _exact_image_data(data)
    _exact_tables()
    off0, size = 0x6BE8, 0x163CC8
    rela = {}
    for i in range(size // 24):
        o, _info, add = struct.unpack(
            "<QQq", data[off0 + i * 24: off0 + i * 24 + 24])
        rela[o] = add
    return rela


def strict_count(objdump_path):
    _exact_path_or_text(objdump_path, "objdump path")
    _exact_tables()
    pat = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")
    n = 0
    with open(objdump_path) as f:
        for line in f:
            if pat.match(line):
                n += 1
    return n


def rel32_target(data, call_va):
    _exact_image_data(data)
    _exact_int(call_va, "call address", 1 << 128, -(1 << 128))
    _exact_tables()
    off = call_va - 0x1000
    rel = struct.unpack("<i", data[off + 1: off + 5])[0]
    return call_va + 5 + rel


def lea_target(data, lea_va):
    _exact_image_data(data)
    _exact_int(lea_va, "lea address", 1 << 128, -(1 << 128))
    _exact_tables()
    off = lea_va - 0x1000
    rel = struct.unpack("<i", data[off + 3: off + 7])[0]
    return lea_va + 7 + rel


def read_cstr(data, va):
    _exact_image_data(data)
    _exact_int(va, "address", 1 << 128, -(1 << 128))
    _exact_tables()
    end = data.find(b"\x00", va)
    return data[va:end].decode()


def collect_claimed(root):
    """Recursive range+fde collector over records.json files.

    Excludes census and cited-only metadata subtrees; deduplicates
    by real path; excludes this packet's own directory.
    """
    _exact_path_or_text(root, "root")
    _exact_tables()

    def walk(obj, out, skip):
        if isinstance(obj, dict):
            for k, v in obj.items():
                sk = skip or k in ("census", "cited_only_not_claimed")
                if (k in ("range", "fde") and isinstance(v, list)
                        and len(v) == 2
                        and all(isinstance(x, str)
                                and x.startswith("0x") for x in v)):
                    if not sk:
                        out.append((int(v[0], 16), int(v[1], 16)))
                else:
                    walk(v, out, sk)
        elif isinstance(obj, list):
            for v in obj:
                walk(v, out, skip)

    files = set()
    for f in glob.glob(os.path.join(
            root, "research", "work-items", "**", "records.json"),
            recursive=True):
        if os.path.realpath(f).startswith(os.path.realpath(PACKET)):
            continue
        files.add(os.path.realpath(f))
    claimed = set()
    for f in files:
        try:
            with open(f) as fh:
                doc = json.load(fh)
        except Exception:
            continue
        ranges = []
        walk(doc, ranges, False)
        claimed.update(ranges)
    return claimed


def main():
    _exact_tables()
    data = read_binary()
    check("binary size", len(data) == EXPECT_SIZE, str(len(data)))
    check("binary sha256",
          hashlib.sha256(data).hexdigest() == EXPECT_SHA)

    # Exhibit bytes + strict counts.
    for name, s, e, expect_n in EXHIBITS:
        with open(os.path.join(PACKET, name + ".hex"), "rb") as f:
            raw = f.read()
        check(name + ".hex bytes",
              raw == data[s - 0x1000: e - 0x1000], "%d bytes" % (e - s))
        check(name + " strict count",
              strict_count(os.path.join(PACKET, name + ".objdump.txt"))
              == expect_n, str(expect_n))

    # Resolver entry: pushes + strchr call.
    ent = data[0x636E340 - 0x1000: 0x636E380 - 0x1000]
    check("resolver entry pushes", ent[:4] == bytes([0x41, 0x57, 0x41, 0x56]))
    check("resolver strchr target",
          rel32_target(data, 0x636E36F) == 0x63F1AA0)
    with open(os.path.join(PACKET, "resolver_append.objdump.txt")) as f:
        app = f.read()
    check("resolver append store",
          "mov    %rbx,0x0(%rbp,%r15,8)" in app)
    with open(os.path.join(
            PACKET, "resolver_numeric_return.objdump.txt")) as f:
        num = f.read()
    check("resolver strtol target",
          rel32_target(data, 0x636E63F) == 0x63BE700)
    check("resolver trap target",
          "jne    636e32e" in num)
    check("resolver indirect call", "call   *0x8(%rbp)" in num)

    # Sibling gate.
    with open(os.path.join(PACKET, "sibling_gate.objdump.txt")) as f:
        gate = f.read()
    check("sibling leaf gate", "cmpq   $0x0,0x20(%rsi)" in gate)
    check("sibling resolver target",
          rel32_target(data, 0x63A8F37) == 0x636E340)
    check("sibling NULL out_slot", "xor    %ecx,%ecx" in gate)

    # FDE 6 setup + loop.
    check("fde6 stats.mutexes string",
          read_cstr(data, lea_target(data, 0x63E83B5)) == "stats.mutexes")
    check("fde6 sibl target",
          rel32_target(data, 0x63E83C3) == 0x63A8D00)
    check("fde6 fde1 target",
          rel32_target(data, 0x63E8412) == 0x63DC0BB)
    check("fde6 loop end",
          lea_target(data, 0x63E8441) == 0x64FFDC8)

    # Wrapper resolve-from-root.
    wrap = data[0x63A8990 - 0x1000: 0x63A89F0 - 0x1000]
    check("wrapper entry endbr64", wrap[:4] == bytes.fromhex("f30f1efa"))
    check("wrapper root lea",
          lea_target(data, 0x63A89CE) == 0x64DA4C0)
    off = 0x63A89DB - 0x1000
    rel = struct.unpack("<i", data[off + 1: off + 5])[0]
    check("wrapper tail jmp to resolver",
          0x63A89DB + 5 + rel == 0x636E340)

    # Mutex table + mutexes children via .rela.dyn.
    rela = parse_rela(data)
    got_table = [read_cstr(data, rela[0x64FFD80 + i * 8])
                 for i in range(9)]
    check("mutex table names", got_table == MUTEX_TABLE,
          ",".join(got_table))
    ok_children = True
    for i in range(10):
        base = 0x64DAC60 + i * 40
        flag = data[base - 0x2000]
        count = struct.unpack(
            "<Q", data[base - 0x2000 + 0x10: base - 0x2000 + 0x18])[0]
        hnd = rela.get(base + 0x20, 0)
        if flag != 1:
            ok_children = False
        if i < 9 and (count != 7 or hnd != 0):
            ok_children = False
        if i == 9 and (count != 0 or hnd != 0x63A5BF0):
            ok_children = False
        if i < 9 and read_cstr(data, rela[base + 0x08]) != MUTEX_TABLE[i]:
            ok_children = False
        if i == 9 and read_cstr(data, rela[base + 0x08]) != "reset":
            ok_children = False
    check("mutexes children cross-check", ok_children)
    check("sweep rela.dyn slots",
          [o for o, a in rela.items() if a == 0x63A5BF0] == [0x64DADE8])

    # Censuses: one E8/E9 pass + one address-taken pass.
    base_va, base_off = 0x1419300, 0x1418300
    text = data[base_off: base_off + 0x4FD7700]
    e8 = {0x63A8FF0: set(), 0x63A8D00: set(), 0x636E340: set(),
          0x63A5BF0: set(), 0x63A8990: set(), 0x63A88A0: set(),
          0x63A89F0: set(), 0x635DEE0: set(), 0x635E020: set(),
          0x635DF90: set()}
    e9 = {0x63A8FF0: set(), 0x63A8D00: set(), 0x636E340: set(),
          0x63A5BF0: set(), 0x63A8990: set(), 0x63A88A0: set(),
          0x63A89F0: set(), 0x635DEE0: set(), 0x635E020: set(),
          0x635DF90: set()}
    for i in range(len(text) - 5):
        op = text[i]
        if op not in (0xE8, 0xE9):
            continue
        rel = struct.unpack("<i", text[i + 1: i + 5])[0]
        tgt = base_va + i + 5 + rel
        if tgt in e8:
            (e8 if op == 0xE8 else e9)[tgt].add(base_va + i)
    check("dispatcher E8 census", e8[0x63A8FF0] == EXPECT_DISP_E8,
          "%d sites" % len(e8[0x63A8FF0]))
    check("dispatcher E9 census", len(e9[0x63A8FF0]) == 0)
    check("sibling E8 census", e8[0x63A8D00] == EXPECT_SIBL_E8,
          "%d sites" % len(e8[0x63A8D00]))
    check("sibling E9 census", len(e9[0x63A8D00]) == 0)
    check("resolver E8 census", e8[0x636E340] == EXPECT_RESOLV_E8,
          "%d sites" % len(e8[0x636E340]))
    check("resolver E9 census", e9[0x636E340] == EXPECT_RESOLV_E9,
          "%d sites" % len(e9[0x636E340]))
    check("sweep E8 census", len(e8[0x63A5BF0]) == 0)
    check("sweep E9 census", len(e9[0x63A5BF0]) == 0)
    check("wrapper E8 census", len(e8[0x63A8990]) == 0)
    check("wrapper E9 census", e9[0x63A8990] == {0x635DFD3},
          "%d sites" % len(e9[0x63A8990]))
    check("invoke E8 census", len(e8[0x63A88A0]) == 0)
    check("invoke E9 census", e9[0x63A88A0] == {0x635DF37},
          "%d sites" % len(e9[0x63A88A0]))
    check("walk-invoke E8 census", e8[0x63A89F0] == {0x635E07D},
          "%d sites" % len(e8[0x63A89F0]))
    check("walk-invoke E9 census", len(e9[0x63A89F0]) == 0)
    check("helper-gate E8 census", len(e8[0x635DEE0]) == 110,
          "%d sites" % len(e8[0x635DEE0]))
    check("helper-gate E9 census", len(e9[0x635DEE0]) == 0)
    check("helper-walk E8 census", len(e8[0x635E020]) == 56,
          "%d sites" % len(e8[0x635E020]))
    check("helper-walk E9 census", len(e9[0x635E020]) == 0)
    check("helper-resolve E8 census", len(e8[0x635DF90]) == 55,
          "%d sites" % len(e8[0x635DF90]))
    check("helper-resolve E9 census", len(e9[0x635DF90]) == 0)
    taken = {t: [] for t in e8}
    for m in re.finditer(rb"\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]",
                         text):
        o = m.start()
        rel = struct.unpack("<i", text[o + 3: o + 7])[0]
        va = base_va + o
        if va + 7 + rel in taken:
            taken[va + 7 + rel].append(va)
    for m in re.finditer(rb"[\x48\x49][\xb8-\xbf]", text):
        o = m.start()
        imm = struct.unpack("<Q", text[o + 2: o + 10])[0]
        if imm in taken:
            taken[imm].append(base_va + o)
    check("address-taken census",
          all(len(v) == 0 for v in taken.values()),
          str({hex(k): len(v) for k, v in taken.items()}))
    check("dispatcher rela.dyn slots",
          [o for o, a in rela.items() if a == 0x63A8FF0] == [])
    check("sibling rela.dyn slots",
          [o for o, a in rela.items() if a == 0x63A8D00] == [])
    check("resolver rela.dyn slots",
          [o for o, a in rela.items() if a == 0x636E340] == [])
    check("wrapper rela.dyn slots",
          [o for o, a in rela.items() if a == 0x63A8990] == [])
    check("invoke rela.dyn slots",
          [o for o, a in rela.items() if a == 0x63A88A0] == [])
    check("walk-invoke rela.dyn slots",
          [o for o, a in rela.items() if a == 0x63A89F0] == [])
    check("helper-gate rela.dyn slots",
          [o for o, a in rela.items() if a == 0x635DEE0] == [])
    check("helper-walk rela.dyn slots",
          [o for o, a in rela.items() if a == 0x635E020] == [])
    check("helper-resolve rela.dyn slots",
          [o for o, a in rela.items() if a == 0x635DF90] == [])

    # Helper-resolve exhibit: tail-jump to wrapper; wrapper takes its
    # name from its rsi (mov %rbp,%rdx in the tail-jump block).
    off = 0x635DFD3 - 0x1000
    rel = struct.unpack("<i", data[off + 1: off + 5])[0]
    check("helper-resolve tail jmp to wrapper",
          0x635DFD3 + 5 + rel == 0x63A8990)
    with open(os.path.join(PACKET, "wrapper_resolve_root.objdump.txt")) as f:
        wro = f.read()
    check("wrapper name from rsi",
          "mov    %rbp,%rdx" in wro)

    # Helper-gate exhibit: tail-jump to invoke; walk-invoke gate:
    # handler load from +0x20 plus indirect tail-call.
    off = 0x635DF37 - 0x1000
    rel = struct.unpack("<i", data[off + 1: off + 5])[0]
    check("helper-gate tail jmp to invoke",
          0x635DF37 + 5 + rel == 0x63A88A0)
    with open(os.path.join(PACKET, "walk_invoke_gate.objdump.txt")) as f:
        wig = f.read()
    check("walk-invoke handler gate",
          "mov    0x20(%rax),%rax" in wig)
    check("walk-invoke tail-call",
          "jmp    *%rax" in wig)

    # Root children names via .rela.dyn.
    got_root = [read_cstr(data, rela[0x64DA500 + i * 40 + 0x08])
                for i in range(13)]
    check("root children names", got_root == ROOT_CHILDREN,
          ",".join(got_root))

    # Disjointness vs merged tree.
    claimed = collect_claimed(ROOT)
    overlaps = [(a, b) for (a, b) in claimed
                if any(x < b and a < y for x, y in MY_RANGES)]
    check("disjointness vs merged tree", len(overlaps) == 0,
          "%d unique claimed ranges, %d overlaps"
          % (len(claimed), len(overlaps)))

    # MANIFEST, when present.
    man = os.path.join(PACKET, "MANIFEST.sha256")
    if os.path.exists(man):
        ok = True
        with open(man) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                digest, rel = line.split(None, 1)
                path = os.path.normpath(os.path.join(PACKET, rel))
                with open(path, "rb") as fh:
                    got = hashlib.sha256(fh.read()).hexdigest()
                if got != digest:
                    ok = False
        check("MANIFEST entries", ok)

    if FAILURES:
        print("FAILURES: %d" % len(FAILURES))
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
