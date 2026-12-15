#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-mutexes-reset.

Byte reads only; never executes the node binary. Checks:
  1. binary size + SHA-256
  2. dispatcher FDE bytes, entry endbr64, strict mnemonic count
  3. tree-node file bytes + runtime fields via .rela.dyn addends
  4. index arithmetic for path [11, 8, 9]
  5. sweep/dispatcher censuses (E8/E9 scans, rela addend scans)
  6. disjointness vs the merged tree (excluding self and
     census/cited-only metadata subtrees)
  7. MANIFEST.sha256 entries, when the manifest exists
Exit 0 only when every check passes.
"""

import hashlib
import json
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items", "RE-001-node115-lu-mutexes-reset")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032

DISP_START, DISP_END = 0x63A8FF0, 0x63A93BA
NODES = {
    "node_root": (0x64DA4C0, [1, 0x4376FD, 13, 0x64DA500, 0]),
    "node_stats": (0x64DA6B8, [1, 0x44869A, 11, 0x64DAAA0, 0]),
    "node_mutexes": (0x64DABE0, [1, 0x4385FA, 10, 0x64DAC60, 0]),
    "node_reset": (0x64DADC8, [1, 0x440C22, 0, 0, 0x63A5BF0]),
}
EXPECT_STRICT = 232
EXPECT_E8 = {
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
MY_RANGES = [
    (DISP_START, DISP_END),
    (0x64DA4C0, 0x64DA4E8),
    (0x64DA6B8, 0x64DA6E0),
    (0x64DABE0, 0x64DAC08),
    (0x64DADC8, 0x64DADF0),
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
    _exact_int(DISP_END, "disp end", 1 << 64, -(1 << 63))
    _exact_int(DISP_START, "disp start", 1 << 64, -(1 << 63))
    _exact_set(EXPECT_E8, "expect e8")
    _exact_pinned(EXPECT_E8, "expect e8")
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_int(EXPECT_STRICT, "expect strict", 1 << 64, -(1 << 63))
    _exact_list(FAILURES, "failures")
    _exact_list(MY_RANGES, "my ranges")
    _exact_pinned(MY_RANGES, "my ranges")
    _exact_dict(NODES, "nodes")
    _exact_pinned(NODES, "nodes")
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "condition")
    _exact_value(detail, "detail")
    print(("%s %s %s" % ("PASS" if ok else "FAIL", name, detail)).strip())
    if not ok:
        FAILURES.append(name)


def read_binary():
    with open(BINARY, "rb") as f:
        return f.read()


def parse_rela(data):
    _exact_image_data(data)
    off0, size = 0x6BE8, 0x163CC8
    rela = {}
    for i in range(size // 24):
        o, _info, add = struct.unpack(
            "<QQq", data[off0 + i * 24: off0 + i * 24 + 24])
        rela[o] = add
    return rela


def runtime_value(data, rela, va):
    _exact_image_data(data)
    _exact_rel(rela, "rela")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    if va in rela:
        return rela[va]
    return struct.unpack("<Q", data[va - 0x2000: va - 0x2000 + 8])[0]


def strict_count(objdump_path):
    _exact_str(objdump_path, "objdump_path")
    pat = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")
    n = 0
    with open(objdump_path) as f:
        for line in f:
            if pat.match(line):
                n += 1
    return n


def collect_claimed(root):
    """Recursive range+fde collector over records.json files.

    Excludes census and cited-only metadata subtrees; deduplicates
    by real path; excludes this packet's own directory.
    """
    _exact_str(root, "root")
    import glob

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

    # Dispatcher exhibit bytes.
    disp = data[DISP_START - 0x1000: DISP_END - 0x1000]
    with open(os.path.join(PACKET, "dispatcher.hex"), "rb") as f:
        check("dispatcher.hex bytes", f.read() == disp,
              "%d bytes" % len(disp))
    check("dispatcher entry endbr64", disp[:4] == bytes.fromhex("f30f1efa"))
    check("dispatcher strict count",
          strict_count(os.path.join(PACKET, "dispatcher.objdump.txt"))
          == EXPECT_STRICT, str(EXPECT_STRICT))

    # Tree-node exhibits: file bytes + runtime fields.
    rela = parse_rela(data)
    for name, (va, fields) in NODES.items():
        with open(os.path.join(PACKET, name + ".hex"), "rb") as f:
            raw = f.read()
        check(name + ".hex bytes",
              raw == data[va - 0x2000: va - 0x2000 + 40])
        got = [runtime_value(data, rela, va + k * 8) for k in range(5)]
        check(name + " runtime fields", got == fields,
              " ".join("%#x" % g for g in got))

    # Index arithmetic.
    check("index 11 root->stats", 0x64DA500 + 11 * 0x28 == 0x64DA6B8)
    check("index 8 stats->mutexes", 0x64DAAA0 + 8 * 0x28 == 0x64DABE0)
    check("index 9 mutexes->reset", 0x64DAC60 + 9 * 0x28 == 0x64DADC8)

    # Censuses: E8/E9 scans + rela addend scans.
    base_va, base_off = 0x1419300, 0x1418300
    text = data[base_off: base_off + 0x4FD7700]
    e8_disp, e9_disp, e8_sweep, e9_sweep = set(), set(), set(), set()
    for i in range(len(text) - 5):
        op = text[i]
        if op not in (0xE8, 0xE9):
            continue
        rel = struct.unpack("<i", text[i + 1: i + 5])[0]
        tgt = base_va + i + 5 + rel
        site = base_va + i
        if tgt == DISP_START:
            (e8_disp if op == 0xE8 else e9_disp).add(site)
        elif tgt == 0x63A5BF0:
            (e8_sweep if op == 0xE8 else e9_sweep).add(site)
    check("dispatcher E8 census", e8_disp == EXPECT_E8,
          "%d sites" % len(e8_disp))
    check("dispatcher E9 census", len(e9_disp) == 0)
    check("sweep E8 census", len(e8_sweep) == 0)
    check("sweep E9 census", len(e9_sweep) == 0)
    sweep_slots = [o for o, a in rela.items() if a == 0x63A5BF0]
    check("sweep rela.dyn slots", sweep_slots == [0x64DADE8],
          ",".join("%#x" % s for s in sweep_slots))
    disp_slots = [o for o, a in rela.items() if a == DISP_START]
    check("dispatcher rela.dyn slots", disp_slots == [])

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
                    print("FAIL manifest entry %s" % rel)
        check("MANIFEST entries", ok)
    else:
        print("SKIP MANIFEST entries (not yet packaged)")

    if FAILURES:
        print("FAILED: %s" % ", ".join(FAILURES))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
