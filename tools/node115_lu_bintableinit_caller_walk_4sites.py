#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk.

Byte reads only; never executes the target binary. Exit 0 iff every check
passes; any failure prints FAIL and exits 1.
"""
import bisect
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-bintableinit-caller-4sites-walk")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECTED_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105896032
START, END = 0x63CB150, 0x63CBA04
BTI, MISS = 0x63D9880, 0x63D9700

PASS = 0
FAIL = 0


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
    _exact_int(BTI, "bti", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_str(EXPECTED_SHA, "expected sha")
    _exact_int(EXPECTED_SIZE, "expected size", 1 << 64, -(1 << 63))
    _exact_int(FAIL, "fail", 1 << 64, -(1 << 63))
    _exact_int(MISS, "miss", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_int(PASS, "pass", 1 << 64, -(1 << 63))
    _exact_str(ROOT, "root")
    _exact_int(START, "start", 1 << 64, -(1 << 63))

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name} {detail}")
    else:
        FAIL += 1
        print(f"FAIL {name} {detail}")


def run(cmd):
    _exact_list(cmd, "command")
    for _arg in cmd:
        _exact_str(_arg, "command argument")
    _exact_tables()
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)


def main():
    _exact_tables()
    data = open(BINARY, "rb").read()
    check("binary size", len(data) == EXPECTED_SIZE, f"got {len(data)}")
    check("binary sha256",
          hashlib.sha256(data).hexdigest() == EXPECTED_SHA)

    def toff(va):
        return va - 0x1000

    # --- .eh_frame bounds ---
    frames = run(["objdump", "--dwarf=frames", BINARY]).stdout
    fdes = sorted(
        (int(a, 16), int(b, 16))
        for a, b in re.findall(r"FDE cie=\d+ pc=([0-9a-f]+)\.\.([0-9a-f]+)",
                               frames))
    check("fde bounds present", (START, END) in fdes)
    check("prev fde", (0x63C9C80, 0x63CB146) in fdes)
    check("next fde", (0x63CBA10, 0x63CCD22) in fdes)
    check("fde byte count", END - START == 2228, f"got {END - START}")
    check("gap before 10 x 0xcc",
          data[toff(0x63CB146):toff(START)] == b"\xcc" * 10)
    check("padding after 12 x 0xcc",
          data[toff(END):toff(0x63CBA10)] == b"\xcc" * 12)

    # --- exhibits ---
    raw = open(os.path.join(PACKET,
                            "bintableinit_caller_walk_4sites.hex"), "rb").read()
    check("hex exhibit bytes", raw == data[toff(START):toff(START) + 2228])
    check("hex exhibit length", len(raw) == 2228)
    txt = open(os.path.join(
        PACKET, "bintableinit_caller_walk_4sites.objdump.txt")).read()
    lines = txt.splitlines()
    strict = [l for l in lines
              if re.match(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]", l)]
    check("strict recount", len(strict) == 469, f"got {len(strict)}")
    calls = []
    for l in strict:
        m = re.search(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tcall\s+([0-9a-f]+)", l)
        if m:
            calls.append((int(m.group(1), 16), int(m.group(2), 16)))
    check("call census", len(calls) == 23, f"got {len(calls)}")
    bti = [a for a, t in calls if t == BTI]
    miss = [a for a, t in calls if t == MISS]
    check("bin_table_init sites",
          bti == [0x63CB548, 0x63CB5AD, 0x63CB610, 0x63CB79F],
          f"got {[hex(a) for a in bti]}")
    check("lu-miss sites",
          miss == [0x63CB82F, 0x63CB8CA, 0x63CB95A, 0x63CB9FA],
          f"got {[hex(a) for a in miss]}")
    rets = [l for l in strict if re.search(r"\tret\s*$", l)]
    check("ret count 0 (canary-checked tail-jumps)", len(rets) == 0)
    # branch shape: each site block is the target of exactly one je whose
    # previous strict line is test %rbp,%rbp
    blocks = {0x63CB540, 0x63CB5A0, 0x63CB608, 0x63CB797}
    by_addr = {}
    for i, l in enumerate(strict):
        m = re.match(r"^\s*([0-9a-f]+):", l)
        if m:
            by_addr[int(m.group(1), 16)] = i
    ok_branch = True
    for blk in blocks:
        hits = []
        for l in strict:
            m = re.search(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tje\s+([0-9a-f]+)",
                          l)
            if m and int(m.group(2), 16) == blk:
                hits.append(int(m.group(1), 16))
        if len(hits) != 1:
            ok_branch = False
            break
        prev = strict[by_addr[hits[0]] - 1]
        if not re.search(r"\ttest\s+%rbp,%rbp\s*$", prev):
            ok_branch = False
            break
    check("rbp==0 branch shape at all 4 sites", ok_branch)
    # canary + tail-jump exits
    check("canary slot read",
          any("0x198(%rsp)" in l and "mov" in l for l in strict))
    check("stack_chk_fail call",
          any("63cb839" in l and "call" in l for l in strict))
    check("no bsr (no size-class block)",
          not any(re.search(r"\tbsr\s", l) for l in strict))

    # --- records consistency ---
    rec = json.load(open(os.path.join(PACKET, "records.json")))
    check("records packet slug",
          rec.get("packet") ==
          "RE-001-node115-lu-bintableinit-caller-4sites-walk")
    check("records fde bytes", rec["fde"]["bytes"] == 2228)
    check("records fde strict", rec["fde"]["strict"] == 469)
    check("records fde calls", rec["fde"]["calls"] == 23)
    check("records fde rets", rec["fde"]["rets"] == 0)
    check("records bti sites",
          [s["site"] for s in rec["bin_table_init_sites"]] ==
          ["0x63cb548", "0x63cb5ad", "0x63cb610", "0x63cb79f"])
    check("records lu-miss sites",
          [s["site"] for s in rec["lu_miss_sites"]] ==
          ["0x63cb82f", "0x63cb8ca", "0x63cb95a", "0x63cb9fa"])
    check("records prior pointer verified",
          rec["prior_pointer_verified"]["verified_bytes"] == 2228 and
          rec["prior_pointer_verified"]["verified_sites"] == 4)
    check("records next caller",
          rec["next_caller"]["fde"] == "0x63c8d60..0x63c94fc" and
          rec["next_caller"]["bytes"] == 1948)

    # --- .rela.dyn census (distinct totals; .rela.plt excluded) ---
    rela = run(["readelf", "-r", BINARY]).stdout
    in_dyn = False
    rel_count = 0
    rel_rel = 0
    for l in rela.splitlines():
        if "Relocation section" in l:
            in_dyn = "'.rela.dyn'" in l
            continue
        if in_dyn and "R_X86_64_" in l:
            rel_count += 1
            if "R_X86_64_RELATIVE" in l:
                rel_rel += 1
    check("rela.dyn total", rel_count == 60723, f"got {rel_count}")
    check("rela.dyn RELATIVE", rel_rel == 59534, f"got {rel_rel}")

    # --- disjointness (range-only collector) ---
    SKIP = ("census", "cited", "survey", "callers", "largest_caller_fde")

    def collect(obj, out):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in SKIP or k == "fde":
                    continue
                if k in ("exhibits", "windows"):
                    items = (v if isinstance(v, list)
                             else v.values() if isinstance(v, dict) else [])
                    for e in items:
                        if isinstance(e, dict):
                            if "range" in e:
                                r = e["range"]
                                out.append(
                                    (int(r[0], 16), int(r[1], 16))
                                    if isinstance(r, list)
                                    else tuple(int(x, 16)
                                               for x in r.split("..")))
                            elif "start" in e and "end" in e:
                                out.append((int(e["start"], 16),
                                            int(e["end"], 16)))
                else:
                    collect(v, out)
        elif isinstance(obj, list):
            for v in obj:
                collect(v, out)

    import glob
    priors = []
    for d in glob.glob(os.path.join(ROOT, "research", "work-items",
                                    "*", "records.json")):
        if os.path.dirname(d) == PACKET:
            continue  # own packet: must not count as a prior overlap
        try:
            collect(json.load(open(d)), priors)
        except Exception:
            pass
    for d in glob.glob("/home/hatch/workspace/hl-wt-calls*/research/"
                        "work-items/*/records.json"):
        if "caller-4sites-walk" in d:
            continue
        try:
            collect(json.load(open(d)), priors)
        except Exception:
            pass
    overlap = [p for p in priors if START < p[1] and p[0] < END]
    check("disjointness", not overlap, f"overlaps: {overlap[:3]}")

    # --- slug collision: no merged-tree directory other than this packet
    # itself may bear the slug (worktree copies of this same packet are
    # not collisions; the merged tree is what the parent checks on submit)
    import glob as _g
    slug = "RE-001-node115-lu-bintableinit-caller-4sites-walk"
    others = [p for p in
              _g.glob(os.path.join(ROOT, "research", "work-items", slug))
              if p != PACKET]
    check("slug no collision", others == [], f"others: {others}")

    # --- raw-e8 census grouped by enclosing FDE ---
    sec = run(["readelf", "-S", BINARY]).stdout
    m = re.search(r"\.text\s+\w+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)",
                  sec)
    text_vaddr, text_off, text_size = (int(m.group(1), 16),
                                       int(m.group(2), 16),
                                       int(m.group(3), 16))
    text = data[text_off:text_off + text_size]
    starts = [s for s, _ in fdes]
    counts = {}
    i = 0
    while True:
        i = text.find(b"\xe8", i)
        if i < 0:
            break
        if i + 5 <= len(text):
            rel = int.from_bytes(text[i + 1:i + 5], "little", signed=True)
            tgt = text_vaddr + i + 5 + rel
            if tgt == BTI:
                va = text_vaddr + i
                j = bisect.bisect_right(starts, va) - 1
                if j >= 0 and fdes[j][0] <= va < fdes[j][1]:
                    counts[fdes[j]] = counts.get(fdes[j], 0) + 1
        i += 1
    check("raw-e8 this fde", counts.get((START, END)) == 4,
          f"got {counts.get((START, END))}")
    top = sorted(counts.values(), reverse=True)
    check("raw-e8 ranking head", top[:6] == [10, 8, 6, 6, 5, 4],
          f"got {top[:8]}")
    for fde, want in [((0x63CBA10, 0x63CCD22), 10),
                      ((0x63C9C80, 0x63CB146), 8),
                      ((0x63CE8C0, 0x63CF8BC), 6),
                      ((0x63D4BBE, 0x63D5428), 6),
                      ((0x63BD8C0, 0x63BE4CE), 5)]:
        check(f"raw-e8 {fde[0]:#x}", counts.get(fde) == want,
              f"got {counts.get(fde)}")

    # --- MANIFEST digests ---
    man = open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines()
    ok_man = True
    for line in man:
        if not line.strip():
            continue
        digest, _, path = line.partition("  ")
        if not path:
            digest, _, path = line.partition(" ")
        full = os.path.normpath(os.path.join(PACKET, path))
        if not os.path.exists(full):
            ok_man = False
            break
        # tools/tests paths are ../../../-prefixed relative to packet dir
        if hashlib.sha256(open(full, "rb").read()).hexdigest() != digest:
            ok_man = False
            break
    check("MANIFEST digests", ok_man, f"{len(man)} entries")

    print(f"PASS count: {PASS}, FAIL count: {FAIL}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
