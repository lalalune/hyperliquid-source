#!/usr/bin/env python3
"""Static verifier for packet #276: the second bin_table_init caller FDE.

Byte reads only; never executes the binary. Checks, in order:
 1. target binary size + SHA-256
 2. .eh_frame FDE bounds for 0x63c9c80..0x63cb146, padding 10 to the
    next FDE 0x63cb150, gap 0 from the previous FDE 0x63c9650..0x63c9c80
 3. exhibit .hex bytes equal the binary slice (VA - 0x1000)
 4. strict mnemonic-line recount == 1179
 5. objdump-mnemonic call census: bin_table_init x8 (sole arg rdi = r12),
    lu-miss handler x8 (rdi rbp, rsi 0x6511a00, r8 1, r9 0),
    0x63637f0 / 0x63bd6c0 / 0x6363260 / 0x63d3080 x1 each (call),
    one __stack_chk_fail call; total 21 calls
 6. no ret in the FDE; 3 canary checks all jumping to the shared
    0x63cb0e5 __stack_chk_fail block; 3 tail-jump epilogues
 7. r12 provenance: lea 0x20(%rsp),%r12 at entry paths
 8. disjointness of the window against every prior claimed range
    (range-only collector; census/cited/survey metadata excluded)
 9. raw-e8 census for target 0x63d9880: this FDE 8, #275 FDE 10,
    no other FDE above 6 (so second place by sites is strict)
"""
import hashlib
import json
import os
import re
import struct
import sys
from glob import glob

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
    _exact_str(ROOT, "root")
    _exact_str(PACKET_DIR, "packet dir")
    _exact_str(BIN, "bin")
    _exact_str(REC, "rec")
    _exact_str(HEX, "hex")
    _exact_str(OBJ, "obj")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(BIN_TABLE_INIT, "bin table init", 1 << 64, -(1 << 63))
    _exact_int(LU_MISS, "lu miss", 1 << 64, -(1 << 63))
    _exact_int(EXPECT_BYTES, "expect bytes", 1 << 64, -(1 << 63))
    _exact_int(EXPECT_STRICT, "expect strict", 1 << 64, -(1 << 63))

def ok(cond, msg):
    _exact_bool(cond, "condition")
    _exact_str(msg, "message")
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def fail(msg):
    _exact_str(msg, "message")
    ok(False, msg)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET_DIR = os.path.join(ROOT, "research", "work-items",
                          "RE-001-node115-lu-bintableinit-caller-8sites")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
REC = os.path.join(PACKET_DIR, "records.json")
HEX = os.path.join(PACKET_DIR, "bintableinit_caller_8sites.hex")
OBJ = os.path.join(PACKET_DIR, "bintableinit_caller_8sites.objdump.txt")

START, END = 0x63C9C80, 0x63CB146
BIN_TABLE_INIT = 0x63D9880
LU_MISS = 0x63D9700
EXPECT_BYTES = END - START
EXPECT_STRICT = 1179
_exact_tables()

data = open(BIN, "rb").read()
ok(len(data) == 105896032, "binary size 105896032, got %d" % len(data))
ok(hashlib.sha256(data).hexdigest() ==
   "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
   "binary SHA-256")

# --- .eh_frame FDE bounds (PC-relative sdata4, fixed 4-byte range) ---
EH_OFF = 0xCA6ED8
EH_VMA = 0xCA6ED8
eh = data[EH_OFF:EH_OFF + 0x1100000]
off = 0
fdes = {}
while off < len(eh) - 8:
    ln = struct.unpack_from("<I", eh, off)[0]
    if ln in (0, 0xFFFFFFFF):
        break
    cie_id = struct.unpack_from("<I", eh, off + 4)[0]
    if cie_id != 0:
        init = struct.unpack_from("<i", eh, off + 8)[0]
        rng = struct.unpack_from("<I", eh, off + 12)[0]
        pc = EH_VMA + off + 8 + init
        fdes[pc] = pc + rng
    off += 4 + ln
ok(fdes.get(START) == END, ".eh_frame FDE 0x63c9c80..0x63cb146, got %s" %
   (hex(fdes.get(START, 0)) if START in fdes else "missing"))
ok(fdes.get(BIN_TABLE_INIT) == 0x63D9A64, "bin_table_init FDE end 0x63d9a64")
ok(fdes.get(LU_MISS) == 0x63D987B, "lu-miss FDE end 0x63d987b")
starts = sorted(fdes)
import bisect
nxt = starts[bisect.bisect_right(starts, END - 1)]
ok(nxt == 0x63CB150, "next FDE 0x63cb150, got %s" % hex(nxt))
ok(nxt - END == 10, "padding to next FDE == 10")
prev_end = max(e for e in fdes.values() if e <= START)
ok(prev_end == START, "previous FDE ends at START (gap 0), got %s" % hex(prev_end))

# --- exhibit bytes ---
raw = open(HEX, "rb").read()
ok(len(raw) == EXPECT_BYTES, "hex size %d, got %d" % (EXPECT_BYTES, len(raw)))
ok(raw == data[START - 0x1000:START - 0x1000 + EXPECT_BYTES],
   "hex bytes equal binary slice")

# --- objdump parse ---
lines = open(OBJ).read().splitlines()
ins = []
for line in lines:
    m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(\S+)(?:\s+(.*))?", line)
    if m:
        ins.append((int(m.group(1), 16), m.group(3), (m.group(4) or "").strip()))
strict = 0
for line in lines:
    if re.match(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]", line):
        strict += 1
ok(strict == EXPECT_STRICT, "strict recount %d, got %d" % (EXPECT_STRICT, strict))
ok(all(START <= a < END for a, _, _ in ins), "all instructions inside FDE")

calls = [(i, a, op) for i, (a, mn, op) in enumerate(ins) if mn == "call"]
from collections import Counter
targets = Counter()
for _, _, op in calls:
    m = re.match(r"([0-9a-f]+)", op)
    targets[m.group(1) if m else op] += 1
ok(len(calls) == 21, "total calls == 21, got %d" % len(calls))
ok(targets["63d9880"] == 8, "bin_table_init calls == 8, got %d" % targets["63d9880"])
ok(targets["63d9700"] == 8, "lu-miss calls == 8, got %d" % targets["63d9700"])
ok(targets["63637f0"] == 1, "63637f0 call == 1")
ok(targets["63d3080"] == 1, "63d3080 call == 1")
ok(targets["63bd6c0"] == 1, "63bd6c0 call == 1")
ok(targets["6363260"] == 1, "6363260 call == 1")
ok(targets["63f0d70"] == 1, "stack_chk_fail == 1")
ok(sum(1 for _, mn, _ in ins if mn == "ret") == 0, "no ret in FDE")

# bin_table_init arg pattern: mov %r12,%rdi within 5 preceding instructions
bti_sites = [a for _, a, op in calls if op.startswith("63d9880")]
for site in bti_sites:
    idx = next(i for i, (a, _, _) in enumerate(ins) if a == site)
    window = ins[max(0, idx - 5):idx]
    good = any(mn == "mov" and op == "%r12,%rdi" for _, mn, op in window)
    ok(good, "bin_table_init site %s arg rdi = r12" % hex(site))

# lu-miss arg pattern within 12 preceding instructions
for site in [a for _, a, op in calls if op.startswith("63d9700")]:
    idx = next(i for i, (a, _, _) in enumerate(ins) if a == site)
    window = ins[max(0, idx - 12):idx]
    wtext = " ".join("%s %s" % (mn, op) for _, mn, op in window)
    ok("6511a00" in wtext and "mov $0x1,%r8d" in wtext
       and "xor %r9d,%r9d" in wtext and "mov %rbp,%rdi" in wtext,
       "lu-miss site %s arg pattern" % hex(site))

# canary checks + shared fail block + tail jumps
canary = [(i, a) for i, (a, mn, op) in enumerate(ins)
          if mn == "sub" and op == "%fs:0x28,%rax"]
ok(len(canary) == 3, "canary checks == 3, got %d" % len(canary))
for i, a in canary:
    nxt_ins = ins[i + 1]
    ok(nxt_ins[1] == "jne" and nxt_ins[2].startswith("63cb0e5"),
       "canary check %s jumps to 63cb0e5" % hex(a))
jmps = [(a, op) for a, mn, op in ins if mn == "jmp"]
for tgt in ("63637f0", "63bd6c0", "6363260"):
    ok(sum(1 for _, op in jmps if op.startswith(tgt)) == 1,
       "tail jmp to %s == 1" % tgt)
lea_r12 = [a for a, mn, op in ins
           if mn == "lea" and op == "0x20(%rsp),%r12"]
ok(len(lea_r12) == 2, "lea 0x20(%%rsp),%%r12 == 2, got %d" % len(lea_r12))
# lock-prefixed lines carry mnemonic 'lock' with the real op in operands;
# count raw lines containing 'lock sub' on +0x38 instead
lock_lines = [l for l in lines if "lock sub" in l and "0x38(" in l]
ok(len(lock_lines) == 2, "lock sub on +0x38 == 2, got %d" % len(lock_lines))
text = "\n".join(lines)


def has_ins(mn, prefix):
    _exact_str(mn, "mnemonic")
    _exact_str(prefix, "prefix")
    return any(m == mn and op.startswith(prefix) for _, m, op in ins)


ok(has_ins("shr", "$0x1a,") and has_ins("and", "$0xf0,"),
   "top index (key>>0x1a)&0xf0")
ok(has_ins("shr", "$0x9,") and has_ins("and", "$0x1ffff8,"),
   "second level (key>>9)&0x1ffff8")
ok("65096c0" in text, "leaf table 0x65096c0 referenced")
ok("6727a00" in text, "second table 0x6727a00 referenced")
ok(has_ins("shr", "$0x30,") and has_ins("cmp", "$0x23,"),
   "leaf>>0x30 vs 0x23 gate")
ok("67144a0" in text, "global pointer 0x67144a0 referenced")

# --- records.json consistency ---
rec = json.load(open(REC))
ok(rec["exhibits"][0]["bytes"] == EXPECT_BYTES, "records bytes")
ok(rec["exhibits"][0]["strict"] == EXPECT_STRICT, "records strict")
ok(rec["fde"]["start"] == "0x63c9c80" and rec["fde"]["end"] == "0x63cb146",
   "records fde range")
ok(len(rec["call_census"]["bin_table_init"]["sites"]) == 8, "records bti sites")
ok(len(rec["call_census"]["lu_miss_handler"]["sites"]) == 8, "records miss sites")
ok(rec["call_census"]["bin_table_init"]["sites"] ==
   [hex(s) for s in bti_sites], "records bti sites match objdump")
ok(rec["call_census"]["lu_miss_handler"]["sites"] ==
   [hex(s) for s in [a for _, a, op in calls if op.startswith("63d9700")]],
   "records miss sites match objdump")

# --- disjointness ---
SKIP_SUB = ("cited", "census", "survey")
SKIP_EXACT = ("callers", "largest_caller_fde", "fde")


def hx(v):
    if type(v) is int:
        _exact_int(v, "value", 1 << 128, -(1 << 128))
    elif type(v) is not str:
        raise ValueError("value must be exact text or an exact integer")
    return v if isinstance(v, int) else int(v, 16)


def collect(obj, out):
    _exact_list(out, "out")
    if isinstance(obj, (dict, list)) and type(obj) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_EXACT or any(s in k for s in SKIP_SUB):
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else (
                    v.values() if isinstance(v, dict) else [])
                for e in items:
                    if isinstance(e, dict):
                        if "range" in e:
                            r = e["range"]
                            out.append((hx(r[0]), hx(r[1])) if isinstance(r, list)
                                       else tuple(int(x, 16) for x in r.split("..")))
                        elif "start" in e and "end" in e:
                            out.append((hx(e["start"]), hx(e["end"])))
            else:
                collect(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect(v, out)


roots = os.environ.get("HL276_PRIOR_ROOTS")
if roots:
    dirs = [os.path.join(r, "records.json") for r in roots.split(",")]
else:
    dirs = glob(os.path.join(ROOT, "research", "work-items", "*",
                             "records.json"))
    dirs += glob("/home/hatch/workspace/hl-wt-calls*/research/work-items/*"
                 "/records.json")
priors = []
for d in dirs:
    if "bintableinit-caller-8sites" in d:
        continue
    try:
        collect(json.load(open(d)), priors)
    except Exception:
        pass
bad = [(p) for p in priors if START < p[1] and p[0] < END]
ok(not bad, "window disjoint from %d prior ranges, overlaps %s" %
   (len(priors), bad[:3]))
for name, lo, hi in [("packet #232 merged FDE", 0x63B8820, 0x63B8D85),
                     ("packet #252 r28_wait", 0x63EC890, 0x63EC8A3),
                     ("packet #215 handler", 0x63D9700, 0x63D987B),
                     ("packet #261 tcache", 0x63721C0, 0x6372246),
                     ("packet #261 opt_prof", 0x63737C0, 0x6373846),
                     ("packet #262 bin_table_init", 0x63D9880, 0x63D9A64),
                     ("packet #269 xmalloc", 0x6378090, 0x637809A),
                     ("packet #261 0x634ebb0", 0x634EBB0, 0x634ECCD),
                     ("packet #275 caller FDE", 0x63CBA10, 0x63CCD22)]:
    ok(START >= hi or lo >= END, "window disjoint from %s" % name)

# --- raw-e8 census for bin_table_init target ---
census = {}
for pc, end in fdes.items():
    n = 0
    base = pc - 0x1000
    seg = data[base:base + (end - pc)]
    for i in range(len(seg) - 5):
        if seg[i] == 0xE8:
            rel = struct.unpack_from("<i", seg, i + 1)[0]
            if pc + i + 5 + rel == BIN_TABLE_INIT:
                n += 1
    if n:
        census[pc] = n
ok(census.get(START) == 8, "raw census this FDE == 8, got %s" %
   census.get(START))
ok(census.get(0x63CBA10) == 10, "raw census #275 FDE == 10")
others = [n for pc, n in census.items() if pc not in (START, 0x63CBA10)]
ok(not others or max(others) <= 6,
   "no other FDE above 6 raw candidates, max %s" % (max(others) if others else 0))

print("PASS: %d FAIL: %d" % (PASS, FAIL))
sys.exit(0 if FAIL == 0 else 1)
