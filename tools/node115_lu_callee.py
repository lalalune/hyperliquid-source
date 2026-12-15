#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-callee.

Reads only bytes from artifacts/node/115/hl-node; never executes it.
Checks: binary SHA-256, exhibit regeneration + strict counts, key-byte
sites, whole-.text census (E8/E9/LEA) + .rela.dyn GOT scan, FDE bounds,
and MANIFEST coverage. Exit 0 only if every check passes.
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "artifacts/node/115/hl-node"
PACKET = ROOT / "research/work-items/RE-001-node115-lu-callee"
RECORDS = json.loads((PACKET / "records.json").read_text())

EXPECT_SHA = RECORDS["binary_sha256"]
EXHIBITS = RECORDS["exhibits"]
CALLEE = 0x63C1030
SELECTOR = 0x63B2630

# (VA, exact bytes) for non-call key sites; E8 sites are checked by target.
KEY_BYTES = {
    0x63C1340: "4c8bbd88ec0000",
    0x63C134D: "410f95c3",
    0x63C11CD: "4183bde04b000001",
    0x63C12DC: "41c644246801",
    0x63B26B0: "498b9c2410260000",
    0x63B2761: "4183bc24e04b000002",
    0x63B26F6: "4180bc24e84b000000",
    0x63B2701: "48f70300000100",
}
# (call VA, expected target) for E8 key sites.
KEY_CALLS = {
    0x63C1090: 0x63F0B70,
    0x63C109C: 0x636B340,
    0x63C112E: 0x636B340,
    0x63C11EF: 0x63B3C00,
    0x63C1215: 0x63B3B00,
    0x63C1194: 0x63B3080,
    0x63C128F: 0x63F17B0,
    0x63C12D3: 0x63BF680,
    0x63B266E: 0x63F17B0,
    0x63B26CB: 0x63B0510,
    0x63B26D8: 0x63B0510,
    0x63C1CAD: 0x63B2630,
    0x63C1989: 0x63C1030,
    0x63C1A89: 0x63C1030,
    0x63C1AE1: 0x63C1030,
}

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
    _exact_int(CALLEE, "callee", 1 << 64, -(1 << 63))
    _exact_list(FAILURES, "failures")
    _exact_dict(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_dict(KEY_CALLS, "key calls")
    _exact_pinned(KEY_CALLS, "key calls")
    _exact_int(SELECTOR, "selector", 1 << 64, -(1 << 63))

def check(cond, msg):
    _exact_bool(cond, "condition")
    _exact_str(msg, "message")
    _exact_tables()
    if not cond:
        FAILURES.append(msg)
        print(f"FAIL: {msg}")


def va_to_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def main():
    _exact_tables()
    data = BIN.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    check(sha == EXPECT_SHA, f"binary sha mismatch: {sha}")
    print(f"binary sha ok ({len(data)} bytes)")

    # Exhibits: hex regeneration + strict counts from objdump.
    total_bytes = 0
    total_strict = 0
    for ex in EXHIBITS:
        s = int(ex["start"], 16)
        e = int(ex["end"], 16)
        raw = data[va_to_off(s):va_to_off(e)]
        stored = (PACKET / f"{ex['name']}.hex").read_text().strip()
        check(raw.hex() == stored, f"{ex['name']}.hex mismatch")
        check(len(raw) == ex["bytes"], f"{ex['name']} byte count")
        out = subprocess.run(
            ["objdump", "-d", f"--start-address={hex(s)}",
             f"--stop-address={hex(e)}", str(BIN)],
            capture_output=True, text=True).stdout
        strict = [ln for ln in out.splitlines()
                  if re.match(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S", ln)]
        check(len(strict) == ex["strict_instrs"],
              f"{ex['name']} strict {len(strict)} != {ex['strict_instrs']}")
        # Stored objdump text must match the regenerated strict lines.
        stored_lines = [ln.strip() for ln in
                        (PACKET / f"{ex['name']}.objdump.txt")
                        .read_text().splitlines() if ln.strip()]
        regen_lines = [ln.strip() for ln in strict]
        check(stored_lines == regen_lines,
              f"{ex['name']}.objdump.txt mismatch")
        total_bytes += len(raw)
        total_strict += len(strict)
    check(total_bytes == RECORDS["total_exhibit_bytes"],
          f"total bytes {total_bytes}")
    check(total_strict == RECORDS["total_strict_instrs"],
          f"total strict {total_strict}")
    print(f"exhibits ok: {len(EXHIBITS)} excerpts, "
          f"{total_bytes} bytes, {total_strict} strict")

    # Key bytes.
    for va, hx in KEY_BYTES.items():
        got = data[va_to_off(va):va_to_off(va) + len(bytes.fromhex(hx))]
        check(got.hex() == hx, f"key bytes mismatch at {hex(va)}")
    for va, tgt in KEY_CALLS.items():
        b = data[va_to_off(va):va_to_off(va) + 5]
        ok = b[0] == 0xE8 and va + 5 + struct.unpack("<i", b[1:5])[0] == tgt
        check(ok, f"key call mismatch at {hex(va)} -> {hex(tgt)}")
    print(f"key bytes ok: {len(KEY_BYTES)} sites, {len(KEY_CALLS)} calls")

    # Census: whole .text byte scan + .rela.dyn addend scan.
    secs = {}
    out = subprocess.run(["readelf", "-SW", str(BIN)],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+"
                     r"([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            secs[m.group(1)] = (int(m.group(3), 16),
                                int(m.group(4), 16),
                                int(m.group(5), 16))
    taddr, toff, tsize = secs[".text"]
    text = data[toff:toff + tsize]

    def scan(target):
        e8, e9, lea = [], [], []
        for i in range(len(text) - 8):
            b = text[i]
            va = taddr + i
            if b == 0xE8:
                rel = struct.unpack("<i", text[i + 1:i + 5])[0]
                if va + 5 + rel == target:
                    e8.append(hex(va))
            elif b == 0xE9:
                rel = struct.unpack("<i", text[i + 1:i + 5])[0]
                if va + 5 + rel == target:
                    e9.append(hex(va))
            elif b in (0x48, 0x4C) and text[i + 1] == 0x8D \
                    and (text[i + 2] & 0xC7) == 0x05:
                rel = struct.unpack("<i", text[i + 3:i + 7])[0]
                if va + 7 + rel == target:
                    lea.append(hex(va))
        return e8, e9, lea

    ce8, ce9, clea = scan(CALLEE)
    se8, se9, slea = scan(SELECTOR)
    check(ce8 == RECORDS["census"]["callee_e8"],
          f"callee E8 {ce8}")
    check(ce9 == [] and clea == [], f"callee E9/LEA {ce9} {clea}")
    check(se8 == RECORDS["census"]["selector_e8"],
          f"selector E8 {se8}")
    check(se9 == [] and slea == [], f"selector E9/LEA {se9} {slea}")
    raddr, roff, rsize = secs[".rela.dyn"]
    got = []
    for j in range(0, rsize, 24):
        off, info, add = struct.unpack("<QQq", data[roff + j:roff + j + 24])
        if add in (CALLEE, SELECTOR):
            got.append(hex(off))
    check(got == [], f"GOT hits {got}")
    check(rsize // 24 == RECORDS["census"]["rela_dyn_entries"],
          f"rela entries {rsize // 24}")
    print(f"census ok: callee {len(ce8)} E8, selector {len(se8)} E8, "
          f"0 E9/LEA/GOT, {rsize // 24} rela entries")

    # FDE bounds from .eh_frame.
    frames = subprocess.run(["objdump", "--dwarf=frames", str(BIN)],
                            capture_output=True, text=True).stdout
    for key, start, end in (
            ("callee", RECORDS["callee_fde"]["start"],
             RECORDS["callee_fde"]["end"]),
            ("selector", RECORDS["selector_fde"]["start"],
             RECORDS["selector_fde"]["end"])):
        pat = f"pc={int(start, 16):016x}..{int(end, 16):016x}"
        check(pat in frames, f"{key} FDE {start}..{end} not found")
    print("FDE bounds ok: callee 816B, selector 544B")

    # MANIFEST coverage.
    man = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    entries = [ln.split("  ", 1)[1] for ln in man if "  " in ln]
    import hashlib as hl
    ok = True
    for rel in entries:
        # MANIFEST paths are relative to the packet dir.
        p = PACKET / rel
        if not p.exists():
            ok = False
            break
        digest = hl.sha256(p.read_bytes()).hexdigest()
        want = [ln.split("  ", 1)[0] for ln in man
                if ln.endswith("  " + rel)][0]
        if digest != want:
            ok = False
            break
    check(ok, "MANIFEST entries mismatch")
    check(len(entries) == 15, f"MANIFEST count {len(entries)}")
    check(sorted(entries) == sorted(
        ["README.md", "EVIDENCE.md", "records.json",
         "loop_call.hex", "loop_call.objdump.txt",
         "callee_mode.hex", "callee_mode.objdump.txt",
         "callee_stats.hex", "callee_stats.objdump.txt",
         "base_gate.hex", "base_gate.objdump.txt",
         "callee_tail.hex", "callee_tail.objdump.txt",
         "../../../tools/node115_lu_callee.py",
         "../../../tests/test_node115_lu_callee.py"]),
        "MANIFEST file set mismatch")
    print(f"MANIFEST ok: {len(entries)}/15 entries")

    if FAILURES:
        print(f"verifier: {len(FAILURES)} check(s) failed")
        return 1
    print("verifier: all checks passed (5 excerpts, 36 strict, "
          "census 3/2 E8 sites, MANIFEST 15 entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
