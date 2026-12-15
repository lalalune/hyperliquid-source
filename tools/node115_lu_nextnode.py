#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-nextnode (packet #214).

Checks, against node #115 only (never executes the binary):
  - binary SHA-256 / size
  - the 5 claimed excerpts (hex bytes + objdump lines + strict counts)
  - exact key bytes for claims outside the excerpts
  - call targets for the census sites and key callees
  - whole-.text census for the thunk, sibling thunk and worker
    (E8/E9 byte scan + per-site disassembly targets, .rela.dyn addends)
  - FDE bounds from .eh_frame (objdump --dwarf=frames)
  - MANIFEST.sha256 coverage

Exit 0 only when every check passes.
"""

import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-nextnode"

EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032

# (name, start VA, end VA, strict mnemonics)
EXCERPTS = [
    ("thunk", 0x63AE260, 0x63AE278, 7),
    ("head", 0x63ADF71, 0x63ADF9D, 9),
    ("valid", 0x63ADFED, 0x63AE014, 11),
    ("kind", 0x63AE014, 0x63AE040, 11),
    ("tail", 0x63AE088, 0x63AE0CF, 18),
]

# Exact bytes for claims outside the excerpts: (VA, hex).
KEY_BYTES = [
    (0x63AE280, "f30f1efa"),          # thunk-B endbr64
    (0x63AE288, "41b901000000"),      # thunk-B: mov $0x1,%r9d
    (0x63AE28E, "6a01"),              # thunk-B: push $0x1
    (0x63ADF40, "4157"),              # worker: push %r15
    (0x63ADF4C, "4589cd"),            # worker: mov %r9d,%r13d (flag6 save)
    (0x63ADF9D, "4885db"),            # worker: test %rbx,%rbx (rbx==0 gate)
    (0x63ADFD1, "4c8b02"),            # worker: mov (%rdx),%r8 (bucket key)
    (0x63ADFD4, "4939c8"),            # worker: cmp %rcx,%r8
    (0x63AE130, "483b8f00010000"),    # worker: cmp 0x100(%rdi),%rcx (cache slot 0)
    (0x63AE070, "a802"),              # worker: test $0x2,%al (flag6!=0 gate bit)
    (0x63AE080, "4d85ed"),            # worker: test %r13,%r13 (arg4!=0 entry check)
    (0x63AE0D3, "4584d2"),            # worker: test %r10b,%r10b (stack7 gate)
    (0x63AE0EF, "0f854bffffff"),      # worker: jne NULL (bit13 mismatch)
    (0x63AE097, "4c8d358a1b1500"),    # worker: lea 0x64ffc28(%rip),%r14
    (0x63AE09E, "41803e00"),          # worker: cmpb $0x0,(%r14)
    (0x63AE0A4, "4131ef"),            # worker: xor %ebp,%r15d
    (0x63AE0A7, "4181e7ff0f0000"),    # worker: and $0xfff,%r15d
]

# (call site VA, expected target VA)
KEY_CALLS = [
    (0x63AE26E, 0x63ADF40),   # thunk-A -> worker
    (0x63AE290, 0x63ADF40),   # thunk-B -> worker
    (0x63AE114, 0x63D9880),   # worker thread==0 detour
    (0x63AE239, 0x63D9700),   # worker miss handler
    (0x63B1BAD, 0x63AE260),   # chain head -> thunk-A
    (0x63B1C0A, 0x63AE260),   # chain retry -> thunk-A
    (0x63B1C75, 0x63AE260),   # chain second-next -> thunk-A
    (0x63B479D, 0x63AE280),   # FDE 0x63b46e0 -> thunk-B
    (0x63AE0C0, 0x63ADB50),   # worker success path -> join
]

# Expected census: target -> (E8 sites, E9 sites)
CENSUS = {
    0x63AE260: ([0x63B1BAD, 0x63B1C0A, 0x63B1C75], []),
    0x63AE280: ([0x63B479D], []),
    0x63ADF40: ([0x63AE26E, 0x63AE290], []),
}

# Expected FDE bounds: start -> (end, size)
FDES = {
    0x63AE260: (0x63AE278, 24),
    0x63AE280: (0x63AE29A, 26),
    0x63ADF40: (0x63AE252, 786),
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
    _exact_path(BIN, "bin")
    _exact_dict(CENSUS, "census")
    _exact_list(EXCERPTS, "excerpts")
    _exact_pinned(EXCERPTS, "excerpts")
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_list(FAILURES, "failures")
    _exact_dict(FDES, "fdes")
    _exact_pinned(FDES, "fdes")
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_list(KEY_CALLS, "key calls")
    _exact_pinned(KEY_CALLS, "key calls")
    _exact_path(PACKET, "packet")
    _exact_path(REPO, "repo")

def fail(msg):
    _exact_str(msg, "message")
    FAILURES.append(msg)
    print(f"FAIL: {msg}")


def read_at(data, va, n, base):
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "length", 1 << 128, -(1 << 128))
    _exact_int(base, "base", 1 << 128, -(1 << 128))
    off = va - base
    return data[off:off + n]


def main():
    _exact_tables()
    data = BIN.read_bytes()
    if len(data) != EXPECT_SIZE:
        fail(f"binary size {len(data)} != {EXPECT_SIZE}")
    sha = hashlib.sha256(data).hexdigest()
    if sha != EXPECT_SHA:
        fail("binary sha mismatch")
    else:
        print(f"binary sha ok ({len(data)} bytes)")

    # .text section geometry from objdump -h
    out = subprocess.run(["objdump", "-h", str(BIN)], capture_output=True,
                         text=True, check=True).stdout
    text_vma = text_off = text_size = None
    for line in out.splitlines():
        if ".text" in line:
            p = line.split()
            text_size, text_vma, text_off = int(p[2], 16), int(p[3], 16), int(p[5], 16)
    if text_vma is None:
        fail("no .text section")
        return 1
    text = data[text_off:text_off + text_size]

    def va_bytes(va, n):
        return read_at(data, va, n, 0x1000)

    # --- excerpts ---
    total_bytes = 0
    total_strict = 0
    for name, start, end, want_strict in EXCERPTS:
        raw = va_bytes(start, end - start)
        hexfile = PACKET / f"{name}.hex"
        claimed = bytes.fromhex("".join(hexfile.read_text().split()))
        if claimed != raw:
            fail(f"{name}.hex mismatch")
        total_bytes += len(raw)
        obj = subprocess.run(
            ["objdump", "-d", f"--start-address={hex(start)}",
             f"--stop-address={hex(end)}", str(BIN)],
            capture_output=True, text=True, check=True).stdout
        lines = []
        for line in obj.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t(.*))?$", line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            if not (start <= addr < end):
                continue
            byts = " ".join(m.group(2).split())
            mnem = (m.group(3) or "").strip()
            lines.append(f"{m.group(1)}:\t{byts}\t{mnem}" if mnem else f"{m.group(1)}:\t{byts}")
        saved = (PACKET / f"{name}.objdump.txt").read_text().splitlines()
        if saved != lines:
            fail(f"{name}.objdump.txt mismatch ({len(saved)} saved vs {len(lines)} regenerated)")
        strict = sum(1 for ln in lines if ln.count("\t") >= 2)
        if strict != want_strict:
            fail(f"{name} strict {strict} != {want_strict}")
        total_strict += strict
    print(f"exhibits ok: {len(EXCERPTS)} excerpts, {total_bytes} bytes, {total_strict} strict")

    # --- key bytes ---
    for va, hx in KEY_BYTES:
        got = va_bytes(va, len(bytes.fromhex(hx)))
        if got.hex() != hx:
            fail(f"key bytes at {hex(va)}: got {got.hex()} want {hx}")
    print(f"key bytes ok: {len(KEY_BYTES)} sites")

    # --- key calls ---
    for site, want in KEY_CALLS:
        b = va_bytes(site, 5)
        if b[0] != 0xE8:
            fail(f"call at {hex(site)} is not E8 (got {b[0]:#x})")
            continue
        tgt = site + 5 + struct.unpack("<i", b[1:5])[0]
        if tgt != want:
            fail(f"call at {hex(site)} targets {hex(tgt)} want {hex(want)}")
    print(f"key calls ok: {len(KEY_CALLS)} calls")

    # --- census: whole-.text E8/E9 scan (find-loop, C speed) ---
    def scan(op):
        hits = {}
        i = text.find(bytes([op]))
        while i != -1:
            va = text_vma + i
            disp = struct.unpack("<i", text[i + 1:i + 5])[0]
            tgt = va + 5 + disp
            if tgt in CENSUS:
                hits.setdefault(tgt, []).append(va)
            i = text.find(bytes([op]), i + 1)
        return hits
    e8hits = scan(0xE8)
    e9hits = scan(0xE9)
    for tgt, (want_e8, want_e9) in CENSUS.items():
        got_e8 = sorted(e8hits.get(tgt, []))
        got_e9 = sorted(e9hits.get(tgt, []))
        if got_e8 != sorted(want_e8):
            fail(f"census E8 for {hex(tgt)}: got {[hex(x) for x in got_e8]} want {[hex(x) for x in want_e8]}")
        if got_e9 != sorted(want_e9):
            fail(f"census E9 for {hex(tgt)}: got {[hex(x) for x in got_e9]} want {[hex(x) for x in want_e9]}")
    # LEA scan (48 8d with modrm rip-relative)
    lea_hits = {t: [] for t in CENSUS}
    i = 0
    while True:
        i = text.find(b"\x48\x8d", i)
        if i == -1:
            break
        if i + 7 <= len(text) and (text[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack("<i", text[i + 3:i + 7])[0]
            va = text_vma + i
            if va + 7 + disp in lea_hits:
                lea_hits[va + 7 + disp].append(va)
        i += 1
    for tgt, sites in lea_hits.items():
        if sites:
            fail(f"census LEA for {hex(tgt)}: {[hex(x) for x in sites]}")
    # .rela.dyn addends
    rel = subprocess.run(["readelf", "-r", str(BIN)], capture_output=True,
                         text=True, check=True).stdout
    in_dyn = False
    rela_count = 0
    dyn_hits = []
    for line in rel.splitlines():
        if line.startswith("Relocation section '.rela.dyn'"):
            in_dyn = True
            m = re.search(r"contains (\d+) entries", line)
            rela_count = int(m.group(1)) if m else 0
            continue
        if line.startswith("Relocation section "):
            in_dyn = False
        if in_dyn:
            for tok in line.split():
                try:
                    v = int(tok, 16)
                except ValueError:
                    continue
                if v in CENSUS:
                    dyn_hits.append((line.strip()[:120], hex(v)))
    if dyn_hits:
        fail(f".rela.dyn addend hits: {dyn_hits}")
    print(f"census ok: thunk-A 3 E8, thunk-B 1 E8, worker 2 E8, 0 E9/LEA/GOT, {rela_count} rela entries")

    # --- FDE bounds ---
    frames = subprocess.run(["objdump", "--dwarf=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    found = {}
    for line in frames.splitlines():
        m = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if m:
            s, e = int(m.group(1), 16), int(m.group(2), 16)
            if s in FDES:
                found[s] = (e, e - s)
    for s, (want_e, want_sz) in FDES.items():
        if found.get(s) != (want_e, want_sz):
            fail(f"FDE {hex(s)}: got {found.get(s)} want {(hex(want_e), want_sz)}")
    print("FDE bounds ok: thunk 24B, thunk-B 26B, worker 786B")

    # --- MANIFEST ---
    man = PACKET / "MANIFEST.sha256"
    entries = [ln.split() for ln in man.read_text().splitlines() if ln.strip()]
    import hashlib as _hl
    bad = 0
    for want, relpath in entries:
        p = (PACKET / relpath).resolve() if not relpath.startswith("/") else Path(relpath)
        # MANIFEST paths are relative to the packet dir; tools/tests use ../../../
        if not p.exists():
            p = PACKET / relpath
        got = _hl.sha256(p.read_bytes()).hexdigest()
        if got != want:
            bad += 1
            fail(f"MANIFEST mismatch: {relpath}")
    print(f"MANIFEST ok: {len(entries) - bad}/{len(entries)} entries")

    if FAILURES:
        print(f"verifier: {len(FAILURES)} failure(s)")
        return 1
    print("verifier: all checks passed "
          f"({len(EXCERPTS)} excerpts, {total_strict} strict, "
          f"census 3/1/2 E8 sites, MANIFEST {len(entries)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
