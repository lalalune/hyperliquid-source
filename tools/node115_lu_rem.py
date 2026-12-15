#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-rem (node #115, static only).

Checks: binary SHA/size, 5 exhibits byte-exact, key-byte sites, key
calls, census (remainder helper 2 E8 / 0 E9 / 0 LEA / 0 GOT via .rela.dyn
addends), FDE bounds, MANIFEST 15/15.
Exits 0 only when every check passes.
"""
import hashlib
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-lu-rem")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032

EXHIBITS = {
    "rm_entry": (0x6369fe0, 0x636a00a, 14),
    "rm_small": (0x636a010, 0x636a032, 7),
    "rm_call": (0x636a032, 0x636a047, 5),
    "rm_large": (0x636a0df, 0x636a12c, 18),
    "rm_acct": (0x636a095, 0x636a0bf, 7),
}

# (va, expected bytes) key-byte sites, not excerpted
KEY_BYTES = {
    0x6369fe0: bytes.fromhex("41554989d5"),    # entry: push r13; mov rdx,r13 (no endbr64)
    0x6369ff6: bytes.fromhex("488b4610"),        # remainder load [node+0x10]
    0x6369ffd: bytes.fromhex("743b"),            # zero-remainder skip -> accounting
    0x636a047: bytes.fromhex("8b3de77a3a00"),    # flag load .bss 0x6711b34
    0x636a078: bytes.fromhex("488d15f5823a00"),  # flag lea .bss 0x6712374
    0x636a0c9: bytes.fromhex("c3"),              # single ret
    0x636a0d0: bytes.fromhex("48b90000000000000070"),  # huge threshold movabs
    0x636a12c: bytes.fromhex("bf180f0000"),      # huge case: last slot 0xf18
    0x636a06d: bytes.fromhex("4801b5300f0000"),  # pool+0xf30 add
    0x636a0b8: bytes.fromhex("48019d400f0000"),  # pool+0xf40 add
    0x636a9b7: bytes.fromhex("4829fa"),          # carve: rdx = aligned - old +0x8
    0x636a9cc: bytes.fromhex("4c896010"),        # carve: store remainder [block+0x10]
}

# (call site va, target va) key calls
KEY_CALLS = [
    (0x636a035, 0x63ac0d0),  # remainder -> insert helper
    (0x636a9d0, 0x6369fe0),  # allocator carve -> remainder
    (0x636b2b3, 0x6369fe0),  # second caller -> remainder
]

REM_E8 = [0x636a9d0, 0x636b2b3]

TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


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
    _exact_str(BIN, "bin")
    _exact_dict(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_str(HERE, "here")
    _exact_dict(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_list(KEY_CALLS, "key calls")
    _exact_pinned(KEY_CALLS, "key calls")
    _exact_str(PACKET, "packet")
    _exact_list(REM_E8, "rem e8")
    _exact_pinned(REM_E8, "rem e8")
    _exact_str(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_VA, "text va", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print("FAIL:", msg)
    sys.exit(1)


def read_at(data, va, n):
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    return data[va - 0x1000: va - 0x1000 + n]


def main():
    _exact_tables()
    with open(BIN, "rb") as f:
        data = f.read()
    if len(data) != SIZE:
        fail(f"binary size {len(data)} != {SIZE}")
    if hashlib.sha256(data).hexdigest() != SHA:
        fail("binary sha mismatch")
    print(f"binary sha ok ({SIZE} bytes)")

    total_bytes = 0
    total_strict = 0
    for name, (s, e, strict) in EXHIBITS.items():
        with open(os.path.join(PACKET, name + ".hex")) as f:
            claimed = bytes.fromhex("".join(f.read().split()))
        if len(claimed) != e - s:
            fail(f"{name}: hex length {len(claimed)} != {e - s}")
        if read_at(data, s, e - s) != claimed:
            fail(f"{name}: bytes mismatch at {hex(s)}")
        od = subprocess.run(["objdump", "-d", f"--start-address={hex(s)}",
                             f"--stop-address={hex(e)}", BIN],
                            capture_output=True, text=True).stdout
        lines = [l for l in od.splitlines()
                 if l.strip() and l.strip()[0].isdigit()
                 and ":" in l.split()[0]]
        got_strict = 0
        for l in lines:
            parts = l.split("\t")
            if len(parts) >= 3 and parts[2].strip():
                got_strict += 1
        if got_strict != strict:
            fail(f"{name}: strict {got_strict} != {strict}")
        total_bytes += e - s
        total_strict += strict
    print(f"exhibits ok: {len(EXHIBITS)} excerpts, {total_bytes} bytes, "
          f"{total_strict} strict")

    for va, want in KEY_BYTES.items():
        if read_at(data, va, len(want)) != want:
            fail(f"key byte mismatch at {hex(va)}")
    print(f"key bytes ok: {len(KEY_BYTES)} sites")

    for site, target in KEY_CALLS:
        b = read_at(data, site, 5)
        if b[0] != 0xe8:
            fail(f"call opcode at {hex(site)}")
        got = site + 5 + struct.unpack("<i", b[1:5])[0]
        if got != target:
            fail(f"call at {hex(site)} -> {hex(got)} != {hex(target)}")
    print(f"key calls ok: {len(KEY_CALLS)} calls")

    # Census: whole-.text E8/E9 scan via find-loop over the file range.
    text = data[TEXT_OFF:TEXT_OFF + 0x4fd7700]

    def scan(opcode, target):
        hits = []
        i = text.find(bytes([opcode]))
        while i != -1:
            if i + 5 <= len(text):
                rel = struct.unpack("<i", text[i + 1:i + 5])[0]
                va = TEXT_VA + i
                if va + 5 + rel == target:
                    hits.append(va)
            i = text.find(bytes([opcode]), i + 1)
        return hits

    rem_e8 = scan(0xe8, 0x6369fe0)
    if rem_e8 != REM_E8:
        fail(f"remainder E8 census mismatch: {rem_e8}")
    rem_e9 = scan(0xe9, 0x6369fe0)
    if rem_e9:
        fail(f"remainder E9 census mismatch: {rem_e9}")
    # LEA rip-relative scan: 48/4c 8d with modrm mod=00 reg=any rm=101.
    lea_hits = []
    for i in range(len(text) - 7):
        if text[i] in (0x48, 0x4c) and text[i + 1] == 0x8d \
                and (text[i + 2] & 0xc7) == 0x05:
            rel = struct.unpack("<i", text[i + 3:i + 7])[0]
            va = TEXT_VA + i
            if va + 7 + rel == 0x6369fe0:
                lea_hits.append(va)
    if lea_hits:
        fail(f"remainder LEA census mismatch: {lea_hits}")
    print(f"census ok: remainder {len(rem_e8)} E8, 0 E9, 0 LEA/GOT (below)")

    # .rela.dyn addend scan via direct ELF section parse.
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", data[0x3a:0x40])
    hdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ, flags, addr, off, size = struct.unpack("<IIQQQQ", data[o:o + 40])
        hdrs.append((name, typ, addr, off, size))
    str_off = hdrs[e_shstrndx][3]
    strtab = data[str_off:]

    def sec_name(n):
        end = strtab.find(b"\x00", n)
        return strtab[n:end].decode()

    rela = None
    for (name, typ, addr, off, size) in hdrs:
        if sec_name(name) == ".rela.dyn":
            rela = (off, size)
            break
    if rela is None:
        fail("no .rela.dyn section")
    off, size = rela
    entries = size // 24
    got_hits = 0
    for i in range(entries):
        o = off + i * 24
        _r_off, _r_info, r_add = struct.unpack("<QQq", data[o:o + 24])
        if r_add == 0x6369fe0:
            got_hits += 1
    if got_hits:
        fail(f"GOT addend hits: {got_hits}")
    print(f"rela ok: {entries} .rela.dyn entries, 0 GOT hits")

    # FDE bounds via objdump frames.
    frames = subprocess.run(["objdump", "--dwarf=frames", BIN],
                            capture_output=True, text=True).stdout
    if "pc=0000000006369fe0..000000000636a136" not in frames:
        fail("remainder FDE bounds")
    print("FDE bounds ok: remainder 342B")

    # MANIFEST.
    man = os.path.join(PACKET, "MANIFEST.sha256")
    with open(man) as f:
        lines = [l.strip() for l in f if l.strip()]
    if len(lines) != 15:
        fail(f"MANIFEST entries {len(lines)} != 15")
    rc = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"],
                        cwd=PACKET, capture_output=True, text=True)
    if rc.returncode != 0:
        fail("MANIFEST check failed:\n" + rc.stdout + rc.stderr)
    print("MANIFEST ok: 15/15 entries")
    print(f"verifier: all checks passed ({len(EXHIBITS)} excerpts, "
          f"{total_strict} strict, census {len(rem_e8)} "
          f"E8 sites, MANIFEST 15 entries)")


if __name__ == "__main__":
    main()
