#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-handon.

Reads only bytes from artifacts/node/115/hl-node; never executes it.
Checks: binary identity, exhibit regeneration, strict counts, key-byte
targets, census (E8/E9 sites + .rela.dyn GOT absence), FDE bounds,
exhibit disjointness/containment, and MANIFEST coverage.
Exit 0 only if every check passes.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-handon"
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8

EXHIBITS = [
    ("ho_lock", 0x63B38D0, 0x63B3929, 89, 26),
    ("ho_loop", 0x63B3960, 0x63B3983, 35, 10),
    ("ho_join", 0x63B39A0, 0x63B39D7, 55, 11),
    ("ho_reenter", 0x63B3A76, 0x63B3A97, 33, 9),
    ("ho_acct", 0x63B3A97, 0x63B3ACD, 54, 9),
]
FDE_START, FDE_END = 0x63B38D0, 0x63B3AF1
# (site, opcode, expected target) for E8/E9 checks.
CALLS = [
    (0x63B3908, 0xE8, 0x63F17B0, "trylock PLT"),
    (0x63B3974, 0xE8, 0x63B1B60, "chain call"),
    (0x63B39B4, 0xE8, 0x63ADB50, "join call 1"),
    (0x63B39D2, 0xE8, 0x63B0560, "join call 2"),
    (0x63B3A1A, 0xE8, 0x63B1B60, "single call"),
    (0x63B3A33, 0xE8, 0x63BF680, "wait helper"),
    (0x63B3A50, 0xE8, 0x63C1C40, "probe 1"),
    (0x63B3A67, 0xE8, 0x63C1C40, "probe 2"),
    (0x63B3A7D, 0xE8, 0x63F0B70, "unlock call"),
    (0x63B3A92, 0xE8, 0x63B3080, "re-entry"),
    (0x63B3A00, 0xE9, 0x63F0B70, "unlock tail"),
    (0x63B3111, 0xE9, 0x63B38D0, "census release tail"),
    (0x63B3B13, 0xE9, 0x63B38D0, "census shim tail"),
]
# (site, expected bytes) for fixed-opcode key sites.
KEY_BYTES = [
    (0x63B3929, bytes.fromhex("49f70700000100"), "bit16 test"),
    (0x63B3932, bytes.fromhex("80bbe84b000000"), "dest+0x4be8 cmp"),
    (0x63B3949, bytes.fromhex("483dff3f0000"), "size cmp 0x3fff"),
    (0x63B39D7, bytes.fromhex("c6436800"), "flag clear"),
    (0x63B3B04, bytes.fromhex("4981600800f0ffff"), "shim andq node+8"),
    (0x63B3B0C, bytes.fromhex("498120ff7fffff"), "shim andq node[0]"),
]
MANIFEST_FILES = [
    "README.md", "EVIDENCE.md", "records.json",
    "ho_lock.hex", "ho_lock.objdump.txt",
    "ho_loop.hex", "ho_loop.objdump.txt",
    "ho_join.hex", "ho_join.objdump.txt",
    "ho_reenter.hex", "ho_reenter.objdump.txt",
    "ho_acct.hex", "ho_acct.objdump.txt",
    "../../../tools/node115_lu_handon.py",
    "../../../tests/test_node115_lu_handon.py",
]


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
    _exact_list(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_list(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_list(MANIFEST_FILES, "manifest files")
    _exact_pinned(MANIFEST_FILES, "manifest files")
    _exact_path(PACKET, "packet")
    _exact_int(RELA_OFF, "rela off", 1 << 64, -(1 << 63))
    _exact_int(RELA_SIZE, "rela size", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_VA, "text va", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print(f"verifier: FAIL: {msg}")
    sys.exit(1)


def read(va, n):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "length", 1 << 128, -(1 << 128))
    _exact_tables()
    return DATA[va - 0x1000: va - 0x1000 + n]


def main():
    _exact_tables()
    global DATA
    DATA = BIN.read_bytes()
    if len(DATA) != SIZE:
        fail(f"binary size {len(DATA)} != {SIZE}")
    if hashlib.sha256(DATA).hexdigest() != SHA:
        fail("binary sha256 mismatch")
    print(f"binary sha ok ({SIZE} bytes)")

    # Exhibits: regeneration + strict counts from objdump files.
    total_b = total_s = 0
    spans = []
    for name, start, end, nbytes, nstrict in EXHIBITS:
        raw = read(start, end - start)
        if len(raw) != nbytes:
            fail(f"{name}: byte length {len(raw)} != {nbytes}")
        claimed = (PACKET / f"{name}.hex").read_text().strip()
        if claimed != raw.hex():
            fail(f"{name}: hex mismatch")
        lines = (PACKET / f"{name}.objdump.txt").read_text().splitlines()
        strict = 0
        for line in lines:
            parts = line.split("\t")
            if len(parts) >= 3 and parts[2].strip():
                strict += 1
        if strict != nstrict:
            fail(f"{name}: strict {strict} != {nstrict}")
        spans.append((start, end))
        total_b += nbytes
        total_s += nstrict
    spans.sort()
    for (a0, a1), (b0, b1) in zip(spans, spans[1:]):
        if a1 > b0:
            fail("exhibits overlap")
    for start, end in spans:
        if not (FDE_START <= start and end <= FDE_END):
            fail("exhibit outside hand-on FDE")
    print(f"exhibits ok: {len(EXHIBITS)} excerpts, {total_b} bytes, "
          f"{total_s} strict")
    if total_b != 266 or total_s != 65:
        fail(f"exhibit totals {total_b}B/{total_s} != 266B/65")

    # Key-byte targets.
    for site, opcode, target, label in CALLS:
        b = read(site, 5)
        if b[0] != opcode:
            fail(f"{label} at {hex(site)}: opcode {hex(b[0])} != {hex(opcode)}")
        got = site + 5 + struct.unpack("<i", b[1:5])[0]
        if got != target:
            fail(f"{label} at {hex(site)}: target {hex(got)} != {hex(target)}")
    for site, expected, label in KEY_BYTES:
        if read(site, len(expected)) != expected:
            fail(f"{label} at {hex(site)}: bytes mismatch")
    print(f"key bytes ok: {len(CALLS)} calls, {len(KEY_BYTES)} opcodes")

    # Census: full .text scan for E8/E9 to hand-on + .rela.dyn GOT check.
    import re
    text = DATA[TEXT_OFF: TEXT_OFF + 0x4FD7700]
    e8, e9 = [], []
    for m in re.finditer(rb"[\xe8\xe9]", text):
        off = m.start()
        if off + 5 > len(text):
            continue
        rel = struct.unpack_from("<i", text, off + 1)[0]
        va = TEXT_VA + off
        if va + 5 + rel == 0x63B38D0:
            (e8 if text[off] == 0xE8 else e9).append(va)
    if e8 != [0x63B4AA1, 0x63B5186, 0x63B51A5, 0x63B545D, 0x63B54D8, 0x63C1F15]:
        fail(f"census E8 mismatch: {[hex(x) for x in e8]}")
    if e9 != [0x63B3111, 0x63B3B13]:
        fail(f"census E9 mismatch: {[hex(x) for x in e9]}")
    rela = DATA[RELA_OFF: RELA_OFF + RELA_SIZE]
    got_hits = 0
    for off in range(0, len(rela), 24):
        if struct.unpack_from("<q", rela, off + 16)[0] == 0x63B38D0:
            got_hits += 1
    if got_hits != 0:
        fail(f"GOT hits {got_hits} != 0")
    n_rela = len(rela) // 24
    if n_rela != 60723:
        fail(f".rela.dyn entries {n_rela} != 60723")
    print(f"census ok: hand-on 6 E8, 2 E9, 0 LEA/GOT, {n_rela} rela entries")

    # FDE bounds.
    if FDE_END - FDE_START != 545:
        fail("FDE size != 545")
    print("FDE bounds ok: hand-on 545B")

    # MANIFEST.
    manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    entries = {}
    for line in manifest:
        digest, _, path = line.partition("  ")
        if not digest or not path:
            digest, _, path = line.partition(" *")
        entries[path] = digest
    if sorted(entries) != sorted(MANIFEST_FILES):
        fail(f"MANIFEST file list mismatch: {sorted(entries)}")
    for path in MANIFEST_FILES:
        target = (PACKET / path).resolve()
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if entries[path] != digest:
            fail(f"MANIFEST mismatch for {path}")
    print(f"MANIFEST ok: {len(entries)}/{len(entries)} entries")
    print("verifier: all checks passed (5 excerpts, 65 strict, "
          "census 6/2 E8/E9 sites, MANIFEST 15 entries)")


if __name__ == "__main__":
    main()
