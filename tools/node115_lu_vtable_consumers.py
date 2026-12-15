#!/usr/bin/env python3
"""Verify the RE-001-node115-lu-vtable-consumers packet against node #115.

Static only: reads the node binary and the packet files, never executes the
node. Exits non-zero on the first failed check.
"""
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-vtable-consumers"
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"

NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_SIZE = 105896032

BODIES = {
    "consumer_caller2": (0x15D6230, 0x15D6310,
                         "4982a51852ff7709fdd0d104296add56d533678116639b9e048b58dd98c9958a"),
    "consumer_statemachine": (0x15D2FB0, 0x15D31C7,
                              "8b9ec6864d1b6d12a4966512a7032e37f85cf2d36231a9b8457a698153adc8a3"),
    "drop_dispatch": (0x15DACD0, 0x15DAD33,
                      "f2bec9916cea0d6777f085c003c668dc9c6bda5537e22b77432fbd4420295aad"),
    "drop_caller2": (0x15E04B0, 0x15E0537,
                     "b0ae26f9b7b2bbc3aabb3870508f6e021f4ee9623d99a60f9b1181f711299193"),
    "drop_statemachine": (0x15D9CA0, 0x15D9D27,
                          "48a28e67e9de8132092d95a6e3e456d14ddc7e80a37a6186f8153a3d75aac505"),
}

# (vtable base, drop addend, size, align, method addend, location slot,
#  line, column)
VTABLES = [
    (0x64012E8, 0x15E04B0, 160, 8, 0x15D5B00, 0x6401308, 159, 64),
    (0x64014A8, 0x15D9CA0, 168, 8, 0x15D6E00, 0x64014C8, 220, 26),
]

GOT_EXPECTED = {
    0x64DF480: 0x6355830,   # allocator
    0x64DF4A0: 0x635DE30,   # deallocator used by drop_dispatch
    0x64DF9F0: 0x5C87D50,   # once helper, shared with #185
    0x64DFDC8: 0x5CE8DA0,   # drop helper, shared with #183
    0x64DFDB8: 0x5CE86D0,   # drop helper, shared with #183
}

LEA_EXPECTED = {
    0x64012E8: [0x15D6272, 0x15D62E0],
    0x64014A8: [0x15D3076, 0x15D3136],
    0x6401300: [],
    0x64014C0: [],
}

E8_EXPECTED = {
    0x15D2FB0: [0x15D869B],
    0x15D6230: [0x1534F75],
    0x15E04B0: [0x15D62FD],
    0x15D9CA0: [0x15D31A1],
    0x15DACD0: None,  # count only: 25
    0x15D6730: None,  # count only: 24
}
E8_COUNTS = {0x15DACD0: 25, 0x15D6730: 24}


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
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_dict(E8_COUNTS, "e8 counts")
    _exact_pinned(E8_COUNTS, "e8 counts")
    _exact_dict(E8_EXPECTED, "e8 expected")
    _exact_pinned(E8_EXPECTED, "e8 expected")
    _exact_dict(GOT_EXPECTED, "got expected")
    _exact_pinned(GOT_EXPECTED, "got expected")
    _exact_dict(LEA_EXPECTED, "lea expected")
    _exact_path(NODE, "node")
    _exact_str(NODE_SHA, "node sha")
    _exact_int(NODE_SIZE, "node size", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_list(VTABLES, "vtables")
    _exact_pinned(VTABLES, "vtables")

def fail(msg):
    _exact_str(msg, "message")
    raise SystemExit(f"FAIL: {msg}")


def main():
    _exact_tables()
    data = NODE.read_bytes()
    if len(data) != NODE_SIZE:
        fail(f"node size {len(data)} != {NODE_SIZE}")
    if hashlib.sha256(data).hexdigest() != NODE_SHA:
        fail("node digest mismatch")

    def body(va0, va1):
        return data[va0 - 0x1000:va1 - 0x1000]  # .text

    def datarel(va):
        return data[va - 0x2000:va - 0x2000 + 8]  # .data.rel.ro / .got

    for name, (a, b, sha) in BODIES.items():
        bb = body(a, b)
        if len(bb) != b - a or hashlib.sha256(bb).hexdigest() != sha:
            fail(f"{name} body mismatch")
        pinned = bytes.fromhex((PACKET / f"{name}.hex").read_text().strip())
        if pinned != bb:
            fail(f"{name}.hex does not match binary body")

    # Twin tag-shift: caller-2 drop checks [rdi+0x98/0x90/0x88], state-machine
    # drop checks [rdi+0xa0/0x98/0x90]; both end in a tail jump to 0x15df190.
    dc = body(*BODIES["drop_caller2"][:2])
    ds = body(*BODIES["drop_statemachine"][:2])
    if dc[6] != 0x98 or ds[6] != 0xA0:
        fail("twin first tag offsets are not 0x98 / 0xa0")
    # Tail jumps: drop_caller2 jmp at file offset 0x15e0515-0x15e04b0 = 0x65,
    # drop_statemachine jmp at 0x15d9d05-0x15d9ca0 = 0x65; both target 0x15df190.
    for bb, name in ((dc, "drop_caller2"), (ds, "drop_statemachine")):
        jmp = bb[0x65:0x65 + 5]
        if jmp[0] != 0xE9:
            fail(f"{name} tail is not an E9 jmp")
        tgt = (0x15E04B0 if name == "drop_caller2" else 0x15D9CA0) + 0x65 + 5 \
            + struct.unpack_from("<i", jmp, 1)[0]
        if tgt != 0x15DF190:
            fail(f"{name} tail jump does not target 0x15df190")

    # Twin mnemonic skeletons must match (from the pinned objdump files).
    def mnemonics(name):
        seq = []
        for line in (PACKET / f"{name}.objdump.txt").read_text().splitlines():
            m = re.match(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(\S+)", line)
            if m:
                seq.append(m.group(1))
        return seq
    if mnemonics("drop_caller2") != mnemonics("drop_statemachine"):
        fail("drop twin mnemonic sequences differ")

    # .rela.dyn map: offset -> (type, addend)
    rela_off, rela_size = 0x6BE8, 0x163CC8
    relmap = {}
    for i in range(rela_size // 24):
        off, info, add = struct.unpack_from("<QQq", data, rela_off + i * 24)
        relmap[off] = (info & 0xFFFFFFFF, add)

    def resolve_slot(va):
        v = struct.unpack_from("<Q", datarel(va))[0]
        if v:
            return v, "file"
        t = relmap.get(va)
        if t and t[0] == 8:
            return t[1], "RELATIVE"
        fail(f"slot {va:#x} has no RELATIVE relocation")

    for base, drop, size, align, method, loc_slot, line, col in VTABLES:
        dv, _ = resolve_slot(base)
        if dv != drop:
            fail(f"vtable {base:#x} drop slot is {dv:#x}, expected {drop:#x}")
        sv = struct.unpack_from("<Q", datarel(base + 8))[0]
        av = struct.unpack_from("<Q", datarel(base + 16))[0]
        if sv != size or av != align:
            fail(f"vtable {base:#x} size/align are {sv}/{av}, expected {size}/{align}")
        mv, _ = resolve_slot(base + 24)
        if mv != method:
            fail(f"vtable {base:#x} method slot is {mv:#x}, expected {method:#x}")
        # Following Location: file pointer -> "base/src/lu.rs", len, line, col.
        fv, _ = resolve_slot(loc_slot)
        fstr = data[fv:fv + 14]
        if fstr != b"base/src/lu.rs":
            fail(f"location file string at {fv:#x} is {fstr!r}")
        lv = struct.unpack_from("<Q", datarel(loc_slot + 8))[0]
        pair = struct.unpack_from("<Q", datarel(loc_slot + 16))[0]
        if lv != 14 or (pair & 0xFFFFFFFF) != line or (pair >> 32) != col:
            fail(f"location at {loc_slot:#x} is len={lv} line/col={pair:#x}")

    for slot, target in GOT_EXPECTED.items():
        v, _ = resolve_slot(slot)
        if v != target:
            fail(f"GOT {slot:#x} resolves to {v:#x}, expected {target:#x}")

    # .text bounds: VA 0x1419300, file offset 0x1418300, size 0x4fd7700.
    tb = data[0x1418300:0x1418300 + 0x4FD7700]

    def lea_sites(target):
        hits = []
        for m in re.finditer(b"[\x48\x49\x4c\x4d]\x8d", tb):
            i = m.start()
            if i + 7 > len(tb):
                continue
            if (tb[i + 2] & 0xC7) != 0x05:
                continue
            disp = struct.unpack_from("<i", tb, i + 3)[0]
            if 0x1419300 + i + 7 + disp == target:
                hits.append(0x1419300 + i)
        return hits

    for target, expected in LEA_EXPECTED.items():
        got = lea_sites(target)
        if got != expected:
            fail(f"lea sites for {target:#x} are {[hex(s) for s in got]}, "
                 f"expected {[hex(s) for s in expected]}")

    def e8_sites(target):
        hits = []
        for m in re.finditer(b"\xe8", tb):
            i = m.start()
            if i + 5 > len(tb):
                continue
            r = struct.unpack_from("<i", tb, i + 1)[0]
            if 0x1419300 + i + 5 + r == target:
                hits.append(0x1419300 + i)
        return hits

    for target, expected in E8_EXPECTED.items():
        got = e8_sites(target)
        if expected is not None:
            if got != expected:
                fail(f"E8 sites for {target:#x} are {[hex(s) for s in got]}, "
                     f"expected {[hex(s) for s in expected]}")
        elif len(got) != E8_COUNTS[target]:
            fail(f"E8 count for {target:#x} is {len(got)}, "
                 f"expected {E8_COUNTS[target]}")

    print("Verified node #115 lu.rs vtable consumers packet: "
          "consumer_caller2 0x15d6230..0x15d6310 (224B), "
          "consumer_statemachine 0x15d2fb0..0x15d31c7 (535B), "
          "drop_dispatch 0x15dacd0..0x15dad33 (99B), "
          "drop twins 135B each")
    print("Vtables: 2 (160B caller-2, 168B state machine); "
          "lea sites: 2 + 2, fn-slot lea: 0 + 0; "
          "E8: consumers 1 + 1, twins 1 + 1, dispatch 25, worker 24")


if __name__ == "__main__":
    main()
