#!/usr/bin/env python3
"""Static verifier for the node #115 lu timeout-handler packet (RE-001).

Checks the handler body at 0x5bb3ca0 against the node #115 binary without
executing anything: target digest, body hash, FDE range, single ret,
claim/helper/cleanup/table-create/release sites, shift and bounds checks,
GOT resolutions, panic Location file/lines and message prefixes, the
whole-.text caller census, and that no instruction writes to the node.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

TOOL = Path(__file__).resolve()
ROOT = TOOL.parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-timeout-handler"

TARGET_SIZE = 105896032
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
H_START, H_END = 0x5BB3CA0, 0x5BB3E41
H_RET = 0x5BB3E23
GOLDEN = 0x9E3779B97F4A7C15
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700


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
    _exact_int(GOLDEN, "golden", 1 << 64, -(1 << 63))
    _exact_int(H_END, "h end", 1 << 64, -(1 << 63))
    _exact_int(H_RET, "h ret", 1 << 64, -(1 << 63))
    _exact_int(H_START, "h start", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_SIZE, "text size", 1 << 64, -(1 << 63))
    _exact_int(TEXT_VA, "text va", 1 << 64, -(1 << 63))
    _exact_path(TOOL, "tool")

def fail(msg):
    _exact_str(msg, "message")
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd):
    _exact_list(cmd, "cmd")
    if not cmd:
        raise ValueError("cmd must be nonempty")
    for _arg in cmd:
        _exact_str(_arg, "cmd arg")
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        fail(f"command failed: {' '.join(cmd)} ({exc})")


def main():
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(ROOT / "artifacts" / "node" / "115" / "hl-node"))
    ap.add_argument("--hex", default=str(PACKET / "handler.hex"))
    ap.add_argument("--records", default=str(PACKET / "records.json"))
    args = ap.parse_args()

    binary = Path(args.binary)
    data = binary.read_bytes()
    if len(data) != TARGET_SIZE:
        fail(f"binary size {len(data)} != {TARGET_SIZE}")
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        fail("binary digest mismatch")

    records = json.loads(Path(args.records).read_text())
    body_rec = records["bodies"]["handler"]
    if body_rec["bytes"] != H_END - H_START or body_rec["range"] != "0x5bb3ca0..0x5bb3e41":
        fail("records body range/bytes mismatch")
    if body_rec["ret"] != "0x5bb3e23" or body_rec["sha256"] is None:
        fail("records ret/sha mismatch")

    hex_bytes = bytes.fromhex(Path(args.hex).read_text().strip())
    body = data[H_START - 0x1000:H_END - 0x1000]
    if len(body) != 417 or hex_bytes != body:
        fail("handler.hex does not match binary slice")
    if hashlib.sha256(body).hexdigest() != body_rec["sha256"]:
        fail("handler body hash mismatch")

    # Byte-level transition sites.
    def at(va, n):
        return data[va - 0x1000:va - 0x1000 + n]

    if at(0x5BB3CBC, 10) != bytes.fromhex("49bd157c4a7fb979379e"):
        fail("golden-ratio movabs immediate mismatch")
    if struct.unpack("<Q", at(0x5BB3CBE, 8))[0] != GOLDEN:
        fail("golden-ratio value mismatch")
    if at(0x5BB3CF7, 5) != bytes.fromhex("f0480fc102"):
        fail("release xadd bytes mismatch")
    if at(0x5BB3D5C, 6) != bytes.fromhex("f04a0fb12c01"):
        fail("claim cmpxchg bytes mismatch")
    if at(H_RET, 1) != b"\xc3":
        fail("ret byte mismatch")
    if at(0x5BB3E41, 15) != b"\xcc" * 15:
        fail("int3 padding after FDE mismatch")
    if at(0x5BB3E50, 1) != b"\x55":
        fail("next function does not start with push rbp")

    # Objdump parse over the FDE range.
    out = run(["objdump", "-d", "-M", "intel",
               f"--start-address={hex(H_START)}", f"--stop-address={hex(H_END)}",
               str(binary)])
    lines = []
    for ln in out.splitlines():
        m = re.match(r"\s+([0-9a-f]+):\t(.*)$", ln)
        if m:
            lines.append((int(m.group(1), 16), m.group(2).strip()))
    if len(lines) != 107:
        fail(f"instruction count {len(lines)} != 107")
    if sum(1 for _, t in lines if "nop" in t) != 1:
        fail("nop padding count != 1")
    rets = [va for va, t in lines if re.search(r"\bret\b", t)]
    if rets != [H_RET]:
        fail(f"ret sites {rets} != [{hex(H_RET)}]")
    by_va = dict(lines)

    def need(va, *frags):
        text = by_va.get(va, "")
        for frag in frags:
            if frag not in text:
                fail(f"site {hex(va)}: {text!r} lacks {frag!r}")

    need(0x5BB3D5C, "lock cmpxchg", "rbp")
    need(0x5BB3D8A, "call", "r12")
    need(0x5BB3DC1, "call", "r10")
    need(0x5BB3DE1, "call", "r9")
    need(0x5BB3CF7, "lock xadd", "rdx")
    need(0x5BB3D21, "mov", "0x40")
    need(0x5BB3D26, "sub")
    need(0x5BB3D29, "jb")
    need(0x5BB3D32, "jae")
    need(0x5BB3D46, "cmp", "rsi")
    need(0x5BB3D49, "jae")
    need(0x5BB3E05, "lea", "64bd260")
    need(0x5BB3E0C, "call", "64df848")
    need(0x5BB3E24, "lea", "64bd278")
    need(0x5BB3E2B, "call", "64e0820")
    need(0x5BB3E31, "lea", "64bd2a8")
    need(0x5BB3E3B, "call", "64df620")

    # No node writes: every memory-destination store must target the stack
    # spills, the bucket cmpxchg, or the bucket xadd.
    for va, text in lines:
        m = re.search(r"PTR \[([^\]]+)\],", text)
        if m and m.group(1) not in ("rsp+0x8", "rsp+0x10", "rcx+r8*1", "rdx"):
            fail(f"unexpected memory store at {hex(va)}: {text!r}")

    # Relocations: GOT resolutions, panic helpers/locations, no handler GOT.
    relocs = run(["readelf", "-r", str(binary)])
    rel = {}
    for ln in relocs.splitlines():
        m = re.match(r"([0-9a-f]+)\s+\S+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)", ln)
        if m:
            rel[int(m.group(1), 16)] = int(m.group(2), 16)
    expect_got = {0x64EC148: 0x64FFF28, 0x64EC150: 0x5BB66B0,
                  0x64EC158: 0x5BB6400, 0x64EC160: 0x5BB6790,
                  0x64DF848: 0x1681E40, 0x64E0820: 0x1681E20,
                  0x64DF620: 0x1680CBF}
    for slot, want in expect_got.items():
        if rel.get(slot) != want:
            fail(f"GOT {hex(slot)} -> {rel.get(slot)} != {hex(want)}")
    if 0x5BB3CA0 in rel.values():
        fail("a GOT slot resolves to the handler")
    for slot in (0x64BD260, 0x64BD278, 0x64BD2A8):
        if rel.get(slot) != 0x44F892:
            fail(f"panic Location {hex(slot)} does not point at the file string")

    # Panic Location structs (.data.rel.ro, file offset = VA - 0x2000).
    for va, line, col in ((0x64BD260, 352, 45), (0x64BD278, 352, 5), (0x64BD2A8, 390, 23)):
        off = va - 0x2000
        _ptr, length = struct.unpack_from("<QQ", data, off)
        ln, cl = struct.unpack_from("<II", data, off + 16)
        if (length, ln, cl) != (73, line, col):
            fail(f"Location {hex(va)} = ({length}, {ln}, {cl}) != (73, {line}, {col})")
    if data[0x44F892:0x44F892 + 73] != b"/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core/src/parking_lot.rs":
        fail("panic source file string mismatch")
    if not data[0x46EB5C:].startswith(b"attempt to shift right with overflow"):
        fail("shift message prefix mismatch")
    if not data[0x46EB80:].startswith(b"attempt to subtract with overflow"):
        fail("subtract message prefix mismatch")
    if not data[0x4400EF:].startswith(b" index out of bounds: the len is "):
        fail("bounds-check format prefix mismatch")

    # Whole-.text caller census for direct E8 calls to the handler.
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    sites = []
    for m in re.finditer(b"\xe8", text):
        i = m.start()
        if i + 5 > len(text):
            break
        va = TEXT_VA + i
        if va + 5 + struct.unpack_from("<i", text, i + 1)[0] == H_START:
            sites.append(hex(va))
    want_sites = records["census"]["e8_handler_callers"]
    if sites != want_sites:
        fail(f"E8 caller census {sites} != {want_sites}")
    if records["census"]["got_handler_callers"] != []:
        fail("records GOT census mismatch")

    print(f"Verified node #115 lu timeout-handler packet: handler "
          f"0x5bb3ca0..0x5bb3e41 (417B, 107 instructions, single ret), "
          f"census 3 E8 / 0 GOT caller sites, no node writes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
