"""Static verifier for RE-001-node115-lu-resolver.

Checks the resolver FDE bytes against the node #115 binary, the strict
mnemonic-line objdump counts, the pinned call/census sites, and the
records agreement. Reads bytes only; never executes the node binary.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

RESOLVER_START = 0x4D35B60
RESOLVER_END = 0x4D35DE4
RESOLVER_SHA256 = "49457f6b0159d558b0f70375d1bdd6862c47d0d665c54c3ed2e763d65013fed7"
RESOLVER_FIRST16 = "534883ec604889fb488b06488b7e0848"
RESOLVER_LAST16 = "0000004c8943284889d84883c4605bc3"
TOTAL_INSTRS = 134
BODY_INSTRS = 106
TAIL_INSTRS = 28
NOPS = 4
FIRST_RET = 0x4D35D68
SECOND_RET = 0x4D35DE3

# In-resolver leaf-op E8 sites: address -> (bytes, target).
LEAF_CALLS = {
    0x4D35C75: ("e816ebfeff", 0x4D24790),
    0x4D35D5B: ("e830eafeff", 0x4D24790),
}
# Sole direct caller of the resolver: address -> bytes.
RESOLVER_CALLER = {0x4DA86C9: "e892d4f8ff"}
# Completion-helper resolver-call setup bytes (cited, not claimed).
COMPLETION_SPOT = {
    0x4DA86BC: "488d7c2448",
    0x4DA86C1: "488d542407",
}
# (address, mnemonic prefix) that must appear in the packet objdump.
KEY_SITES = [
    (0x4D35B7C, "mov"),
    (0x4D35BA0, "movzx"),
    (0x4D35BD0, "movzx"),
    (0x4D35C4E, "movzx"),
    (0x4D35C75, "call"),
    (0x4D35C99, "movzx"),
    (0x4D35CB0, "movzx"),
    (0x4D35CCC, "mov"),
    (0x4D35CD3, "mov"),
    (0x4D35CDB, "mov"),
    (0x4D35CF1, "and"),
    (0x4D35D20, "mov"),
    (0x4D35D69, "inc"),
    (0x4D35D80, "mov"),
    (0x4D35DC1, "mov"),
    (0x4D35D68, "ret"),
    (0x4D35DE3, "ret"),
]

# Strict mnemonic-line count: address, byte field, tab, mnemonic.
# Byte-continuation lines (address + bytes only) are excluded.
INSTR_RE = re.compile(r"\s+[0-9a-f]+:\t[0-9a-f ]+\t\S")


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
    _exact_str(BINARY_SHA256, "binary sha256")
    _exact_int(BINARY_SIZE, "binary size", 1 << 64, -(1 << 63))
    _exact_int(BODY_INSTRS, "body instrs", 1 << 64, -(1 << 63))
    _exact_dict(COMPLETION_SPOT, "completion spot")
    _exact_pinned(COMPLETION_SPOT, "completion spot")
    _exact_int(FIRST_RET, "first ret", 1 << 64, -(1 << 63))
    if type(INSTR_RE).__name__ != "Pattern":
        raise ValueError("instr re must be an exact pattern")
    _exact_list(KEY_SITES, "key sites")
    _exact_pinned(KEY_SITES, "key sites")
    _exact_dict(LEAF_CALLS, "leaf calls")
    _exact_pinned(LEAF_CALLS, "leaf calls")
    _exact_int(NOPS, "nops", 1 << 64, -(1 << 63))
    _exact_dict(RESOLVER_CALLER, "resolver caller")
    _exact_pinned(RESOLVER_CALLER, "resolver caller")
    _exact_int(RESOLVER_END, "resolver end", 1 << 64, -(1 << 63))
    _exact_str(RESOLVER_FIRST16, "resolver first16")
    _exact_str(RESOLVER_LAST16, "resolver last16")
    _exact_str(RESOLVER_SHA256, "resolver sha256")
    _exact_int(RESOLVER_START, "resolver start", 1 << 64, -(1 << 63))
    _exact_int(SECOND_RET, "second ret", 1 << 64, -(1 << 63))
    _exact_int(TAIL_INSTRS, "tail instrs", 1 << 64, -(1 << 63))
    _exact_int(TOTAL_INSTRS, "total instrs", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    raise AssertionError(msg)


def text_range(binary_path):
    _exact_str(binary_path, "binary path")
    out = subprocess.run(["readelf", "-S", binary_path],
                         capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r"\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s*$", line)
        if m and i + 1 < len(lines):
            size_m = re.search(r"^\s+([0-9a-f]+)\s+", lines[i + 1])
            if size_m:
                addr, off = (int(x, 16) for x in m.groups())
                return addr, off, int(size_m.group(1), 16)
    fail("no .text section found")


def parse_objdump(path):
    _exact_str(path, "path")
    instrs = []
    for line in open(path):
        m = INSTR_RE.match(line)
        if m:
            addr = int(line.split(":")[0].strip(), 16)
            field = line.split("\t")[-1].strip()
            instrs.append((addr, field, line.strip()))
    return instrs


def verify(root, packet_dir, binary_path):
    _exact_str(root, "root")
    _exact_str(packet_dir, "packet dir")
    _exact_str(binary_path, "binary path")
    _exact_tables()
    with open(binary_path, "rb") as f:
        blob = f.read()
    if len(blob) != BINARY_SIZE:
        fail(f"binary size {len(blob)} != {BINARY_SIZE}")
    if hashlib.sha256(blob).hexdigest() != BINARY_SHA256:
        fail("binary sha256 mismatch")

    raw = bytes.fromhex(open(os.path.join(packet_dir, "resolver.hex")).read().strip())
    if len(raw) != RESOLVER_END - RESOLVER_START:
        fail(f"resolver hex length {len(raw)} != 644")
    if raw != blob[RESOLVER_START - 0x1000:RESOLVER_END - 0x1000]:
        fail("resolver hex does not match binary bytes")
    if hashlib.sha256(raw).hexdigest() != RESOLVER_SHA256:
        fail("resolver sha256 mismatch")
    if raw[:16].hex() != RESOLVER_FIRST16 or raw[-16:].hex() != RESOLVER_LAST16:
        fail("resolver first/last 16 bytes mismatch")

    instrs = parse_objdump(os.path.join(packet_dir, "resolver.objdump.txt"))
    if len(instrs) != TOTAL_INSTRS:
        fail(f"objdump instructions {len(instrs)} != {TOTAL_INSTRS}")
    body = [a for a, _, _ in instrs if a <= FIRST_RET]
    tail = [a for a, _, _ in instrs if a > FIRST_RET]
    if len(body) != BODY_INSTRS or len(tail) != TAIL_INSTRS:
        fail(f"body/tail {len(body)}/{len(tail)} != {BODY_INSTRS}/{TAIL_INSTRS}")
    nops = [a for a, field, _ in instrs if re.search(r"\bnop\b", field)]
    if len(nops) != NOPS:
        fail(f"nops {len(nops)} != {NOPS}")
    if min(a for a, _, _ in instrs) != RESOLVER_START:
        fail("objdump does not start at resolver start")
    if max(a for a, _, _ in instrs) != SECOND_RET:
        fail("objdump does not end at second ret")
    by_addr = {a: field.split()[0] for a, field, _ in instrs}
    for addr, prefix in KEY_SITES:
        if by_addr.get(addr, "") != prefix:
            fail(f"key site {addr:#x} mnemonic {by_addr.get(addr)} != {prefix}")

    for site, (hexbytes, target) in LEAF_CALLS.items():
        off = site - 0x1000
        if blob[off:off + 5].hex() != hexbytes:
            fail(f"leaf-op call bytes at {site:#x} mismatch")
        rel = struct.unpack_from("<i", blob, off + 1)[0]
        if site + 5 + rel != target:
            fail(f"leaf-op call at {site:#x} targets {site + 5 + rel:#x}")
    for site, hexbytes in RESOLVER_CALLER.items():
        off = site - 0x1000
        if blob[off:off + 5].hex() != hexbytes:
            fail(f"resolver caller bytes at {site:#x} mismatch")
    for site, hexbytes in COMPLETION_SPOT.items():
        off = site - 0x1000
        got = blob[off:off + len(bytes.fromhex(hexbytes))].hex()
        if got != hexbytes:
            fail(f"completion spot bytes at {site:#x} mismatch")

    # Census: full .text E8 scan for the resolver, plus GOT relocations.
    text_addr, text_off, text_size = text_range(binary_path)
    text = blob[text_off:text_off + text_size]
    hits = []
    i = text.find(b"\xe8")
    while i != -1:
        if i + 5 <= len(text):
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if text_addr + i + 5 + rel == RESOLVER_START:
                hits.append(text_addr + i)
        i = text.find(b"\xe8", i + 1)
    if hits != sorted(RESOLVER_CALLER):
        fail(f"resolver direct callers {hits} != {sorted(RESOLVER_CALLER)}")
    relocs = subprocess.run(["readelf", "-r", binary_path],
                            capture_output=True, text=True, check=True).stdout
    if "4d35b60" in relocs.lower():
        fail("unexpected GOT relocation addend for resolver")

    rec = json.load(open(os.path.join(packet_dir, "records.json")))
    r = rec["resolver"]
    if r["full_sha256"] != RESOLVER_SHA256:
        fail("records resolver sha256 mismatch")
    if r["total_instructions"] != TOTAL_INSTRS:
        fail("records total instructions mismatch")
    if r["body_instructions"] != BODY_INSTRS or r["tail_instructions"] != TAIL_INSTRS:
        fail("records body/tail mismatch")
    if r["nops"] != NOPS:
        fail("records nops mismatch")
    if rec["census"]["direct_callers"] != ["0x4da86c9"]:
        fail("records census callers mismatch")
    if rec["census"]["got_sites"] != 0:
        fail("records census GOT mismatch")
    sites = {"0x4d35c75": LEAF_CALLS[0x4D35C75][0],
             "0x4d35d5b": LEAF_CALLS[0x4D35D5B][0]}
    for key, hexbytes in sites.items():
        got = None
        for k, v in rec["leaf_op_call_sites"].items():
            if k in ("rightmost_path", "levels_zero_path") and v["site"] == key:
                got = v["bytes"]
        if got != hexbytes:
            fail(f"records leaf-op call bytes for {key} mismatch")
    return True


def main():
    _exact_tables()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    packet_dir = os.path.join(root, "research", "work-items",
                              "RE-001-node115-lu-resolver")
    binary_path = os.path.join(root, "artifacts", "node", "115", "hl-node")
    verify(root, packet_dir, binary_path)
    print(f"node115_lu_resolver: PASS (resolver 644B, {TOTAL_INSTRS} instrs, "
          f"1 direct caller, 0 GOT sites)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
