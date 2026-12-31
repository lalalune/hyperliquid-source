"""Static request boundaries and the Linux Rust rebuild. Captures are data only."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u

START = 0x2e20050
ENTRY = 0x24240b0
PRIOR = HERE.parent / "RE-001-node115-request-entry-registration"
CONTROLS = (
    0x2e200c1, 0x2e201ba, 0x2e201c3, 0x2e201c4, 0x2e2042f, 0x2e204f0,
    0x2e2052b, 0x2e20531, 0x2e2058c, 0x2e2062a, 0x2e20663, 0x2e2068c,
    0x2e20696, 0x2e206a0, 0x2e206d9, 0x2e20923,
)


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def relative(code, pc, prefix):
    off = pc - START
    need(code[off:off+len(prefix)] == prefix, f"opcode at {pc:#x}")
    return pc + len(prefix) + 4 + struct.unpack_from("<i", code, off + len(prefix))[0]


def check(target, code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(md.disasm_lite(code, START))
    need(sum(row[1] for row in ops) == len(code) == target.frame(START)["range"] == 2734,
         "incomplete node frame")
    ins = {pc: (m, op) for pc, _, m, op in ops}
    expected = {
        0x2e200be: ("cmp", "rax, 0x20"),
        0x2e200c2: ("setb", "dl"),
        0x2e201ba: ("je", "0x2e20229"),
        0x2e201bc: ("cmp", "qword ptr [rbp + 0x240], 0x3f"),
        0x2e201c4: ("jbe", "0x2e20229"),
        0x2e2049d: ("je", "0x2e204f4"),
        0x2e204f9: ("mov", "ebp, dword ptr [r12 + 0x2c]"),
        0x2e20500: ("je", "0x2e205d3"),
        0x2e205d3: ("cmp", "byte ptr [r12 + 0x38], 0"),
        0x2e205d9: ("je", "0x2e206b8"),
        0x2e2068b: ("setl", "dl"),
        0x2e20695: ("setb", "dl"),
        0x2e2069f: ("setb", "dl"),
        0x2e206a6: ("jne", "0x2e2096c"),
        0x2e206ac: ("cmp", "byte ptr [r12 + 0x38], 0"),
        0x2e206b2: ("jne", "0x2e2096c"),
        0x2e206c0: ("mov", "qword ptr [r12], rax"),
        0x2e206d4: ("mov", "byte ptr [r12 + 0x38], 1"),
        0x2e2083e: ("mov", "dword ptr [r13 + 0xb0], ebp"),
        0x2e2089b: ("mov", "qword ptr [r13 + 0xb4], rax"),
        0x2e208a2: ("cmp", "byte ptr [r13 + 0xc2], 0"),
        0x2e20922: ("mov", "esi, 5"),
        0x2e20967: ("mov", "eax, 1"),
    }
    for pc, pair in expected.items():
        need(ins.get(pc) == pair, f"instruction at {pc:#x}")
    for pc, va in [(0x2e2014d, 0x2374730), (0x2e201b2, 0x24c7c50),
                   (0x2e20211, 0x23a3320), (0x2e2042e, ENTRY),
                   (0x2e204ef, 0x26d92b0), (0x2e20880, 0x25ebdb0)]:
        need(relative(code, pc, b"\xe8") == va, "direct call")
    sec = relative(code, 0x2e20527, b"\xf2\x0f\x10\x05")
    need(sec == 0x4592b0 and struct.unpack_from("<d", target.data,
         target._offset(".rodata", sec)) == (1.0,), "one second")
    for pc, va in [(0x2e2052f, 0x15ed960), (0x2e2058a, 0x162a9a0),
                   (0x2e20628, 0x16290d0), (0x2e206fa, 0x1629690),
                   (0x2e20927, 0x57e7100)]:
        slot = relative(code, pc, b"\xff\x15")
        need(target.slots.get(slot) == hex(va), "indirect call")
    for pc in (0x2e205b9, 0x2e20660):
        need(relative(code, pc, b"\x48\x8d\x1d") == 0x4679d0 and
             relative(code, pc+7, b"\x48\x8d\x05") == 0x4679d8 and
             relative(code, pc+14, b"\x48\x8d\x0d") == 0x4679d4, "fallback lanes")
    need(struct.unpack_from("<iII", target.data, target._offset(".rodata", 0x4679d0))
         == (2147473118, 86399, 999999999), "maximum timestamp")


def controls(target, code):
    for pc in CONTROLS:
        altered = bytearray(code)
        altered[pc-START] ^= 1
        try:
            check(target, bytes(altered))
        except ValueError:
            continue
        raise ValueError(f"control accepted at {pc:#x}")


def entry_check(target, obj, name):
    names, sec, pos, size = next(row for row in obj.functions() if name in row[0])
    need("14or_insert_with" in name and pos == 0 and size == 840, "entry symbol")
    raw, _ = obj.body(sec, pos, size)
    need(raw == (PRIOR / "bodies.bin").read_bytes(), "previous registration body")
    record, = json.loads((PRIOR / "census.json").read_text())["records"]
    refs = obj.relocations(sec)
    need(len(refs) == len(record["relocations"]) == 16, "entry relocations")
    linked = bytearray(raw)
    for field in record["relocations"]:
        at = field["offset"]
        kind, _, add = refs[at]
        need((kind, add) == (field["kind"], field["addend"]), "entry operand")
        struct.pack_into("<i", linked, at, field["target_destination"] - ENTRY - at - 4)
    need(linked == target.body(ENTRY, size), "entry placement")
    need(u.cause(obj.frame(sec, pos), target.frame(ENTRY)) == "equal", "entry unwind")
    return digest(raw)


def extract(path, target):
    obj = u.Object(path.read_bytes())
    _, sec, pos, length = next(row for row in obj.functions() if "request" in row[0])
    body, _ = obj.body(sec, pos, length)
    names = {}
    for at, (kind, index, add) in obj.relocations(sec).items():
        if pos <= at < pos + length and kind in (4, 9):
            sn, _, idx, _, _ = obj.syms[index]
            names[at-pos] = (obj.text(sn) or obj.section_name(idx)).removeprefix(".text.")
    roles = {}
    for role in ("14or_insert_with", "6insert", "21duration_from_seconds", "22overflowing_add_signed",
                 "8add_days", "4wall", "6rotate", "4open", "5write", "5flush", "Counters6record"):
        offset, = [pc for pc, symbol in names.items() if symbol.split("17h")[0].endswith(role)]
        roles[role] = offset
    entry = entry_check(target, obj, names[roles["14or_insert_with"]])
    return body, dict(roles=roles, registration=entry, length=length, sha256=digest(body))


def verify(target, source, record):
    code = target.body(START, 2734)
    check(target, code)
    controls(target, code)
    need(len(source) == record["length"] == 2986 and digest(source) == record["sha256"],
         "Rust symbol")
    need(record["registration"] == digest((PRIOR / "bodies.bin").read_bytes()), "entry")
    row, = json.loads((HERE / "windows.json").read_text())["windows"]
    need(row["target_body_sha256"] == digest(code) and row["start"] == START and
         row["end"] == START + len(code), "node extent")
    need(row["source"]["length"] == len(source) and row["source"]["body_sha256"] == digest(source)
         and row["comparison_mode"] == "extent-mismatch" and row["relocations"] is None,
         "no aligned comparison")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    target = u.load_target()
    body = (HERE / "object.bin").read_bytes()
    record = json.loads((HERE / "records.json").read_text())
    verify(target, body, record)
    if args.rebuild:
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(["bash", str(HERE / "build.sh"), folder], cwd=ROOT, check=True)
            deps = Path(folder) / "target/x86_64-unknown-linux-gnu/release/deps"
            obj, = deps.glob("request_entry*.request_entry.*rcgu.o")
            raw, meta = extract(obj, target)
            need(raw == body and meta == record, "compiler output changed")
    print("Request 2986 vs 2734, 16 controls, one second, no aligned credit")


if __name__ == "__main__":
    main()
