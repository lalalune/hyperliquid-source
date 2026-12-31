"""Static #115 UserOutcome vault checks and rust-alloc search comparisons."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "admission", HERE.parent / "RE-010-node115-dispatch-admission/verify.py")
ad = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ad)
require = ad.require
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
        "-Coverflow-checks=yes", "-Ccodegen-units=16", "--crate-type=lib",
        "--emit=obj", "lookup.rs"]
SLOT = 0x64dfb50
CALLERS = {
    # Map field, tree function, deque function.
    0x283b5b0: (0xa18, 0x1d65fc0, 0x24cd450),
    0x567c830: (0xa18, 0x4d38240, 0x57f8ff0),
    0x567d220: (0x1588, 0x4d38240, 0x57f8ff0),
}


def build():
    functions = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(RUST + ["--out-dir", tmp], cwd=HERE, check=True)
        for path in sorted(Path(tmp).glob("*.o")):
            obj = path.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                for name in names:
                    for method in ("search_tree", "binary_search_by"):
                        if f"{len(method)}{method}17h" not in name:
                            continue
                        require(name.startswith("_ZN5alloc") and method not in functions, name)
                        refs = ad.symbols(obj, name)
                        require(fields == [x[:3] for x in refs], "ELF relocation section")
                        offsets = [32] if method == "search_tree" else [68, 227, 272, 384, 430]
                        require(refs == [(n, 9, -4, "memcmp") for n in offsets], method)
                        rel = [dict(offset=n, width=4, kind=k, addend=a, symbol=s, slot=SLOT)
                               for n, k, a, s in refs]
                        functions[method] = (name, body, rel, ad.digest(obj))
    return functions


def bind(source, target, va, rel):
    require(len(source) == len(target), "extent")
    linked = bytearray(source)
    for r in rel:
        off = r["offset"]
        require(source[off:off+4] == bytes(4), "object displacement")
        struct.pack_into("<i", linked, off, r["slot"] + r["addend"] - va - off)
    require(linked == target, "linked body")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def guard(va, body):
    offset, tree, deque = CALLERS[va]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = {ins.address - va: (ins.mnemonic + " " + ins.op_str).strip()
           for ins in decoder.disasm(body, va)}
    expected = {
        3: "cmp byte ptr [rcx + 0x2a9], 0", 10: f"je {va+0x23:#x}",
        12: "cmp byte ptr [rcx + 0x2a8], 0", 19: f"je {va+0x2d:#x}",
        0x15: "mov word ptr [rax + 0x10], 0x193", 0x1b: "mov byte ptr [rax + 0x12], 7",
        0x23: "mov word ptr [rax + 0x10], 0x92",
        0x5f: "xor edx, edx", 0x61: f"cmp rdx, qword ptr [rcx + {offset:#x}]",
        0x6b: f"jno {va+0xb9:#x}", 0x74: "test r8, r8", 0x77: f"je {va+0xe4:#x}",
        0x99: f"call {tree:#x}", 0xa7: "cmp byte ptr [rsp + 0x20], 0",
        0xac: f"jne {va+0xe4:#x}", 0xae: "mov word ptr [rax + 0x10], 0x15",
        0xb4: f"jmp {va+0x5dd:#x}", 0xb9: f"lea rdi, [rcx + {offset:#x}]",
        0xce: f"call {deque:#x}", 0xd9: "mov rdx, rax", 0xdf: "test rdx, rdx",
        0xe2: f"je {va+0xae:#x}", 0x5dd: "mov byte ptr [rax], 0xf",
    }
    for off, ins in expected.items():
        require(ops.get(off) == ins, f"{va+off:#x}: {ops.get(off)} != {ins}")
    return {hex(va + off): ins for off, ins in ops.items() if off < 0xe4 or off == 0x5dd}


def replay():
    im = ad.load_image(expected=ad.SHA256)
    print(ad.SHA256, subprocess.check_output(RUST[:2]+["-V"], text=True).strip())
    slots = [(kind, addend, index) for addr, kind, addend, index in im.relocations()
             if addr == SLOT]
    require(len(slots) == 1 and slots[0][:2] == (6, 0), "GLOB_DAT")
    pos = im.named[".dynsym"]["offset"] + slots[0][2]*24
    name = struct.unpack_from("<I", im.blob, pos)[0]
    require(ad.string(ad.part(im.blob, im.named[".dynstr"]), name) == "memcmp", "GOT symbol")
    callers = []
    for va in CALLERS:
        _, end = im.exact_fde(va)
        require(end-va == 2541, "caller extent")
        body = ad.read(im, va, end-va)
        callers.append(dict(start=va, end=end, sha256=ad.digest(body), sites=guard(va, body)))
        for pos in (0x77, 0xac, 0xe2):
            reject(guard, va, ad.mutate(body, pos))
    functions = build()
    require(functions == build(), "repeat compilation")
    rebuilt = bytearray()
    records = []
    for va, method in [(0x1d65fc0, "search_tree"), (0x4d38240, "search_tree"),
                       (0x57f8ff0, "binary_search_by"), (0x24cd450, "binary_search_by")]:
        symbol, source, rel, obj_hash = functions[method]
        _, end = im.exact_fde(va)
        target = ad.read(im, va, end-va)
        bind(source, target, va, rel)
        check = ad.compare(source, target, rel)
        require(check["relocation_qualified"], "outside relocations")
        for i in range(len(target)):
            reject(bind, source, ad.mutate(target, i), va, rel)
        reject(bind, source[:-1], target, va, rel)
        records.append(dict(start=va, end=end, file_offset=im.offset(va),
                            target_body_sha256=ad.digest(target), source_offset=len(rebuilt),
                            source_body_sha256=ad.digest(source), symbol=symbol,
                            object_sha256=obj_hash, relocations=rel, comparison=check))
        rebuilt.extend(source)
        print(f"{va:#x}..{end:#x} {method} raw {check['raw_equal_bytes']}/{len(target)}, "
              f"outside relocations {check['equal_non_relocation_bytes']}/"
              f"{check['non_relocation_bytes']}, {len(rel)} memcmp fields -> {SLOT:#x}")
    print("Two equal builds. Rejected 9 guard changes, 1440 target byte changes and 4 truncations.")
    data = dict(target_sha256=ad.SHA256, rust=RUST, callers=callers, records=records)
    for name, value in [("records.json", json.dumps(data, indent=2, sort_keys=True)+"\n"),
                        ("rebuilt.hex", rebuilt.hex()+"\n")]:
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(value)
        require(path.read_text() == value, name)
        print(name, ad.digest(value.encode()))


if __name__ == "__main__":
    replay()
