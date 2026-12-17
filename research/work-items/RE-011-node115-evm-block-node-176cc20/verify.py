"""Shape comparison of node 115 0x176cc20 (Reth115 wire block -> node EVM block conversion, 605 B) and its
transaction collect 0x176ef00 (Vec<TransactionSignedWire> -> Vec<TransactionSigned>, 427 B) against the
linked harness build (built-*.bin). The linked bodies carry harness addresses; qualify.py
does the relocation-qualified byte comparison on the post-LTO objects.

Static only: reads the authenticated 115 image and the committed build output (built-*.bin).
--rebuild rebuilds harness/ offline (cargo +1.95.0 --offline --locked; once_cell 1.21.4 and
tikv-jemallocator 0.6.0 come from the local cargo registry cache) and checks that the rebuilt
function bodies equal the committed ones before comparing.
"""
import argparse
import difflib
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
UNITS = {
    "blocknode": {"start": 0x176CC20, "bin": "built-blocknode.bin",
                  "needle": "hlevm..EvmBlock$u20$as$u20$core..convert..From$LT$hlevm..SealedBlockWire"},
    "txnode": {"start": 0x176EF00, "bin": "built-txnode.bin",
               "needle": "spec_from_iter_nested..SpecFromIterNested"},
    "blockdrop": {"start": 0x176BF90, "bin": "built-blockdrop.bin",
                  "needle": "drop_in_place$LT$hlevm..EvmBlock$GT$"},
    "hashinit": {"start": 0x176ECF0, "bin": "built-hashinit.bin",
                 "needle": "once_cell3imp17OnceCell$LT$T$GT$10initialize28_$u7b$$u7b$closure"},
}
CRATE = "evm_block_node_176cc20"


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(hashlib.sha256(data).hexdigest() == TARGET_SHA, "Target digest differs")
        self.data = data
        self.sections = sections(data)

    def read(self, va, size):
        for s in self.sections:
            if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return self.data[at:at + size]
        raise ValueError("Unmapped %x" % va)

    def extent(self, start):
        _, fdes = eh_frame_records(self.data, self.sections)
        hits = [f for f in fdes if f["start"] == start]
        require(len(hits) == 1, "Expected one FDE at %x" % start)
        return hits[0]

    def text(self):
        s = [s for s in self.sections if s["name"] == ".text"][0]
        return s["address"], self.data[s["offset"]:s["offset"] + s["size"]]


def shape(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out, calls, end = [], [], 0
    for i in md.disasm(code, base):
        end = i.address + i.size - base
        op = i.op_str
        if i.mnemonic == "call" or i.mnemonic.startswith("j"):
            if re.fullmatch(r"0x[0-9a-f]+", op):
                if i.mnemonic == "call":
                    calls.append(int(op, 16))
                op = "L"
        op = re.sub(r"rip [+-] 0x[0-9a-f]+", "rip + X", op)
        if i.mnemonic == "nop":
            continue
        out.append((i.mnemonic + " " + op).strip())
    require(end == len(code), "Disassembly does not cover the body")
    return out, calls


def callers(image, start):
    base, text = image.text()
    hits = []
    at = -1
    while True:
        at = text.find(b"\xe8", at + 1)
        if at < 0 or at + 5 > len(text):
            break
        if base + at + 5 + struct.unpack_from("<i", text, at + 1)[0] == start:
            hits.append(hex(base + at))
    return hits


def compare(image, key, built):
    unit = UNITS[key]
    fde = image.extent(unit["start"])
    size = fde["end"] - fde["start"]
    target = image.read(unit["start"], size)
    t, tcalls = shape(target, unit["start"])
    b, bcalls = shape(built, 0)
    diff = [x for x in difflib.unified_diff(t, b, lineterm="", n=0) if not x.startswith(("@@", "---", "+++"))]
    return {
        "target": {"start": hex(unit["start"]), "size": size, "sha256": hashlib.sha256(target).hexdigest()},
        "built_size": len(built),
        "byte_match": target == built,
        "instructions": {"target": len(t), "built": len(b)},
        "direct_calls": {"target": len(tcalls), "built": len(bcalls)},
        "target_call_destinations": [hex(x) for x in tcalls],
        "callers": callers(image, unit["start"]),
        "shape_diff_lines": len(diff),
        "target_only": [x[1:] for x in diff if x.startswith("-")],
        "built_only": [x[1:] for x in diff if x.startswith("+")],
    }


def facts(image, bodies):
    return {key: compare(image, key, bodies[key]) for key in UNITS}


def committed():
    return {key: (PACKET / unit["bin"]).read_bytes() for key, unit in UNITS.items()}


def cargo(verb, tmp, extra=(), env=None, harness=None):
    cmd = ["cargo", "+1.95.0", verb, "--release", "--offline", "--locked",
           "--manifest-path", str((harness or PACKET / "harness") / "Cargo.toml"), "--target-dir", tmp, *extra]
    env = dict(os.environ if env is None else env)
    env.pop("RUSTFLAGS", None)
    return subprocess.run(cmd, check=True, env=env, capture_output=True, text=True)


REMARK = re.compile(r"inline \((success|missed)\): .(\S+?). (?:not )?inlined into .(\S+?). .*?cost=(-?\d+), threshold=(\d+)")


def short(sym):
    sym = re.sub(r"17h[0-9a-f]{16}E.*", "", sym)
    for key in ("EvmBlock$u20$as$u20$core..convert..From", "from_sealed_parts", "reseal", "SpecFromIterNested",
                "drop_in_place$LT$hlevm..BlockBody$GT$", "get_or_try_init", "initialize"):
        if key in sym:
            return key
    return None


def remarks():
    with tempfile.TemporaryDirectory() as tmp:
        log = cargo("rustc", tmp, ["--", "-Cremark=inline", "-Cdebuginfo=1"]).stderr
    rows = []
    for m in REMARK.finditer(log):
        status, callee, caller, cost, threshold = m.groups()
        ce, cr = short(callee), short(caller)
        if ce and cr and ce != cr:
            rows.append("%s %s -> %s cost=%s threshold=%s" % (status, ce, cr, cost, threshold))
    return sorted(rows)


def rebuild(env=None, harness=None):
    with tempfile.TemporaryDirectory() as tmp:
        cargo("build", tmp, env=env, harness=harness)
        exe = Path(tmp) / "release" / CRATE
        data = exe.read_bytes()
        secs = sections(data)
        nm = subprocess.run(["nm", "-S", "--defined-only", str(exe)], check=True, capture_output=True, text=True).stdout
        out = {}
        for key, unit in UNITS.items():
            rows = [line.split() for line in nm.splitlines() if unit["needle"] in line]
            if env is not None and not rows:
                out[key] = None
                continue
            require(len(rows) == 1, "Expected one %s symbol, got %d" % (key, len(rows)))
            va, size = int(rows[0][0], 16), int(rows[0][1], 16)
            sec = [s for s in secs if s["address"] and s["address"] <= va < s["address"] + s["size"]][0]
            at = sec["offset"] + va - sec["address"]
            out[key] = data[at:at + size]
        return out

CONTROLS = {
    "inline-reseal": [("hlevm/src/lib.rs", "        Self { header: header.reseal(), body }",
                       "        let hash = header.hash();\n        Self { header: CachedHeader::new(header.header, hash), body }")],
    "no-from-sealed-parts": [("hlevm/src/lib.rs", "EvmBlock::from_sealed_parts(CachedHeader::new(header, hash), body)",
                              "EvmBlock { header: CachedHeader::new(header, hash).reseal(), body }")],
    "nounwind-bytes-drop": [("rethp/src/lib.rs", "unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) }", "")],
    "no-repr-c-block": [("hlevm/src/lib.rs", "\x23[repr(C)]\npub struct EvmBlock", "pub struct EvmBlock")],
    "system-alloc": [("src/main.rs",
                      "\x23[global_allocator]\nstatic GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n", "")],
}


def control(name):
    '''Negative control: rebuild a patched copy of harness/ and report the shape difference.'''
    import shutil
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "harness"
        shutil.copytree(PACKET / "harness", copy, ignore=shutil.ignore_patterns("target"))
        for path, old, new in CONTROLS[name]:
            text = (copy / path).read_text()
            require(text.count(old) == 1, "control anchor missing: " + name)
            (copy / path).write_text(text.replace(old, new))
        fresh = rebuild(env=dict(os.environ), harness=copy)
    image = Image(TARGET.read_bytes())
    for key in UNITS:
        if fresh[key] is None:
            print("control=%s %s not emitted as a separate function" % (name, key))
            continue
        f = compare(image, key, fresh[key])
        print("control=%s %s built_size=%d shape_diff_lines=%d" % (name, key, f["built_size"], f["shape_diff_lines"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true", help="store rebuilt bodies as built-*.bin")
    ap.add_argument("--cgu", type=int, help="negative control: rebuild with another codegen-units count")
    ap.add_argument("--remarks", action="store_true", help="print LLVM inline remarks for the end path")
    ap.add_argument("--control", choices=sorted(CONTROLS), help="negative control on a patched harness copy")
    args = ap.parse_args()
    if args.control:
        control(args.control)
        return
    if args.remarks:
        print("\n".join(remarks()))
        return
    if args.cgu:
        env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(args.cgu))
        fresh = rebuild(env)
        image = Image(TARGET.read_bytes())
        for key in UNITS:
            if fresh[key] is None:
                print("cgu=%d %s not emitted as a separate function (inlined into its caller)" % (args.cgu, key))
                continue
            f = {key: compare(image, key, fresh[key])}
            print("cgu=%d %s built_size=%d shape_diff_lines=%d" % (args.cgu, key, f[key]["built_size"], f[key]["shape_diff_lines"]))
        return
    if args.rebuild:
        fresh = rebuild()
        if args.write:
            for key, unit in UNITS.items():
                (PACKET / unit["bin"]).write_bytes(fresh[key])
        bodies = committed()
        for key in UNITS:
            print(key, "rebuilt body equals committed:", fresh[key] == bodies[key])
            require(fresh[key] == bodies[key], "Rebuilt %s body differs from committed" % key)
    else:
        bodies = committed()
    print(json.dumps(facts(Image(TARGET.read_bytes()), bodies), indent=1))


if __name__ == "__main__":
    main()
