"""Shape comparison of node 115 0x1769260 (EIP-7702 authorization list -> wire authorization list,
in-place collect, 452 B) against the linked harness build (built-*.bin). The linked bodies carry harness
addresses; qualify.py does the relocation-qualified byte comparison on the post-LTO objects.

Static only: reads the authenticated 115 image and the committed build output (built-*.bin).
--rebuild rebuilds harness/ offline (cargo +1.95.0 --offline --locked). Fetch the pinned crates once with
`cargo +1.95.0 fetch --locked --manifest-path harness/Cargo.toml` (alloy-eip7702 =0.6.3, alloy-primitives,
tikv-jemallocator 0.6.0). The alloy-eip7702 source directory is remapped to the node vendor path, which is the
file of the panic Location literal.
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
    "authwire": {"start": 0x1769260, "bin": "built-authwire.bin",
                 "needle": "in_place_collect18from_iter_in_place"},
}
CRATE = "evm_auth_wire_1769260"
VENDOR_PATH = "/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-eip7702"


def eip7702_dir(harness=None):
    meta = subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--locked", "--format-version", "1",
                           "--manifest-path", str((harness or PACKET / "harness") / "Cargo.toml")],
                          check=True, capture_output=True, text=True).stdout
    pkgs = [p for p in json.loads(meta)["packages"] if p["name"] == "alloy-eip7702"]
    require(len(pkgs) == 1 and pkgs[0]["version"] == "0.6.3", "expected alloy-eip7702 0.6.3")
    return str(Path(pkgs[0]["manifest_path"]).parent)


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


def cargo(verb, tmp, extra=(), env=None, harness=None, remap=True):
    cmd = ["cargo", "+1.95.0", verb, "--release", "--offline", "--locked",
           "--manifest-path", str((harness or PACKET / "harness") / "Cargo.toml"), "--target-dir", tmp, *extra]
    env = dict(os.environ if env is None else env)
    env.pop("RUSTFLAGS", None)
    if remap:
        env["RUSTFLAGS"] = "--remap-path-prefix=%s=%s" % (eip7702_dir(harness), VENDOR_PATH)
    return subprocess.run(cmd, check=True, env=env, capture_output=True, text=True)


REMARK = re.compile(r"inline \((success|missed)\): .(\S+?). (?:not )?inlined into .(\S+?). .*?cost=(-?\d+), threshold=(\d+)")


def short(sym):
    sym = re.sub(r"17h[0-9a-f]{16}E.*", "", sym)
    for key in ("AuthorizationWire$u20$as$u20$core..convert..From", "from_iter_in_place", "y_parity",
                "strip_signature", "user_a", "user_b", "auth_list_wire"):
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

BODY = ("        let (y, r, s) = (a.y_parity(), a.r(), a.s());\n        let i = a.strip_signature();\n"
        "        Self { chain_id: i.chain_id, address: i.address, nonce: i.nonce, y_parity: y, r, s }\n")
CONTROLS = {
    "no-strip": ("src/main.rs", BODY,
                 "        Self { chain_id: a.chain_id, address: a.address, nonce: a.nonce, y_parity: a.y_parity(),"
                 " r: a.r(), s: a.s() }\n"),
    "y-first": ("src/main.rs", BODY,
                "        let y_parity = a.y_parity();\n        Self { chain_id: a.chain_id, address: a.address,"
                " nonce: a.nonce, y_parity, r: a.r(), s: a.s() }\n"),
    "system-alloc": ("src/main.rs",
                     "\x23[global_allocator]\nstatic GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n", ""),
}


def control(name):
    '''Negative control: rebuild a patched copy of harness/ and report the shape difference.'''
    import shutil
    path, old, new = CONTROLS[name]
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "harness"
        shutil.copytree(PACKET / "harness", copy, ignore=shutil.ignore_patterns("target"))
        text = (copy / path).read_text()
        require(text.count(old) == 1, "control anchor missing: " + name)
        (copy / path).write_text(text.replace(old, new))
        fresh = rebuild(harness=copy)
    image = Image(TARGET.read_bytes())
    for key in UNITS:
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
