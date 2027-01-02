#!/usr/bin/env python3
"""RE-001 (issue 3913): build the probe of this packet and compare it with node 115 0x548ebd0.

Usage: python3 -B research/work-items/RE-001-l1-shared-bole-capped-change-548ebd0-partial/compare.py BUILD_DIR [--diff] [--disasm] [--variants]

Static comparison only: the node binary is read, never run. Prints the target and probe sizes, the number of
instructions equal after branch targets, call targets and rip-relative displacements are blanked, the ordered
call sequence of both bodies, and the node facts the README cites. Nothing here is a byte match.
"""
import difflib
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TARGET = (0x548ebd0, 2132)
NEEDLE = "10user_state5apply"


def segments(blob):
    phoff = struct.unpack_from("<Q", blob, 0x20)[0]
    out = []
    for i in range(struct.unpack_from("<H", blob, 0x38)[0]):
        p_type, _f, offset, vaddr, _pa, filesz = struct.unpack_from("<IIQQQQ", blob, phoff + i * 56)
        if p_type == 1:
            out.append((vaddr, offset, filesz))
    return out


def read(blob, va, size):
    for vaddr, offset, filesz in segments(blob):
        if vaddr <= va < vaddr + filesz:
            return blob[offset + va - vaddr: offset + va - vaddr + size]
    raise ValueError(hex(va))


def relative_slots(blob):
    """GOT slot -> target for R_X86_64_RELATIVE entries of .rela.dyn."""
    shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    slots = {}
    for i in range(struct.unpack_from("<H", blob, 0x3C)[0]):
        _n, sh_type, _fl, _a, off, size, _l, _i, _al, ent = struct.unpack_from("<IIQQQQIIQQ", blob, shoff + i * 64)
        if sh_type == 4 and ent == 24:
            for j in range(0, size, 24):
                r_off, info, addend = struct.unpack_from("<QQq", blob, off + j)
                if info & 0xFFFFFFFF == 8:
                    slots[r_off] = addend
    return slots


def decode(blob, va, size):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return list(md.disasm(read(blob, va, size), va))


def normalized(ins_list):
    rows = []
    for ins in ins_list:
        op = ins.op_str
        if ins.mnemonic.startswith("j") or ins.mnemonic == "call":
            op = re.sub(r"0x[0-9a-f]+", "T", op)
        op = re.sub(r"rip [+-] 0x[0-9a-f]+", "rip+R", op)
        rows.append(ins.mnemonic + " " + op)
    return rows


def rip_target(ins):
    m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
    if not m:
        return None
    return ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)


def node_calls(blob, ins_list):
    slots = relative_slots(blob)
    seq = []
    for ins in ins_list:
        if ins.mnemonic != "call":
            continue
        if ins.op_str.startswith("0x"):
            seq.append(ins.op_str)
        else:
            where = rip_target(ins)
            seq.append("got:" + (hex(slots[where]) if where in slots else ("slot" + hex(where) if where else ins.op_str)))
    return seq


def locations(blob, ins_list):
    slots = relative_slots(blob)
    out = []
    for ins in ins_list:
        where = rip_target(ins)
        if ins.mnemonic == "lea" and where in slots:
            ptr = slots[where]
            length, line, col = struct.unpack_from("<QII", read(blob, where + 8, 16))
            if 0 < length < 200:
                text = read(blob, ptr, length)
                if text.endswith(b".rs"):
                    out.append(f"{text.decode()}:{line}:{col}")
    return sorted(set(out))


def constants(blob, ins_list):
    out = []
    for ins in ins_list:
        m = re.match(r"movabs r[a-z0-9]+, (0x[0-9a-f]+)", ins.mnemonic + " " + ins.op_str)
        if m:
            value = struct.unpack("<d", struct.pack("<Q", int(m.group(1), 16)))[0]
            if 1e-3 < value < 1e3:
                out.append(value)
        where = rip_target(ins)
        if ins.mnemonic in ("movsd", "ucomisd", "subsd") and where is not None and where < 0x1400000:
            out.append(struct.unpack("<d", read(blob, where, 8))[0])
    return out


def callers(blob, dest):
    """Direct E8 rel32 calls to dest in executable segments (byte scan)."""
    phoff = struct.unpack_from("<Q", blob, 0x20)[0]
    found = []
    for i in range(struct.unpack_from("<H", blob, 0x38)[0]):
        p_type, flags, offset, vaddr, _pa, filesz = struct.unpack_from("<IIQQQQ", blob, phoff + i * 56)
        if p_type != 1 or not flags & 1:
            continue
        data = blob[offset: offset + filesz]
        for m in re.finditer(rb"\xe8", data):
            at = m.start()
            if at + 5 <= len(data) and vaddr + at + 5 + struct.unpack_from("<i", data, at + 1)[0] == dest:
                found.append(hex(vaddr + at))
    return found


def returns_pointer(ins_list):
    """True if any ret is preceded by a mov rax, <reg> after the last pop sequence starts."""
    for i, ins in enumerate(ins_list):
        if ins.mnemonic == "ret":
            j = i - 1
            while j >= 0 and ins_list[j].mnemonic == "pop":
                j -= 1
            if j >= 0 and ins_list[j].mnemonic == "add" and ins_list[j].op_str.startswith("rsp"):
                j -= 1
            if j >= 0 and ins_list[j].mnemonic == "mov" and ins_list[j].op_str.startswith("rax,"):
                return True
    return False


def probe_symbol(path):
    text = subprocess.run(["nm", "-S", "--defined-only", str(path)], check=True, capture_output=True, text=True).stdout
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 4 and NEEDLE in parts[3]:
            return int(parts[0], 16), int(parts[1], 16)
    raise SystemExit("probe symbol not found")


def probe_calls(path, va, size):
    text = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", f"--start-address={va}",
                           f"--stop-address={va + size}", str(path)], check=True, capture_output=True, text=True).stdout
    seq = []
    for line in text.splitlines():
        if "\tcall " in line or "call   " in line:
            m = re.search(r"<([^>+]+)", line)
            name = m.group(1) if m else line.split("call", 1)[1].strip()
            name = re.sub(r"17h[0-9a-f]{16}E$", "", name)
            seq.append(name.split("@")[0][-40:])
    return seq


def build(out, src=None):
    src = src or HERE / "probe"
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet",
           "--manifest-path", str(src / "Cargo.toml"), "--target-dir", str(out)]
    print("build probe: cargo +1.95.0 build --release --offline --locked (CARGO_INCREMENTAL=0)", flush=True)
    subprocess.run(cmd, check=True, env={**os.environ, "CARGO_INCREMENTAL": "0"})
    return out / "release/libhl_us.so"

VARIANTS = [
    ("first field Option<u64> plus a u64 (the 0x5491190 probe layout)",
     "pub first: Option<(u8, u64)>, pub cash", "pub first: Option<u64>, second: u64, pub cash"),
    ("first field Option<[u8; 8]> plus a u64",
     "pub first: Option<(u8, u64)>, pub cash", "pub first: Option<[u8; 8]>, second: u64, pub cash"),
    ("match on the reserve update result instead of ?",
     "let pool = change(pool.clone(), borrow, reduce, &opts, &mut moved, &mut leg.shares)?;",
     "let pool = match change(pool.clone(), borrow, reduce, &opts, &mut moved, &mut leg.shares) { Ok(p) => p, Err(e) => return Err(e) };"),
    ("request with a Cell field (not Freeze, so the &Req pointer loses noalias readonly)",
     "    pub reduce: bool,\n}", "    pub reduce: bool,\n    pub cell: std::cell::Cell<u8>,\n}"),
    ("request moved in by value instead of &Req",
     "pub fn apply(user: &UserBole, req: &Req) ->", "pub fn apply(user: &UserBole, req: Req) ->",
     ("apply(u, a)", "apply(u, unsafe { std::ptr::read(a) })", "apply(u, b)", "apply(u, unsafe { std::ptr::read(b) })")),    ("request moved in by value and destructured with let Req { .. } = req",
     "pub fn apply(user: &UserBole, req: &Req) -> Result<(Option<Payload>, u64), Error> {\n    let (token, amount, reserves, opts, address, borrow, reduce) = (req.token, req.amount, req.reserves, req.opts, req.address, req.borrow, req.reduce);",
     "pub fn apply(user: &UserBole, req: Req) -> Result<(Option<Payload>, u64), Error> {\n    let Req { token, amount, reserves, opts, address, borrow, reduce } = req;",
     ("apply(u, a)", "apply(u, unsafe { std::ptr::read(a) })", "apply(u, b)", "apply(u, unsafe { std::ptr::read(b) })")),
]


def run_variants(out):
    """Negative results: each variant replaces one exact text of probe/l1/src/bole/user_state.rs."""
    import shutil
    base = (HERE / "probe/l1/src/bole/user_state.rs").read_text()
    a = normalized(decode(NODE.read_bytes(), *TARGET))
    for i, (name, old, new, *lib) in enumerate(VARIANTS):
        if not (base.count(old) == 1):
            raise AssertionError(name)
        src = out / f"variant{i}"
        if src.exists():
            shutil.rmtree(src)
        shutil.copytree(HERE / "probe", src)
        (src / "l1/src/bole/user_state.rs").write_text(base.replace(old, new))
        if lib:
            text = (src / "l1/src/lib.rs").read_text()
            pairs = lib[0]
            for j in range(0, len(pairs), 2):
                if not (text.count(pairs[j]) == 1):
                    raise AssertionError(pairs[j])
                text = text.replace(pairs[j], pairs[j + 1])
            (src / "l1/src/lib.rs").write_text(text)
        so = build(out / "vt", src)
        sva, ssize = probe_symbol(so)
        b = normalized(decode(so.read_bytes(), sva, ssize))
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        same = sum(blk.size for blk in sm.get_matching_blocks())
        mn = difflib.SequenceMatcher(None, [x.split()[0] for x in a], [x.split()[0] for x in b], autojunk=False)
        print(f"variant {i} ({name}): {ssize} B {len(b)} ins | equal normalized ins {same} of {len(a)} | "
              f"mnemonic ratio {mn.ratio():.3f}")


def main():
    node = NODE.read_bytes()
    va, size = TARGET
    target = decode(node, va, size)
    print(f"target {hex(va)} {size} B {len(target)} ins")
    print("target locations:", locations(node, target))
    print("target f64 constants:", constants(node, target))
    print("target calls in order:", " ".join(node_calls(node, target)))
    print("target direct callers:", callers(node, va), "| returns result pointer in rax:", returns_pointer(target))
    if "--disasm" in sys.argv:
        for ins in target:
            where = rip_target(ins)
            note = f"  ; {hex(where)}" if where is not None else ""
            print(f"  {ins.address:x} {ins.mnemonic} {ins.op_str}{note}")
    if len(sys.argv) < 2 or sys.argv[1].startswith("--"):
        return
    so = build(Path(sys.argv[1]).resolve())
    sva, ssize = probe_symbol(so)
    mine = decode(so.read_bytes(), sva, ssize)
    a, b = normalized(target), normalized(mine)
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    same = sum(blk.size for blk in sm.get_matching_blocks())
    mn = difflib.SequenceMatcher(None, [x.split()[0] for x in a], [x.split()[0] for x in b], autojunk=False)
    print(f"probe apply {ssize} B {len(b)} ins | equal normalized ins {same} of {len(a)} | "
          f"mnemonic ratio {mn.ratio():.3f}")
    print("probe calls in order:", " ".join(probe_calls(so, sva, ssize)))
    if "--variants" in sys.argv:
        run_variants(Path(sys.argv[1]).resolve())
    if "--diff" in sys.argv:
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag != "equal":
                print(tag, "node:", a[i1:i2][:8], "probe:", b[j1:j2][:8])


if __name__ == "__main__":
    main()
