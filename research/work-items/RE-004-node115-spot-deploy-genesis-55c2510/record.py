"""Static comparison of two node 115 spot deploy-genesis handlers (partial, unequal extents):
0x55c2510..0x55c2dac (2204 B, exchange layout A: totals +0x968, ledger +0xd88, books +0x3ad8) and
0x55c2db0..0x55c3676 (2246 B, layout B: totals +0x14d8, ledger +0x18f8, books +0x4648).

harness/ is a cargo workspace (rustc 1.95.0, release, opt-level 3, overflow checks, ThinLTO, l1 crate at 256 codegen units,
jemalloc global allocator) derived from RE-004-node115-usdc-evm-contract-55c86c0. l1/src/genesis.rs holds one macro body
instantiated for both layouts. The linked functions are read from the built executable symbol table. Nothing built or
captured is run. Relocated fields hold this build own displacements, so raw equality counts them as differences. Listings
replace rip displacements and branch targets, so GOT calls and direct calls compare as text.
"""
import argparse
import difflib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
from dispatch import Target, require, sha

TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
TARGETS = ((0x55C2510, 2204, "deploy_genesis_a"), (0x55C2DB0, 2246, "deploy_genesis_b"))
SRC = "l1/src/genesis.rs"
REG = re.compile(r"\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
LOOP = "for (user, amount) in balances {"
STUB = "    if black_box(false) { panic!() }\n"
VARIANTS = {
    "while-let-next": [(LOOP, "let mut it = balances.into_iter();\n                while let Some((user, amount)) = it.next() {")],
    "name-to-string": [("token: name.clone(),", "token: name.to_string(),")],
    "error-tags-from-0x10": [("Big([u8; 0x6e]) = 0,", "Big([u8; 0x6e]) = 0x10,")],
    "pair-array-tail": [("pub c: u64, pub d: u64 }", "pub c: [u64; 2] }")],
    "nounwind-stand-ins": [(STUB, "")],
}
CGUS = (1, 4, 16)
def listing(body, base, mode):
    rows = []
    for i in MD.disasm(body, base):
        o = re.sub(r"rip [+-] 0x[0-9a-f]+", "rip", i.op_str)
        if i.mnemonic == "call" or i.mnemonic.startswith("j"):
            o = re.sub(r"0x[0-9a-f]+", "L", o)
        if mode != "operands_exact":
            o = REG.sub("R", o)
        if mode == "registers_and_stack_masked":
            o = re.sub(r"\[rsp( \+ 0x[0-9a-f]+)?\]", "[rsp+S]", o)
        rows.append(i.mnemonic + " " + o)
    return rows


def shape(body, native, start):
    out = {}
    for mode in ("operands_exact", "registers_masked", "registers_and_stack_masked"):
        a, b = listing(native, start, mode), listing(body, 0, mode)
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        out[mode] = dict(target_instructions=len(a), built_instructions=len(b),
                         equal_instructions=sum(x.size for x in sm.get_matching_blocks()))
    return out


def frame(body):
    i = [x for x in MD.disasm(body[:32], 0) if x.mnemonic == "sub" and x.op_str.startswith("rsp")]
    return i[0].op_str.split(", ")[1] if i else None


def build(out, edits=(), cgu=256):
    ver = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    require(ver == TOOLCHAIN, ver)
    src = out / "harness"
    shutil.copytree(HERE / "harness", src, dirs_exist_ok=True)
    cargo = (HERE / "harness/Cargo.toml").read_text()
    cargo = cargo.replace("path = \"../../../../src/", "path = \"%s/" % (REPO / "src"))
    require("codegen-units = 256" in cargo, "cgu line")
    (src / "Cargo.toml").write_text(cargo.replace("codegen-units = 256", "codegen-units = %d" % cgu))
    text = (HERE / "harness" / SRC).read_text()
    for old, new in edits:
        require(old in text, "variant edit")
        text = text.replace(old, new)
    (src / SRC).write_text(text)
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
    r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--target", "x86_64-unknown-linux-gnu", "--offline",
                        "--locked", "--target-dir", str(out / "target")], cwd=src, env=env, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr[-4000:])
    exe = out / "target/x86_64-unknown-linux-gnu/release/hl_ev115_bin"
    elf = ELFFile(io.BytesIO(exe.read_bytes()))
    text_sec = elf.get_section_by_name(".text")
    bodies = []
    for _, _, symbol in TARGETS:
        hits = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if symbol in s.name and s["st_size"]]
        require(len(hits) == 1, "symbols %d" % len(hits))
        off = hits[0]["st_value"] - text_sec["sh_addr"]
        bodies.append(text_sec.data()[off:off + hits[0]["st_size"]])
    return bodies


def summary(bodies, natives):
    rows = []
    for (start, _, _), body, native in zip(TARGETS, bodies, natives):
        cmp = shape(body, native, start)
        rows.append("%x built %d frame %s masked %d stack-masked %d / %d" % (
            start, len(body), frame(body), cmp["registers_masked"]["equal_instructions"],
            cmp["registers_and_stack_masked"]["equal_instructions"], cmp["registers_masked"]["target_instructions"]))
    return " | ".join(rows)


def audit(out, write, variants):
    target = Target()
    print("node 115", sha(target.data))
    natives = [target.body(start) for start, _, _ in TARGETS]
    for (start, size, _), native in zip(TARGETS, natives):
        require(len(native) == size, "target size %x" % start)
    if variants:
        for cgu in CGUS:
            print("(negative) l1 codegen-units=%d |" % cgu, summary(build(out, cgu=cgu), natives))
        for key, edits in VARIANTS.items():
            print("(negative) %s |" % key, summary(build(out, edits), natives))
        return
    bodies = build(out)
    recs, offset = [], 0
    for (start, size, symbol), body, native in zip(TARGETS, bodies, natives):
        cmp = shape(body, native, start)
        raw = sum(x == y for x, y in zip(body, native))
        print(hex(start), "target", len(native), "frame", frame(native), "| built", len(body), "frame", frame(body), "raw", raw,
              sha(body), json.dumps(cmp, sort_keys=True))
        recs.append(dict(start=start, end=start + size, target_body_sha256=sha(native), symbol=symbol, raw_equal_bytes=raw,
                         source_offset=offset, source_length=len(body), source_body_sha256=sha(body),
                         comparison_mode="extent-mismatch", target_frame=frame(native), built_frame=frame(body),
                         instruction_alignment=cmp))
        offset += len(body)
    blob = b"".join(bodies)
    result = dict(target_sha256=sha(target.data), toolchain=TOOLCHAIN, records=recs)
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + chr(10)).encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--variants", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write, args.variants)
