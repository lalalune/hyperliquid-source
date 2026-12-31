"""Static comparison of the node 115 USDC EVM-contract setter 0x55c86c0..0x55c8c5f (partial, unequal extent).

harness/ is a cargo workspace (rustc 1.95.0, release, opt-level 3, overflow checks, ThinLTO, l1 crate at 256 codegen units,
jemalloc global allocator) derived from RE-004-node115-address-ntl-totals. l1/src/spot_meta.rs holds the reconstruction.
The linked function Exch::set_usdc_evm_contract is read from the built executable symbol table. Nothing built or captured
is run. Relocated fields hold this build own displacements, so raw equality counts them as differences. Listings replace
rip displacements and branch targets, so GOT calls and direct calls compare as text.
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
START, SIZE, SYMBOL = 0x55C86C0, 1439, "set_usdc_evm_contract"
REG = re.compile(r"\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MSG = "                return Err(Error::Msg(\"Address is already used as EVM contract\"));\n"
SCAN = ("            for t in self.sc.tokens.iter() {\n                if let Some(c) = t.evm_contract {\n"
        "                    if c.address == addr {\n        " + MSG + "                    }\n                }\n            }\n")


def scan(cond):
    return "            if " + cond + " {\n" + MSG + "            }\n"


VARIANTS = {
    "balance-by-reference": [("fn total(&self, user: Address,", "fn total(&self, user: &Address,"), ("user_states.get(&user)", "user_states.get(user)"),
                             ("self.sc.total(sys, 0)", "self.sc.total(&sys, 0)"), ("black_box(Address([3; 20]))", "black_box(&Address([3; 20]))")],
    "scan-any-matches": [(SCAN, scan("self.sc.tokens.iter().any(|t| matches!(t.evm_contract, Some(c) if c.address == addr))"))],
    "scan-filter-map": [(SCAN, scan("self.sc.tokens.iter().filter_map(|t| t.evm_contract).any(|c| c.address == addr)"))],
    "scan-map-eq-some": [(SCAN, scan("self.sc.tokens.iter().any(|t| t.evm_contract.map(|c| c.address) == Some(addr))"))],
    "scan-is-some-unwrap": [(SCAN, scan("self.sc.tokens.iter().any(|t| t.evm_contract.is_some() && t.evm_contract.unwrap().address == addr)"))],
    "zero-literal": [("        let zero = Address([0; 20]);\n", ""), ("if addr != zero {", "if addr != Address([0; 20]) {")],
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


def shape(body, native):
    out = {}
    for mode in ("operands_exact", "registers_masked", "registers_and_stack_masked"):
        a, b = listing(native, START, mode), listing(body, 0, mode)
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
    text = (HERE / "harness/l1/src/spot_meta.rs").read_text()
    for old, new in edits:
        require(old in text, "variant edit")
        text = text.replace(old, new)
    (src / "l1/src/spot_meta.rs").write_text(text)
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
    r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--target", "x86_64-unknown-linux-gnu", "--offline",
                        "--locked", "--target-dir", str(out / "target")], cwd=src, env=env, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr[-4000:])
    exe = out / "target/x86_64-unknown-linux-gnu/release/hl_ev115_bin"
    elf = ELFFile(io.BytesIO(exe.read_bytes()))
    text_sec = elf.get_section_by_name(".text")
    hits = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if SYMBOL in s.name and s["st_size"]]
    require(len(hits) == 1, "symbols %d" % len(hits))
    off = hits[0]["st_value"] - text_sec["sh_addr"]
    return text_sec.data()[off:off + hits[0]["st_size"]]


def summary(body, native):
    cmp = shape(body, native)
    return "built %d frame %s masked %d stack-masked %d / %d" % (
        len(body), frame(body), cmp["registers_masked"]["equal_instructions"],
        cmp["registers_and_stack_masked"]["equal_instructions"], cmp["registers_masked"]["target_instructions"])


def audit(out, write, variants):
    target = Target()
    print("node 115", sha(target.data))
    native = target.body(START)
    require(len(native) == SIZE, "target size")
    if variants:
        for cgu in CGUS:
            print("(negative) l1 codegen-units=%d |" % cgu, summary(build(out, cgu=cgu), native))
        for key, edits in VARIANTS.items():
            print("(negative) %s |" % key, summary(build(out, edits), native))
        return
    body = build(out)
    cmp = shape(body, native)
    raw = sum(x == y for x, y in zip(body, native))
    print(hex(START), "target", len(native), "frame", frame(native), "| built", len(body), "frame", frame(body), "raw", raw,
          sha(body), json.dumps(cmp, sort_keys=True))
    rec = dict(start=START, end=START + SIZE, target_body_sha256=sha(native), symbol=SYMBOL, raw_equal_bytes=raw,
               source_offset=0, source_length=len(body), source_body_sha256=sha(body), comparison_mode="extent-mismatch",
               target_frame=frame(native), built_frame=frame(body), instruction_alignment=cmp)
    result = dict(target_sha256=sha(target.data), toolchain=TOOLCHAIN, records=[rec])
    for fname, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + chr(10)).encode())):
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
