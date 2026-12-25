"""Static comparison of the node 115 stored-order to frontend-row conversion pair 0x58e9e20..0x58ea8c9 (spot) and
0x58ea8d0..0x58eb379 (perp) (partial).

harness/ is a cargo workspace built with rustc 1.95.0 (release, opt-level 3, overflow checks, ThinLTO, four codegen
units for the l1 crate, tikv-jemallocator as the global allocator of the bin crate). The two STT_FUNC instances of
convert are read from the linked executable and told apart by the slab stand-in each one calls. Nothing built or
captured is run. Listings replace rip displacements and branch targets, so GOT calls compare equal as text; raw
equality counts relocated fields as different.
"""
import argparse
import difflib
import io
import json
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
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
from dispatch import Target, require, sha

TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
TARGETS = [("spot", 0x58E9E20, 2729), ("perp", 0x58EA8D0, 2729)]
REG = re.compile(r"\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|[a-d]h|bpl)\b")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
L = "l1/src/lib.rs"
VARIANTS = dict([
    ("codegen-units-1", (1, [])),
    ("codegen-units-2", (2, [])),
    ("thin-lto-off", (4, [("Cargo.toml", "lto = \"thin\"", "lto = false")])),
    ("fat-lto", (4, [("Cargo.toml", "lto = \"thin\"", "lto = \"fat\"")])),
    ("convert-pub-generic", (4, [(L, "pub(crate) fn convert<", "pub fn convert<")])),
])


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


def build(out, edits=(), cgu=4):
    ver = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    require(ver == TOOLCHAIN, ver)
    src = out / "harness"
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(HERE / "harness", src)
    cargo = (src / "Cargo.toml").read_text()
    require("codegen-units = 4\n" in cargo, "cgu line")
    (src / "Cargo.toml").write_text(cargo.replace("codegen-units = 4\n", "codegen-units = %d\n" % cgu))
    for path, old, new in edits:
        text = (src / path).read_text()
        require(text.count(old) == 1, "variant edit %r" % old[:40])
        (src / path).write_text(text.replace(old, new))
    env = {k: v for k, v in __import__("os").environ.items() if not k.startswith("CARGO_PROFILE") and k != "RUSTFLAGS"}
    env["CARGO_INCREMENTAL"] = "0"
    r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target-dir", str(out / "target")],
                       cwd=src, env=env, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr[-4000:])
    elf = ELFFile(io.BytesIO((out / "target/release/hl_cv_bin").read_bytes()))
    text = elf.get_section_by_name(".text")
    syms = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"]
    by_addr = dict((s["st_value"], s.name) for s in syms)
    found = dict()
    for s in syms:
        if "8hl_cv_l17convert17h" not in s.name:
            continue
        off = s["st_value"] - text["sh_addr"]
        body = text.data()[off:off + s["st_size"]]
        calls = [by_addr.get(int(i.op_str, 16), "") for i in MD.disasm(body, s["st_value"])
                 if i.mnemonic == "call" and i.op_str.startswith("0x")]
        kinds = [k for k in ("spot", "perp") if any(k + "_slab" in c for c in calls)]
        require(len(kinds) == 1 and kinds[0] not in found, "instance %s" % s.name)
        found[kinds[0]] = body
    require(sorted(found) == ["perp", "spot"], "instances")
    return found


def summary(name, body, native, start):
    cmp = shape(body, native, start)
    return "%s built %d frame %s masked %d stack-masked %d / %d" % (
        name, len(body), frame(body), cmp["registers_masked"]["equal_instructions"],
        cmp["registers_and_stack_masked"]["equal_instructions"], cmp["registers_masked"]["target_instructions"])


def audit(out, write, variants):
    target = Target()
    print("node 115", sha(target.data))
    natives = {n: target.body(a) for n, a, _ in TARGETS}
    for n, a, size in TARGETS:
        require(len(natives[n]) == size, "target size %x" % a)
    if variants:
        for key, (cgu, edits) in VARIANTS.items():
            found = build(out, edits, cgu)
            print("(negative) %s" % key, "|", " | ".join(summary(n, found[n], natives[n], a) for n, a, _ in TARGETS))
        return
    found = build(out)
    blob, records = b"", []
    for name, start, size in TARGETS:
        body, native = found[name], natives[name]
        cmp = shape(body, native, start)
        raw = sum(x == y for x, y in zip(body, native))
        print(hex(start), "target", len(native), "frame", frame(native), "| built", len(body), "frame", frame(body), "raw", raw,
              sha(body), json.dumps(cmp, sort_keys=True))
        records.append(dict(start=start, end=start + size, target_body_sha256=sha(native), symbol=name, raw_equal_bytes=raw,
                            source_offset=len(blob), source_length=len(body), source_body_sha256=sha(body),
                            comparison_mode="extent-mismatch", target_frame=frame(native), built_frame=frame(body),
                            instruction_alignment=cmp))
        blob += body
    result = dict(target_sha256=sha(target.data), toolchain=TOOLCHAIN, records=records)
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2) + chr(10)).encode())):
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
