"""Static comparison of the node 115 per-maker match step pair 0x5911dd0..0x591273f and 0x5912740..0x59130af (partial).

harness/ is a cargo workspace built with rustc 1.95.0 (release, opt-level 3, overflow checks, ThinLTO, one codegen
unit for the l1 crate, tikv-jemallocator as the global allocator of the bin crate). The STT_FUNC step_234 and step_600
are read from the linked executable. Nothing built or captured is run. Listings replace rip displacements and branch
targets, so GOT calls compare equal as text; raw equality counts relocated fields as different.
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
TARGETS = [("step8step_234", 0x5911DD0, 2415), ("step8step_600", 0x5912740, 2415)]
REG = re.compile(r"\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|[a-d]h|bpl)\b")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
M, S = "l1/src/model.rs", "l1/src/step.rs"
LEG = "pub enum Leg { Cross { a: [u64; 4], v: Option<Vec<[u8; 32]>>, b: [u64; 9] }, Iso { a: [u64; 4], v: Option<Vec<[u8; 32]>>, b: [u64; 9] } }"
EARLY = "    let px = taker.px;\n    let side = taker.side;\n"
VARIANTS = {
    "codegen-units-256": (256, []),
    "leg-none-variant-instead-of-option": (1, [(M, LEG, LEG[:-2] + ", None }"), (M, "pub leg: Option<Leg>,", "pub leg: Leg,")]),
    "fills-as-tuple": (1, [(M, "pub fills: [Fill; 2],", "pub fills: (Fill, Fill),"), (S, "-> [Fill; 2] {", "-> (Fill, Fill) {"),
                           (S, "fills: [Fill; 2], px", "fills: (Fill, Fill), px"), (S, "[mk(false), mk(true)]", "(mk(false), mk(true))")]),
    "px-side-read-after-reduce-only": (1, [(S, EARLY + "    if is_vault", "    if is_vault"),
                                           (S, "    let mut sz = avail.min(remaining);\n", "    let mut sz = avail.min(remaining);\n" + EARLY),
                                           (S, "((pos <= 0) ^ side)", "((pos <= 0) ^ taker.side)")]),
    "buyer-seller-direct": (1, [(S, "    let users = (taker.user, resting.user);\n    let bs = if taker.side { (users.1, users.0) } else { users };",
                                 "    let bs = if taker.side { (resting.user, taker.user) } else { (taker.user, resting.user) };")]),
}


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


def build(out, edits=(), cgu=1):
    ver = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    require(ver == TOOLCHAIN, ver)
    src = out / "harness"
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(HERE / "harness", src)
    cargo = (src / "Cargo.toml").read_text()
    require("codegen-units = 1\n" in cargo, "cgu line")
    (src / "Cargo.toml").write_text(cargo.replace("codegen-units = 1\n", "codegen-units = %d\n" % cgu))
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
    elf = ELFFile(io.BytesIO((out / "target/release/hl_st115_bin").read_bytes()))
    text = elf.get_section_by_name(".text")
    found = {}
    for name, _, _ in TARGETS:
        hits = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if name in s.name and s["st_size"]]
        require(len(hits) == 1, "symbols %s %d" % (name, len(hits)))
        off = hits[0]["st_value"] - text["sh_addr"]
        found[name] = text.data()[off:off + hits[0]["st_size"]]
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
