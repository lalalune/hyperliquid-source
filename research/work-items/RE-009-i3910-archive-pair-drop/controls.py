#!/usr/bin/env python3
"""RE-009 #3910 negative controls for the 0x26b51d0 rebuild: change one input, rebuild, compare.

Each control copies Cargo.toml / Cargo.lock / probe.rs to work/i3910-pair-controls/<name>/ with absolute
paths, applies one edit, builds offline (rustc 1.95.0, vendored path patches only) and compares every
rebuilt `(u64, CheckedArchiveRow)` drop glue with #115 0x26b51d0 by a normalized instruction diff (rel32
destinations and RIP displacements masked). The committed build is the "baseline" row.

    python3 -B research/work-items/RE-009-i3910-archive-pair-drop/controls.py
"""
import difflib
import re
import shutil
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
WORK = ROOT / "work/i3910-pair-controls"
START, SIZE = 0x26B51D0, 696
TOKEN = "drop_in_place$LT$$LP$u64$C$node115_archive_block..EvmArchiveBlock$LT$node115_archive_block..checked..CheckedBlock"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.syntax = capstone.CS_OPT_SYNTAX_ATT

TX_USERS = ('''    #[inline(never)]
    pub fn tx(v: node115_archive_block::transaction::TransactionWire) -> usize {
        std::mem::size_of_val(&std::hint::black_box(v))
    }
    #[inline(never)]
    pub fn txs(v: Vec<node115_archive_block::transaction::TransactionWire>) -> usize {
        std::hint::black_box(v).len()
    }
''', '''    pairs::txs(black_box(Vec::new()));
''', '''    if let Some(t) = black_box(None) {
        pairs::tx(t);
    }
''')
ITER_USERS = ('''    #[inline(never)]
    pub fn entries(v: Entries) -> usize {
        std::hint::black_box(v).len()
    }
    #[inline(never)]
    pub fn entries2(v: Option<Entries>) -> usize {
        std::hint::black_box(v).map_or(0, |v| v.len())
    }
''', '''    pairs::entries(black_box(std::collections::BTreeMap::new().into_iter()));
    pairs::entries2(black_box(None));
''')
PUSH_USER = ('''    if let Some(p) = black_box(None::<Box<(u64, CheckedArchiveRow)>>) {
        let mut v = Vec::new();
        let h = p.0;
        pairs::push(&mut v, h, p.1);
        black_box(&v);
    }
''',)
BYTES = ('bytes = { path = "../../../src/node115-l1-block-number-precompile/vendor/bytes-1.11.1" }',
         'bytes = { path = "../../../src/net-utils/vendor/bytes-1.12.2" }')
CONTROLS = {
    "baseline": ([], None),
    "bytes 1.12.2 (production archive-block pin)": ([], BYTES),
    "no TransactionWire users": (list(TX_USERS), None),
    "no IntoIter users": (list(ITER_USERS), None),
    "no push user": (list(PUSH_USER), None),
}


def read(path, va, size):
    elf = ELFFile(open(path, "rb"))
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
            elf.stream.seek(va - seg["p_vaddr"] + seg["p_offset"])
            return elf.stream.read(size)


def lines(data):
    out = []
    for i in MD.disasm(data, 0):
        s = i.mnemonic + " " + i.op_str
        if i.mnemonic.startswith("call"):
            s = "call " + ("*GOT" if "(%rip)" in i.op_str else "REG " + i.op_str if "%" in i.op_str else "REL")
        elif i.mnemonic.startswith("j"):
            s = i.mnemonic + (" L" if "%" not in i.op_str else " " + i.op_str)
        out.append(re.sub(r"-?0x[0-9a-f]+\(%rip\)", "X(%rip)", s))
    return out


def build(name, removals, bytes_swap):
    d = WORK / re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    d.mkdir(parents=True, exist_ok=True)
    toml = (HERE / "Cargo.toml").read_text()
    if bytes_swap:
        assert bytes_swap[0] in toml
        toml = toml.replace(*bytes_swap)
    probe = (HERE / "probe.rs").read_text()
    for block in removals:
        assert block in probe, block
        probe = probe.replace(block, "")
    toml = toml.replace("../../../", str(ROOT) + "/").replace('path = "probe.rs"', 'path = "%s"' % (d / "probe.rs"))
    (d / "Cargo.toml").write_text(toml)
    (d / "probe.rs").write_text(probe)
    shutil.copy(HERE / "Cargo.lock", d / "Cargo.lock")
    locked = [] if bytes_swap else ["--locked"]  # the bytes swap changes one lock entry's version
    subprocess.run(["cargo", "+1.95.0", "build", "-q", "--offline", *locked, "--release", "--manifest-path",
                    str(d / "Cargo.toml"), "--target-dir", str(WORK / "target")], check=True)
    return WORK / "target/release/archive-pair-drop"


def main():
    target = lines(read(NODE, START, SIZE))
    for name, (removals, swap) in CONTROLS.items():
        exe = build(name, removals, swap)
        elf = ELFFile(open(exe, "rb"))
        glue = sorted((s["st_value"], s["st_size"]) for s in elf.get_section_by_name(".symtab").iter_symbols()
                      if TOKEN in s.name and s["st_size"])
        results = []
        for va, size in glue:
            got = lines(read(exe, va, size))
            sm = difflib.SequenceMatcher(None, got, target, autojunk=False)
            eq = sum(b.size for b in sm.get_matching_blocks())
            results.append("%d B, %d/%d insns, %d in equal runs" % (size, len(got), len(target), eq))
        print("%-46s %s" % (name, "; ".join(results) or "no out-of-line pair glue"))
        sys.stdout.flush()


if __name__ == "__main__":
    main()
