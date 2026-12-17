#!/usr/bin/env python3
"""RE-015 (issue 3909): data identity of the constants tables 0x4671d0 (f64 x 79) and 0x63f8788 (AwsName VARIANTS, 79 x &str).

Compares node 115 bytes with the harness build (harness/, rustc 1.95.0, src/global-constants with feature node-json).
The node is read, never executed. Usage:
  python3 verify.py            compare against harness/target/release/app (build it first, see README)
  python3 verify.py --write    also write records.json and the extracted harness tables (ours-*.bin)
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
import numpy as np
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
OURS = HERE / "harness" / "target" / "release" / "app"
F64_NODE, F64_LEN = 0x4671D0, 79 * 8
NAMES_NODE, NAMES_N = 0x63F8788, 79
R_RELATIVE = 8


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            self.segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
            rela = elf.get_section_by_name(".rela.dyn")
            raw = np.frombuffer(self.data[rela["sh_offset"]:rela["sh_offset"] + rela["sh_size"]], dtype="<u8").reshape(-1, 3)
            self.symtab = elf.get_section_by_name(".symtab")
            self.syms = [] if self.symtab is None else [(s.name, s["st_value"], s["st_size"]) for s in self.symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
        rel = raw[(raw[:, 1] & 0xFFFFFFFF) == R_RELATIVE]
        self.relative = dict(zip(rel[:, 0].tolist(), rel[:, 2].tolist()))

    def read(self, va, n):
        for v, o, sz in self.segs:
            if v <= va and va + n <= v + sz:
                return self.data[o + va - v: o + va - v + n]
        raise ValueError(hex(va))


def lea_targets(img, start, size):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for ins in md.disasm(img.read(start, size), start):
        if ins.mnemonic == "lea" and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP:
            out.append(ins.address + ins.size + ins.operands[1].mem.disp)
    return out


def name_table(img, va, n):
    raw = img.read(va, n * 16)
    rows = []
    for i in range(n):
        ptr_word, ln = struct.unpack_from("<QQ", raw, 16 * i)
        tgt = img.relative.get(va + 16 * i)
        rows.append(dict(ptr_word=ptr_word, relative=tgt, len=ln, text=img.read(tgt, ln).decode() if tgt is not None and ln else ""))
    return raw, rows


def main():
    node, ours = Image(NODE), Image(OURS)
    rec = dict()
    sf = [s for s in ours.syms if "static_config16scheduled_factor" in s[0]]
    assert len(sf) == 1, sf
    f64_ours = [t for t in lea_targets(ours, sf[0][1], sf[0][2]) if ours.read(t, 8) in (struct.pack("<d", 1.0), struct.pack("<d", 5.0))]
    assert len(f64_ours) == 1, f64_ours
    a, b = node.read(F64_NODE, F64_LEN), ours.read(f64_ours[0], F64_LEN)
    vals = struct.unpack("<79d", a)
    rec["f64_table"] = dict(node=hex(F64_NODE), ours=hex(f64_ours[0]), ours_function="global_constants::static_config::scheduled_factor",
                            bytes=F64_LEN, raw_equal_bytes=sum(x == y for x, y in zip(a, b)), equal=a == b,
                            ones=sum(v == 1.0 for v in vals), fives=sum(v == 5.0 for v in vals),
                            node_sha256=hashlib.sha256(a).hexdigest())
    print("f64 table node %s ours %s (%s): %d B, raw-equal %d, equal %s, 1.0 x %d, 5.0 x %d" % (
        hex(F64_NODE), hex(f64_ours[0]), "scheduled_factor", F64_LEN, rec["f64_table"]["raw_equal_bytes"], a == b,
        rec["f64_table"]["ones"], rec["f64_table"]["fives"]))
    vis = [s for s in ours.syms if "AwsName" in s[0] and "FieldVisitor" in s[0] and "visit_str" in s[0]]
    cands = sorted(set(t for s in vis for t in lea_targets(ours, s[1], s[2]) if ours.relative.get(t) is not None))
    tables = [t for t in cands if all(ours.relative.get(t + 16 * i) is not None for i in range(NAMES_N))]
    print("harness 79-entry RELATIVE tables referenced by AwsName visit_str:", [hex(t) for t in tables])
    nraw, nrows = name_table(node, NAMES_NODE, NAMES_N)
    node_cgu_raw, node_cgu_rows = name_table(node, 0x6410CE8, NAMES_N)
    print("node 0x6410ce8 (CGU copy, accounted by cgu-data-identity) texts equal to 0x63f8788:",
          [r["text"] for r in node_cgu_rows] == [r["text"] for r in nrows])
    nonreloc = [i for i in range(NAMES_N * 16) if (i % 16) >= 8]
    rec["names_table"] = dict(node=hex(NAMES_NODE), entries=NAMES_N, bytes=NAMES_N * 16, relocation_fields=NAMES_N,
                              non_relocation_bytes=len(nonreloc), first=nrows[0]["text"], last=nrows[-1]["text"],
                              ours_functions=sorted(set(s[0] for s in vis)),
                              node_texts_sha256=hashlib.sha256("\n".join(r["text"] for r in nrows).encode()).hexdigest(),
                              node_relative_fields=sum(r["relative"] is not None for r in nrows),
                              node_ptr_words_zero=sum(r["ptr_word"] == 0 for r in nrows),
                              node_relative_relocations=[dict(offset=16 * i, width=8, kind=R_RELATIVE,
                                                              addend=r["relative"]) for i, r in enumerate(nrows)], ours=[])
    raws = []
    for t in tables:
        oraw, orows = name_table(ours, t, NAMES_N)
        raws.append(oraw)
        row = dict(va=hex(t), both_relative=sum(x["relative"] is not None and y["relative"] is not None for x, y in zip(nrows, orows)),
                   len_equal=sum(x["len"] == y["len"] for x, y in zip(nrows, orows)),
                   text_equal=sum(x["text"] == y["text"] for x, y in zip(nrows, orows)),
                   non_relocation_bytes_equal=sum(nraw[i] == oraw[i] for i in nonreloc),
                   ptr_words_equal=sum(x["ptr_word"] == y["ptr_word"] for x, y in zip(nrows, orows)),
                   differences=[i for i, (x, y) in enumerate(zip(nrows, orows)) if x["text"] != y["text"] or x["len"] != y["len"]])
        rec["names_table"]["ours"].append(row)
        print("names table node %s vs ours %s: %d entries, both RELATIVE %d, len equal %d, text equal %d, non-relocation bytes %d/%d equal, pointer words equal %d, differences %s" % (
            hex(NAMES_NODE), hex(t), NAMES_N, row["both_relative"], row["len_equal"], row["text_equal"],
            row["non_relocation_bytes_equal"], len(nonreloc), row["ptr_words_equal"], row["differences"]))
    oraw = raws[0]
    if "--write" in sys.argv:
        (HERE / "ours-f64.bin").write_bytes(b)
        (HERE / "ours-names-raw.bin").write_bytes(oraw)
        (HERE / "records.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
