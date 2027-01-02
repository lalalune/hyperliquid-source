#!/usr/bin/env python3
"""Compare the rebuilt vec::IntoIter<Order>::fold (clearinghouse batch collect) with node #115 0x2703230..0x27039e1 (unmatched candidate).

--generate BIN  read the IntoIter<Order>::fold body from a build.sh binary, write rebuilt.bin, records.json
--check         recompute records.json from rebuilt.bin and the target (no build); exit 1 on any difference
Static analysis only; the binaries are never run. MIT.
"""
import argparse, difflib, hashlib, json, os, re, sys

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
BIN, OUT = os.path.join(HERE, "rebuilt.bin"), os.path.join(HERE, "records.json")
START, END = 0x2703230, 0x27039e1
SYM = re.compile(r"IntoIter.*5Order.*4fold")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def elf_text(path):
    from elftools.elf.elffile import ELFFile
    f = open(path, "rb")
    return ELFFile(f), f


def vbytes(elf, addr, n):
    for s in elf.iter_sections():
        if s.name == ".text" and s["sh_addr"] <= addr < s["sh_addr"] + s["sh_size"]:
            o = addr - s["sh_addr"]
            return s.data()[o:o + n]
    raise SystemExit("address not in .text: %#x" % addr)


def insns(body, addr):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    out = []
    for i in md.disasm(body, addr):
        op = re.sub(r"0x[0-9a-f]{5,}", "X", i.op_str)
        out.append((i.mnemonic, op))
    return out


def records(body, tgt):
    a, b = insns(tgt, START), insns(body, 0)
    mn = difflib.SequenceMatcher(None, [x[0] for x in a], [x[0] for x in b], autojunk=False)
    fu = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return {
        "target": "node115", "start": hex(START), "end": hex(END),
        "node_size": len(tgt), "ours_size": len(body),
        "node_sha256": sha(tgt), "ours_sha256": sha(body),
        "node_instructions": len(a), "ours_instructions": len(b),
        "mnemonic_lcs": sum(m.size for m in mn.get_matching_blocks()),
        "operand_exact_lcs": sum(m.size for m in fu.get_matching_blocks()),
        "mnemonic_ratio": round(mn.ratio(), 3), "full_ratio": round(fu.ratio(), 3),
        "raw_equal_prefix_bytes": next((i for i, (x, y) in enumerate(zip(body, tgt)) if x != y), min(len(body), len(tgt))),
        "matched": body == tgt,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--diff", action="store_true", help="print the instruction diff of rebuilt.bin against the target")
    a = ap.parse_args()
    telf, tf = elf_text(TARGET)
    tgt = vbytes(telf, START, END - START)
    if a.generate:
        elf, f = elf_text(a.generate)
        hits = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if SYM.search(s.name) and s["st_size"]]
        if len(hits) != 1:
            raise SystemExit("expected one fold symbol, got %s" % [h.name for h in hits])
        body = vbytes(elf, hits[0]["st_value"], hits[0]["st_size"])
        open(BIN, "wb").write(body)
        rec = dict(records(body, tgt), symbol=hits[0].name)
        json.dump(rec, open(OUT, "w"), indent=1)
        print(json.dumps(rec))
        return 0
    if a.diff:
        body = open(BIN, "rb").read()
        t = [" ".join(x).strip() for x in insns(tgt, START)]
        o = [" ".join(x).strip() for x in insns(body, 0)]
        print("\n".join(difflib.unified_diff(t, o, "node115", "rebuilt", lineterm="", n=0)))
        return 0
    if a.check:
        body = open(BIN, "rb").read()
        old = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_265_0004)
        new = dict(records(body, tgt), symbol=old.get("symbol"))
        if new != old:
            print("records differ:", {k: (old.get(k), v) for k, v in new.items() if old.get(k) != v})
            return 1
        print("records reproduce:", json.dumps(new))
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
