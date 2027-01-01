"""RE-001: twin classes inside the uncompared FDE residual of node 115 (census, partial).

Reads node 115 as data (never executed) and residual.tsv of RE-001-node115-fde-residual-ledger.
Each uncompared extent is decoded with Capstone and normalized: the rel32 of direct call/jmp/jcc
and every RIP-relative disp32 are zeroed; all other bytes are kept. Extents with the same length
and the same normalized bytes form a class. A class with two or more members is a twin class:
once one member is matched against compiler output, the others differ only in the masked
operands, which still need their own relocation proof. A body that does not decode to its exact
end is kept unnormalized (raw bytes) and counted as undecoded.

Observation only: equal normalized bytes do not prove the same source function (identical
codegen of different generics is common), and no window, denominator or gate changes.
"""
import argparse, collections, csv, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEDGER = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger"
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
import capstone
from capstone import x86


def text_section(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    hdr = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    names = hdr[shstrndx][4]
    for h in hdr:
        if data[names + h[0]:data.index(bytes(1), names + h[0])] == b".text":
            return h[3], h[4], h[5]
    raise ValueError("no .text")


def normalize(md, code, va):
    out = bytearray(code)
    end = 0
    for i in md.disasm(code, va):
        o = i.address - va
        if i.disp_offset and i.disp_size == 4:
            for op in i.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    out[o + i.disp_offset:o + i.disp_offset + 4] = bytes(4)
        if i.imm_offset and i.imm_size == 4 and (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)):
            out[o + i.imm_offset:o + i.imm_offset + 4] = bytes(4)
        end = o + i.size
    return bytes(out), end == len(code)


def build():
    data = (ROOT / TARGET).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("node 115 artifact digest mismatch")
    base, off, size = text_section(data)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    with open(LEDGER / "residual.tsv", newline="") as fh:
        rows = [(int(r["start_va"], 16), int(r["size"])) for r in csv.DictReader(fh, delimiter="\t")]
    groups = collections.defaultdict(list)
    undecoded = 0
    for va, n in rows:
        code = data[va - base + off:va - base + off + n]
        norm, ok = normalize(md, code, va)
        if not ok:
            undecoded += 1
            norm = b"raw" + code
        groups[hashlib.sha256(norm).hexdigest()].append((va, n))
    classes = [sorted(v) for v in groups.values()]
    twins = sorted((c for c in classes if len(c) > 1), key=lambda c: (-len(c) * c[0][1], c[0][0]))
    total = sum(n for _, n in rows)
    single_bytes = sum(c[0][1] for c in classes if len(c) == 1)
    summary = {"ledger_registry": json.loads((LEDGER / "summary.json").read_text())["registry"],
               "target": {"path": TARGET, "sha256": SHA256},
               "residual_extents": len(rows), "residual_bytes": total,
               "undecoded_extents": undecoded,
               "distinct_normalized_bodies": len(classes),
               "distinct_normalized_bytes": sum(c[0][1] for c in classes),
               "singleton_extents": len(classes) - len(twins), "singleton_bytes": single_bytes,
               "twin_classes": len(twins),
               "twin_member_extents": sum(len(c) for c in twins),
               "twin_member_bytes": sum(len(c) * c[0][1] for c in twins),
               "twin_redundant_bytes": sum((len(c) - 1) * c[0][1] for c in twins),
               "class_size_histogram": dict(sorted(collections.Counter(len(c) for c in twins).items()))}
    out = [{"size": c[0][1], "members": [hex(v) for v, _ in c]} for c in twins]
    return summary, out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    summary, classes = build()
    summary["class_size_histogram"] = {str(k): v for k, v in summary["class_size_histogram"].items()}
    out = {"summary.json": (json.dumps(summary, indent=1, sort_keys=True) + chr(10)).encode(),
           "twin-classes.json": (json.dumps(classes, indent=0, sort_keys=True) + chr(10)).encode()}
    if a.write:
        for n, b in out.items():
            (HERE / n).write_bytes(b)
        print("written")
        return
    bad = [n for n, b in out.items() if (HERE / n).read_bytes() != b]
    if bad:
        sys.exit("mismatch: " + ", ".join(bad))
    print("classes.py: OK", summary["twin_classes"], "twin classes,", summary["twin_member_extents"], "members,",
          summary["twin_redundant_bytes"], "redundant B")


if __name__ == "__main__":
    main()
