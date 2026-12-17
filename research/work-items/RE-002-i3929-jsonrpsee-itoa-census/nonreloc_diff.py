"""RE-002 (#3929): list non-relocation instruction differences of every unmatched window in this packet."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import census as C  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402


def main():
    doc = json.loads((HERE / "census.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes()
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    text = next(s for s in C.sections(target) if s["name"] == ".text")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for r in doc["records"]:
        if r["relocation_qualified"]:
            continue
        src = bodies[r["source_offset"]:r["source_offset"] + r["bytes"]]
        tgt = target[text["offset"] + r["start"] - text["address"]:text["offset"] + r["end"] - text["address"]]
        masked = set()
        for rel in r["relocations"]:
            masked.update(range(rel["offset"], rel["offset"] + rel["width"]))
        diffs = []
        for ins in md.disasm(tgt, 0):
            a, n = ins.address, ins.size
            if any(src[a + k] != tgt[a + k] and a + k not in masked for k in range(n)):
                ours = next(md.disasm(src[a:a + n], a))
                diffs.append((a, ins.mnemonic + " " + ins.op_str, ours.mnemonic + " " + ours.op_str))
        print(f"UNMATCHED {r['id']} {r['bytes']} B non-relocation differing instructions: {len(diffs)}")
        for a, t, o in diffs:
            print(f"  +0x{a:x} target: {t} | rebuild: {o}")


if __name__ == "__main__":
    main()
