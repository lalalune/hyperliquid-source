#!/usr/bin/env python3
"""RE-015: compare the rebuilt base::fu cp and touch with node #115 (static analysis only). MIT.

  compare.py DEPS     read a fresh build.sh output, print the comparison and write results.json
  compare.py --check  recheck results.json against artifacts/node/115/hl-node (no build needed)
"""
import glob, hashlib, json, os, sys

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RESULTS = os.path.join(HERE, "results.json")
TEXT_DELTA = 0x1000  # .text file offset = VA - 0x1000 in the captured ELF
# name, symbol fragment, FDE start, FDE end (exclusive)
FUNCS = [
    ("cp", "_ZN4base2fu2cp17h", 0x15028F0, 0x1502B78),
    ("touch", "_ZN4base2fu5touch17h", 0x1505A50, 0x1505B69),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def target_body(start, end):
    data = open(TARGET, "rb").read()
    assert sha(data) == TARGET_SHA, "wrong target"
    return data[start - TEXT_DELTA:end - TEXT_DELTA]


def insns(body):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    return [(i.mnemonic, i.op_str) for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0)]


def rebuilt(deps, frag):
    from elftools.elf.elffile import ELFFile
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o"))):
        with open(path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            elf = ELFFile(f)
            for sec in elf.iter_sections():
                if sec.name.startswith(".text.") and frag in sec.name:
                    rs = elf.get_section_by_name(".rela" + sec.name)
                    fields = sorted(r["r_offset"] for r in (rs.iter_relocations() if rs else []))
                    return sec.name[6:], sec.data(), fields
    raise SystemExit("symbol not found: " + frag)


def compare(deps):
    out = []
    for name, frag, start, end in FUNCS:
        tgt = target_body(start, end)
        sym, body, fields = rebuilt(deps, frag)
        masked = {o + k for o in fields for k in range(4)}
        a, b = insns(body), insns(tgt)
        same_mn = sum(1 for x, y in zip(a, b) if x[0] == y[0])
        row = {
            "name": name, "symbol": sym, "start": hex(start), "end": hex(end),
            "target_len": len(tgt), "rebuilt_len": len(body),
            "target_body_sha256": sha(tgt), "rebuilt_body_sha256": sha(body),
            "target_insns": len(b), "rebuilt_insns": len(a), "same_mnemonic_positions": same_mn,
            "relocation_fields": len(fields),
            "equal_outside_relocations": len(body) == len(tgt) and all(
                body[i] == tgt[i] for i in range(len(body)) if i not in masked),
        }
        out.append(row)
        print(json.dumps(row))
    json.dump(out, open(RESULTS, "w"), indent=1)
    open(RESULTS, "a").write("\n")


def check():
    rows = json.load(open(RESULTS), object_pairs_hook=_strict_object_pairs_267_0104)
    for (name, _, start, end), row in zip(FUNCS, rows):
        tgt = target_body(start, end)
        assert row["name"] == name and row["target_body_sha256"] == sha(tgt), name
        assert row["target_len"] == len(tgt) and row["target_insns"] == len(insns(tgt)), name
        assert row["equal_outside_relocations"] is False, name + " is recorded as not equal"
        print(name, "target", len(tgt), "B", row["target_insns"], "insns; rebuilt", row["rebuilt_len"], "B",
              row["rebuilt_insns"], "insns; not equal (partial)")
    print("OK")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    elif len(sys.argv) == 2:
        compare(sys.argv[1])
    else:
        raise SystemExit(__doc__)
