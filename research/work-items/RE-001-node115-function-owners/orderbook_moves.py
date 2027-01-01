"""Orderbook-lead application of the derived-code rule (README, Dependency tag on derived code) to the orderbook rows of proposed-moves.tsv.

Check mode (default) prints, for every row, the instruction whose RIP-relative load reaches the type's own derive string
(directly in .rodata, or through a .data.rel.ro slot filled by an R_X86_64_RELATIVE relocation), and the window's live
registry owner. Rows whose body loads no derive string of its type are printed as kept leads and not moved.
--apply moves the checked windows to component orderbook without a dependency tag and appends them to moved-windows.tsv.
Static only: reads artifacts/node/115/hl-node and the registry.
"""
import argparse
import csv
import gzip
import json
from pathlib import Path
import re
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp

KIND = "dependency tag on derived code of a first-party type"
DERIVE = rb"(struct|enum|tuple struct|struct variant|newtype struct|unit struct) "


def rows():
    with (HERE / "proposed-moves.tsv").open() as fh:
        return [r for r in csv.DictReader(fh, delimiter="\t")
                if r["proposed_owner"] == "component:orderbook" and r["kind"] == KIND]


def evidence(elf, start, size, typ):
    text = elf.get_section_by_name(".text")
    lo = start - text["sh_addr"]
    if lo < 0 or size < 0 or lo + size > len(text.data()):
        return None
    code = text.data()[lo:lo + size]
    ro = elf.get_section_by_name(".rodata")
    rob, roa = ro.data(), ro["sh_addr"]
    rel = elf.get_section_by_name(".data.rel.ro")
    relative = {}
    for s in elf.iter_sections():
        if s["sh_type"] == "SHT_RELA" and s.name.startswith(".rela.dyn"):
            for r in s.iter_relocations():
                if r["r_info_type"] == 8:
                    relative[r["r_offset"]] = r["r_addend"]
    pattern = re.compile(DERIVE + re.escape(typ.encode()) + rb"\b")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for ins in cs.disasm(code, start):
        m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
        if not m:
            continue
        target = ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
        if roa <= target < roa + len(rob):
            pointers, via = [target], "rodata"
        elif rel["sh_addr"] <= target < rel["sh_addr"] + rel["sh_size"]:
            pointers, via = [relative[s] for s in range(target, target + 0x40, 8) if s in relative], "data.rel.ro"
        else:
            continue
        for p in pointers:
            s = rob[p - roa:p - roa + 160] if roa <= p < roa + len(rob) else b""
            if pattern.match(s):
                return ins.address, via, target, p, s.split(b"with")[0].strip().decode("latin1")
    return None


def owner_rows(starts):
    """owners.tsv.gz rows (owner, rule, evidence) for the given start addresses."""
    out = {}
    with gzip.open(HERE / "owners.tsv.gz", "rt") as fh:
        for r in csv.DictReader(fh, delimiter="	"):
            if r["start_va"] in starts:
                out[r["start_va"]] = (r["owner"], r["rule"], r["evidence"])
    return out


def shard_paths():
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    return ["research/byte-windows.json"] + index["shards"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    elf = ELFFile((ROOT / "artifacts/node/115/hl-node").open("rb"))
    want = {r["window_id"]: r for r in rows()}
    live = {w["id"]: w for w in bp.load_registry(ROOT, "research/byte-windows.json")["windows"] if w["id"] in want}
    assert set(live) == set(want), "rows or registry changed"
    total, kept = 0, []
    owners = owner_rows({r["start_va"] for r in want.values()})
    for wid, r in sorted(want.items(), key=lambda kv: int(kv[1]["start_va"], 16)):
        start, size, typ = int(r["start_va"], 16), int(r["size"]), r["evidence"].split(" (")[0]
        w = live[wid]
        assert (w["start"], w["end"] - w["start"]) == (start, size), wid
        owner = owners.get(r["start_va"])
        if not owner or owner[:2] != ("component:orderbook", "own-type"):
            kept.append(wid)
            print(f"{r['start_va']} {size} {wid} type={typ} kept: owners.tsv row {owner} is not orderbook by own-type; "
                  f"now={w['component']}/{w.get('dependency', '')}")
            continue
        hit = evidence(elf, start, size, typ)
        if not hit:
            kept.append(wid)
            print(f"{r['start_va']} {size} {wid} type={typ} kept: no load of its derive string; "
                  f"now={w['component']}/{w.get('dependency', '')}")
            continue
        total += size
        print(f"{r['start_va']} {size} {wid} type={typ} load={hit[0]:#x} via={hit[1]} slot={hit[2]:#x} "
              f"string={hit[3]:#x} '{hit[4]}' owner={owner[0]}/{owner[1]} was={r['component']}/{r['dependency']} "
              f"now={w['component']}/{w.get('dependency', '')}")
    for wid in kept:
        del want[wid]
    print(f"{len(want)} windows {total} bytes load their own type's derive string; {len(kept)} kept as leads")
    if not args.apply:
        return
    for path in shard_paths():
        p = ROOT / path
        text = p.read_text()
        doc = json.loads(text)
        changed = False
        for w in doc.get("windows", []):
            if w["id"] in want and (w["component"], w.get("dependency", "")) != ("orderbook", ""):
                w["component"] = "orderbook"
                w.pop("dependency", None)
                changed = True
        if changed:
            compact = not text.startswith("{\n")
            p.write_text(json.dumps(doc, separators=(",", ":")) + "\n" if compact else json.dumps(doc, indent=2) + "\n")
    with (HERE / "moved-windows.tsv").open("a") as fh:
        for wid, r in sorted(want.items(), key=lambda kv: int(kv[1]["start_va"], 16)):
            fh.write("\t".join((r["start_va"], wid, r["component"], r["dependency"], "orderbook", "", "")) + "\n")


if __name__ == "__main__":
    main()
