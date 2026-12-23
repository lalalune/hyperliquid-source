"""Replay the 80 published partial comparisons at 979e2fa219, including 17 replacements.

Run from repository root, with --write to emit or with no arguments to verify.
"""
import csv
from functools import lru_cache
from hashlib import sha256
import json
import mmap
from pathlib import Path
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from byte_progress import compare

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE = Path("work/index/node-115-fde.tsv")
INDEX_HASH = "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447"
SHARDS = ("fp-orderbook-p03", "foundation-indexmap-grow-tags",
          "action-wire-i3912-seqmap-clones", "action-wire-i3912-seqmap-clones-2")
GROW = "research/work-items/RE-001-i3929-indexmap-grow-tags/"
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return sha256(data).hexdigest()


@lru_cache(maxsize=6)
def record_file(path):
    return json.loads(Path(path).read_bytes())


def output(name, content):
    path = HERE / name
    if sys.argv[1:] == ["--write"]:
        path.write_text(content)
    else:
        check(path.read_text() == content, name + " differs")
    print(name, digest(content.encode()))


def disassemble(body, offsets):
    """Decode from entry, because a candidate's instruction boundaries can differ."""
    decoded = []
    covered = set()
    for addr, size, mnemonic, operands in CS.disasm_lite(body, 0):
        subset = set(range(addr, addr+size)) & offsets
        if subset:
            covered.update(subset)
            decoded.append([addr, body[addr:addr+size].hex(), mnemonic + " " + operands])
    check(covered == offsets, "undecoded differing byte")
    return decoded


def inspect_candidate(row, va, end, target):
    path = row["evidence"]
    source = row["source"]
    p = row["relocations"]["pointer"]
    check(path == row["relocations"]["path"] and p[-1] == "relocations", row["id"])
    r = record_file(path)
    for k in p[:-1]:
        r = r[k]
    check((r["start"], r["end"]) == (va, end), "source record extent")
    check(row["target_body_sha256"] == digest(target), row["id"])
    with open(source["path"], "rb") as f:
        f.seek(source["offset"])
        s = f.read(source["length"])
    check(len(s) == end - va and digest(s) == source["body_sha256"], row["id"])
    rel = r["relocations"]
    result = compare(s, target, rel)
    diff = set(result["non_relocation_difference_offsets"])
    detail = dict(id=row["id"], record=[path, *p[:-1]], source=source,
                  comparison=result,
                  source_instructions=disassemble(s, diff),
                  target_instructions=disassemble(target, diff))
    # Check that changing one originally matching fixed byte changes the outcome.
    fixed = next(i for i, a in enumerate(s) if a == target[i] and not any(
        x["offset"] <= i < x["offset"] + 4 for x in rel))
    bad = bytearray(s)
    bad[fixed] ^= 1
    mutated = compare(bad, target, rel)
    check(set(mutated["non_relocation_difference_offsets"]) == diff | {fixed}, "bit flip")
    return detail


def replay(node, shift, ends):
    with (HERE/"selection.tsv").open() as selected:
        picks = list(csv.DictReader(selected, delimiter="\t"))
    ids = {v["current_id"] for v in picks}
    check(len(ids) == len(picks) == 80, "historical set")
    registry = json.loads(Path("research/byte-windows.json").read_bytes())
    windows = [v for v in registry["windows"] if v["id"] in ids]
    for stem in SHARDS:
        path = "research/byte-windows/" + stem + ".json"
        check(path in registry["shards"], path)
        windows.extend(v for v in record_file(path)["windows"] if v["id"] in ids)
    check(set(w["id"] for w in windows) == ids and len(windows) == 80, "registry drift")
    by_id = {r["id"]:r for r in windows}
    old_growth = record_file(GROW+"records.json")["records"]
    rows = []
    for pick in picks:
        va, end = int(pick["start"],16), int(pick["end"],16)
        w = by_id[pick["current_id"]]
        check((w["target"], w["dependency"], w["start"], w["end"], ends[va]) ==
              ("node115", "vendored-crates", va, end, end), pick)
        target = node[va+shift:end+shift]
        row = dict(start=hex(va), end=hex(end), target_sha256=digest(target))
        current = inspect_candidate(w, va, end, target)
        check(len(current["comparison"]["non_relocation_difference_offsets"]) ==
              int(pick["fixed_differences"]), pick)
        check(bool(pick["reason"]) and bool(pick["probe_crate"]), pick)
        if "movabs" in pick["reason"]:
            check(all(ins[2].startswith("movabs ") for ins in current["target_instructions"] +
                      current["source_instructions"]), pick)
        if pick["archived_id"] != w["id"]:
            check(pick["archived_id"] == f"node115-indexmap-grow-tags-{va:x}", pick)
            i, old = next((i, r) for i, r in enumerate(old_growth) if r["start"] == va)
            original = dict(id=pick["archived_id"], target_body_sha256=old["target_body_sha256"],
                            evidence=GROW+"records.json",
                            source=dict(path=GROW+"bodies.bin", offset=old["source_offset"],
                                        length=end-va, body_sha256=old["source_body_sha256"]),
                            relocations=dict(path=GROW+"records.json",pointer=["records",i,"relocations"]))
            row["prior"] = inspect_candidate(original, va, end, target)
            check(row["prior"]["comparison"]["non_relocation_difference_offsets"] == [275,279,280],
                  "unexpected prior predicate")
            check(current["comparison"]["relocation_qualified"], w["id"])
        else:
            check(not current["comparison"]["relocation_qualified"], w["id"])
        row["current"] = current
        rows.append(row)
    return rows


def main():
    check(sys.argv[1:] in ([], ["--write"]), "expected optional --write")
    check(digest(FDE.read_bytes()) == INDEX_HASH, "FDE index")
    with FDE.open() as f:
        ends = {int(r["start_va"],16):int(r["end_va"],16)
                for r in csv.DictReader(f, delimiter="\t") if r["section"] == ".text"}
    with NODE.open("rb") as fp, mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ) as node:
        check(digest(node) == DIGEST, "node #115")
        section = ELFFile(fp).get_section_by_name(".text")
        shift = section["sh_offset"] - section["sh_addr"]
        rows = replay(node, shift, ends)
    total = [r["current"]["comparison"] for r in rows]
    print("target", DIGEST)
    for status in [False, True]:
        group = [t for t in total if t["relocation_qualified"] == status]
        print("qualified",status,"count",len(group),"bytes",sum(t["bytes"] for t in group),
              "raw_equal",sum(t["raw_equal_bytes"] for t in group),
              "non_reloc_diff",sum(len(t["non_relocation_difference_offsets"]) for t in group))
    print("negative controls",len(rows)+sum("prior" in r for r in rows))
    output("comparisons.json", json.dumps(dict(target=DIGEST,rows=rows),separators=(",",":"))+"\n")


if __name__ == "__main__":
    main()
