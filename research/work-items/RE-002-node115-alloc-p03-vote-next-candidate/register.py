"""Write the registry shard for records.json and pin the evidence digests (--write), or check that both are current.

Run from the repository root.
"""
import hashlib
import json
import sys
from pathlib import Path

ITEM = "research/work-items/RE-002-node115-alloc-p03-vote-next-candidate"
SHARD = "research/byte-windows/rust-alloc-p03-vote-next-candidate.json"
LABEL = ("unmatched same-extent candidate, partial: alloc (rustc-1.95.0-sysroot) <DedupSortedIter<VoteGlobalAction, V, "
         "vec::IntoIter<(VoteGlobalAction, V)>> as Iterator>::next with the derived VoteGlobalAction::eq inlined "
         "[real key type from RE-001-node115-alt-vote-ordering, V a 64-byte two-L1Map stand-in]; %d of %d bytes outside "
         "relocation fields equal, the two Vec<User> compare loops of variant L swap rcx/rdx (0x%x)")


def windows(root=Path(".")):
    report = json.loads((root / ITEM / "records.json").read_text(encoding="utf-8"))
    out = []
    for i, r in enumerate(report["records"]):
        size = r["end"] - r["start"]
        equal = r["bytes_outside_relocations"] - r["bytes_differing_outside_relocations"]
        out.append({"id": "node115-alloc-p03-vote-next-candidate-%x" % r["start"],
                    "label": LABEL % (equal, r["bytes_outside_relocations"], r["start"]),
                    "component": "foundation", "dependency": "rust-alloc", "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": ITEM + "/candidate.bin", "encoding": "binary", "offset": r["source_offset"],
                               "length": size, "body_sha256": r["source_body_sha256"]},
                    "source_kind": "sysroot-crate rebuild",
                    "boundary_basis": "Complete #115 .eh_frame FDE and a Rust 1.95.0 post-ThinLTO function of equal "
                                      "length (same extent, not byte-identical); direct call site %s" % r["caller_site"],
                    "evidence": ITEM + "/records.json",
                    "relocations": {"path": ITEM + "/records.json", "pointer": ["records", i, "relocations"]}})
    return out


def main():
    shard = json.dumps({"schema_version": 1, "windows": windows()}, separators=(",", ":"), ensure_ascii=False) + "\n"
    digests = {"%s/%s" % (ITEM, n): hashlib.sha256(Path(ITEM, n).read_bytes()).hexdigest()
               for n in ("records.json", "candidate.bin")}
    registry = Path("research/byte-windows.json")
    reg = json.loads(registry.read_text(encoding="utf-8"))
    if "--write" in sys.argv:
        Path(SHARD).write_text(shard, encoding="utf-8")
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"].update(digests)
        pretty = registry.read_text(encoding="utf-8").startswith("{\n")
        registry.write_text((json.dumps(reg, indent=2, ensure_ascii=False) if pretty
                             else json.dumps(reg, separators=(",", ":"), ensure_ascii=False)) + "\n", encoding="utf-8")
    if Path(SHARD).read_text(encoding="utf-8") != shard:
        raise SystemExit("the shard is stale")
    if SHARD not in reg["shards"] or any(reg["evidence_sha256"].get(k) != v for k, v in digests.items()):
        raise SystemExit("the registry does not pin this packet")
    print("windows", len(json.loads(shard)["windows"]), "shard ok")


if __name__ == "__main__":
    main()
