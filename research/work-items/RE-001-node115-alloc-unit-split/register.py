#!/usr/bin/env python3
"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-alloc-unit-split/register.py          check only
  python3 -B research/work-items/RE-001-node115-alloc-unit-split/register.py --write  rewrite names.json, shard and digests

--write demangles the recorded symbols with GNU c++filt (Rust v0) into names.json; the check reads names.json.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ITEM = "research/work-items/RE-001-node115-alloc-unit-split"
SHARD = "research/byte-windows/dep-rust-alloc-unit-split.json"
SIZES = {"u8": (1, 1), "u32": (4, 4), "u64": (8, 8), "usize": (8, 8), "bool": (1, 1)}
OPAQUE = {"BTreeMap": (24, 8), "Vec": (24, 8), "String": (24, 8), "VecDeque": (32, 8)}


def split(text):
    """Split a demangled type list at top-level commas."""
    depth, out, cur = 0, [], ""
    for ch in text:
        depth += ch in "(<["
        depth -= ch in ")>]"
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return out + [cur.strip()] if cur.strip() else out


def layout(ty):
    """(size, align) of a stand-in type; Rust reorders tuple fields, so a tuple is its padded total."""
    ty = re.sub(r"\[[0-9a-f]{16}\]", "", ty).strip()
    if ty in SIZES:
        return SIZES[ty]
    m = re.fullmatch(r"\[(.+); (\d+)(?:: usize)?\]", ty)
    if m:
        size, align = layout(m[1])
        return size * int(m[2]), align
    if ty.startswith("("):
        parts = [layout(p) for p in split(ty[1:-1])]
        align = max(a for _, a in parts)
        return (sum(s for s, _ in parts) + align - 1) // align * align, align
    base = ty.split("<")[0].split("::")[-1]
    if base in OPAQUE:
        return OPAQUE[base]
    raise ValueError(ty)


def describe(name):
    """Family label and element type from a demangled name."""
    m = re.match(r"<alloc::vec::Vec<(.+?)> as alloc::vec::spec_from_iter(_nested)?::SpecFromIter(?:Nested)?<.*, "
                 r"alloc::collections::(vec_deque::into_iter|btree::map)::IntoIter<.*>>>::from_iter$", name)
    if m:
        source = {"vec_deque::into_iter": "VecDeque", "btree::map": "BTreeMap"}[m[3]]
        trait = "SpecFromIterNested" if m[2] else "SpecFromIter"
        return "alloc", "Vec %s::from_iter over a %s IntoIter" % (trait, source), m[1]
    m = re.match(r"core::slice::sort::shared::pivot::median3_rec::<(.+?), <\[.*\]>::sort_by<<alloc::collections::btree::map::BTreeMap<.*> "
                 r"as core::iter::traits::collect::FromIterator<.*>>::from_iter<alloc::vec::into_iter::IntoIter<.*>>::\{closure.0\}>::\{closure.0\}>$", name)
    if m:
        return "core", "slice::sort median3_rec (sort_by closure of BTreeMap::from_iter)", m[1]
    raise ValueError(name)


def clean(name):
    return re.sub(r"\[[0-9a-f]{16}\]", "", name).replace(": usize]", "]")


def demangle(symbols):
    out = subprocess.run(["c++filt"], input="\n".join(symbols) + "\n", capture_output=True, text=True, check=True).stdout
    return dict(zip(symbols, [clean(x) for x in out.splitlines()]))


def windows(root=Path(".")):
    report = json.loads((root / ITEM / "records.json").read_text())
    blob = (root / ITEM / "bodies.bin").read_bytes()
    names = json.loads((root / ITEM / "names.json").read_text())
    out = []
    for i, r in enumerate(report["records"]):
        f = report["functions"][r["function"]]
        program, symbol = f["symbol"].split(":", 1)
        crate, family, element = describe(names[symbol])
        size = layout(element)[0]
        code = blob[f["source_offset"]:f["source_offset"] + f["length"]]
        if not (hashlib.sha256(code).hexdigest() == r["source_body_sha256"]):
            raise AssertionError()
        label = "%s (rustc 1.95.0 sysroot) %s for %d-byte rows, stand-in element %s, probe program %s (0x%x)" % (
            crate, family, size, element, program, r["start"])
        out.append({"id": "node115-alloc-unit-split-%x" % r["start"], "label": label,
                    "component": "foundation", "dependency": "rust-" + crate, "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": ITEM + "/bodies.bin", "encoding": "binary", "offset": f["source_offset"],
                               "length": f["length"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "sysroot-crate rebuild",
                    "boundary_basis": "Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function of the unit-split probe (codegen-units 2, callers in the largest unit) outside its relocation fields; exception tables and referenced constants are equal and every operand resolves consistently",
                    "evidence": ITEM + "/records.json",
                    "relocations": {"path": ITEM + "/records.json", "pointer": ["records", i, "relocations"]}})
    return out


def main():
    if "--write" in sys.argv:
        report = json.loads(Path(ITEM, "records.json").read_text())
        symbols = sorted({f["symbol"].split(":", 1)[1] for f in report["functions"]})
        Path(ITEM, "names.json").write_text(json.dumps(demangle(symbols), indent=1, sort_keys=True) + "\n")
    shard = json.dumps({"schema_version": 1, "windows": windows()}, separators=(",", ":"), ensure_ascii=False) + "\n"
    digests = {ITEM + "/records.json": hashlib.sha256(Path(ITEM, "records.json").read_bytes()).hexdigest(),
               ITEM + "/bodies.bin": hashlib.sha256(Path(ITEM, "bodies.bin").read_bytes()).hexdigest()}
    if "--write" in sys.argv:
        Path(SHARD).write_text(shard)
        reg = json.loads(Path("research/byte-windows.json").read_text())
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"].update(digests)
        Path("research/byte-windows.json").write_text(json.dumps(reg, indent=2, ensure_ascii=False) + "\n")
    reg = json.loads(Path("research/byte-windows.json").read_text())
    live_doc = json.loads(Path(SHARD).read_text())
    expected_rows = json.loads(shard)["windows"]
    if not (live_doc.get("schema_version") == 1 and len(live_doc["windows"]) == len(expected_rows)):
        raise AssertionError("shard is stale")
    for live, exp in zip(live_doc["windows"], expected_rows):
        orig = live
        while isinstance(orig.get("prior_candidate"), dict) and ITEM not in str(orig.get("evidence", "")):
            orig = orig["prior_candidate"]
        if not ((live["id"], live["start"], live["end"], live["target_body_sha256"]) == (
            exp["id"], exp["start"], exp["end"], exp["target_body_sha256"])):
            raise AssertionError("shard is stale")
        if not (orig == exp):
            raise AssertionError("shard is stale")
    if not (SHARD in reg["shards"] and all(reg["evidence_sha256"].get(k) == v for k, v in digests.items())):
        raise AssertionError()
    print("windows", len(json.loads(shard)["windows"]), "bytes", sum(w["end"] - w["start"] for w in json.loads(shard)["windows"]), "shard ok")


if __name__ == "__main__":
    main()
