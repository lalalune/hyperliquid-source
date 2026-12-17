"""Reconcile a frozen comparison catalogue with typed records in Linux node #115."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from build_provenance import section_bytes
from elf_index import sections
import foundation_libstdcxx_abi

BASE = "043140db1f03cf49f10d462436a5f385ad28abb3"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CATALOGUE = "research/catalogue/byte-coverage.json"
INVENTORY = "research/work-items/RE-002-node115-vendor-inventory/inventory.json"
PATH = re.compile(rb"(?:(?:/home/ubuntu/hl/code_Mainnet/)?(z_vendor|z_forks)/|"
                  rb"/(rust/deps)/|/rustc/[0-9a-f]{40}/(library)/)"
                  rb"([a-zA-Z0-9_.+-]+)/([a-zA-Z0-9/_.+-]+[.]rs)")
LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")


def snapshot(path):
    raw = subprocess.check_output(["git", "show", f"{BASE}:{path}"], cwd=ROOT)
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def file_offset(section, va):
    return va - section["address"] + section["offset"]


def location(image, ro, storage, slot, kind, pointer):
    if kind != 8 or not storage["address"] <= slot <= storage["address"] + storage["size"] - 24:
        return None
    ro_end = ro["address"] + ro["size"]
    if not ro["address"] <= pointer < ro_end:
        return None
    loc_off = file_offset(storage, slot)
    length, line, column = struct.unpack_from("<QII", image, loc_off + 8)
    if not line or not column or not 0 < length <= ro_end - pointer:
        return None
    off = file_offset(ro, pointer)
    match = PATH.fullmatch(image, off, off + length)
    if match is None:
        return None
    scope = next(group for group in match.groups()[:3] if group)
    row = {"path": match[0].decode(), "location_va": hex(slot), "path_va": hex(pointer),
           "length": length, "line": line, "column": column}
    return (scope.decode(), match[4].decode()), row


def paths(image, sec):
    ro, storage = sec[".rodata"], sec[".data.rel.ro"]
    records = collections.defaultdict(list)
    slots = {}
    for slot, kind, pointer in struct.iter_unpack("<QQq", section_bytes(image, sec[".rela.dyn"])):
        result = location(image, ro, storage, slot, kind, pointer)
        if result:
            group, row = result
            if slot in slots:
                raise ValueError("duplicate location storage")
            slots[slot] = group, row
            records[group].append(row)

    text = sec[".text"]
    start, end = text["offset"], text["offset"] + text["size"]
    refs = collections.Counter()
    for match in LEA.finditer(image, start, end - 3):
        off = match.start()
        va = off - start + text["address"]
        slot = va + 7 + struct.unpack_from("<i", image, off + 3)[0]
        if slot in slots:
            group, row = slots[slot]
            refs[group] += 1
            row.setdefault("lea_pattern_va", hex(va))

    result = collections.defaultdict(dict)
    for (scope, directory), rows in sorted(records.items()):
        witness = next((row for row in rows if "lea_pattern_va" in row), rows[0])
        result[scope][directory] = {
            "location_records": len(rows), "path_spellings": len({r["path"] for r in rows}),
            "distinct_coordinates": len({(r["path"], r["line"], r["column"]) for r in rows}),
            "records_with_lea_pattern": sum("lea_pattern_va" in r for r in rows),
            "lea_pattern_sites": refs[scope, directory], "witness": witness}
    return result


def loader(image, sec):
    elf = foundation_libstdcxx_abi.derive(image)
    owners = {}
    for record in elf["version_need"]["records"]:
        for entry in record["entries"]:
            owners[entry["index"]] = (record["file"], entry["name"])
    counts = collections.Counter()
    for raw, in struct.iter_unpack("<H", section_bytes(image, sec[".gnu.version"])):
        if (raw & 0x7fff) in owners:
            counts[owners[raw & 0x7fff]] += 1
    return {"interpreter": section_bytes(image, sec[".interp"]).rstrip(b"\0").decode(),
            "dynsym": elf["dynsym"], "needed": elf["needed"],
            "versioned_import_entries": {soname: {ver: count for (lib, ver), count in sorted(counts.items())
                                                  if lib == soname} for soname in elf["needed"]}}


def comparison_counts(windows):
    return {"windows": len(windows), "raw_equal_windows": sum(r["raw_equal"] for r in windows),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in windows),
            "compared_bytes": sum(r["bytes"] for r in windows)}


def label_summary(rows):
    # Two formats occur in the pinned census packets. Preserve alternative
    # versions as written, since a shared body does not pick one release.
    versions = set()
    for row in rows:
        match = re.match(r"^\S+ (?:\(([^)]*)\) |([0-9][^ :]*)(?: \(overflow-checks\))?: )", row["label"])
        if match:
            versions.add((match[1] if match[1] is not None else match[2]) or "(unspecified)")
        else:
            versions.add(row["label"])
    return dict(comparison_counts(rows), candidate_version_label_variants=sorted(versions),
                example_window_id=rows[0]["id"])


def collect(image):
    if hashlib.sha256(image).hexdigest() != NODE:
        raise ValueError("wrong target SHA-256")
    sec = {s["name"]: s for s in sections(image)}
    groups = paths(image, sec)
    catalogue, cat_sha = snapshot(CATALOGUE)
    inventory, inv_sha = snapshot(INVENTORY)
    if catalogue["targets"]["node115"]["sha256"] != NODE or inventory["target"]["sha256"] != NODE:
        raise ValueError("catalogue or inventory target mismatch")
    vendor = {r["directory"]: r for r in inventory["vendored"]}
    if set(groups["z_vendor"]) != set(vendor) or set(groups["z_forks"]) != {r["directory"] for r in inventory["forks"]}:
        raise ValueError("location directory set differs from historical path inventory")

    by_label = collections.defaultdict(lambda: collections.defaultdict(list))
    all_selected = []
    for row in catalogue["windows"]:
        category = row.get("dependency")
        if row["target"] != "node115" or not category:
            continue
        all_selected.append(row)
        if category in ("vendored-crates", "native-libraries"):
            name = row["label"].split()[0]
            by_label[category][name].append(row)
    vendored_names = {r["crate"] for r in vendor.values()}
    rust_labels = set(by_label["vendored-crates"])
    for directory, evidence in groups["z_vendor"].items():
        evidence.update(package_name=vendor[directory]["crate"], version_in_directory=vendor[directory]["version_in_path"])
    evidence = {
        "target_sha256": NODE, "catalogue_revision": BASE, "input_sha256": {CATALOGUE: cat_sha, INVENTORY: inv_sha},
        "source_locations": groups, "elf_loader": loader(image, sec),
        "aligned_dependency_comparisons": comparison_counts(all_selected),
        "comparison_groups": catalogue["dependencies"]["node115"],
        "comparison_label_prefixes": {cat: {name: label_summary(rows) for name, rows in sorted(members.items())}
                                      for cat, members in by_label.items()},
        "different_extent_dependencies": [
            {key: row[key] for key in ("id", "dependency", "start", "end", "target_bytes", "source_bytes")}
            for row in catalogue["extent_mismatches"] if row["target"] == "node115" and row.get("dependency")],
        "vendor_to_rust_label_join": {"shared_names": sorted(vendored_names & rust_labels),
                                      "path_only_names": sorted(vendored_names - rust_labels),
                                      "comparison_only_names": sorted(rust_labels - vendored_names)}}
    return evidence


def controls(image, result):
    # Exercise the classifier at a real ELF witness, without changing the capture.
    sec = {s["name"]: s for s in sections(image)}
    ro, storage = sec[".rodata"], sec[".data.rel.ro"]
    row = result["source_locations"]["z_vendor"]["socket2-0.5.7"]["witness"]
    va, ptr = int(row["location_va"], 16), int(row["path_va"], 16)
    assert location(image, ro, storage, va, 8, ptr)[0] == ("z_vendor", "socket2-0.5.7")
    assert location(image, ro, storage, va, 1, ptr) is None
    assert location(image, ro, storage, va, 8, ptr + 1) is None
    assert location(image, ro, storage, storage["address"] + storage["size"] - 23, 8, ptr) is None
    modified = bytearray(image)
    struct.pack_into("<I", modified, file_offset(storage, va) + 20, 0)
    assert location(modified, ro, storage, va, 8, ptr) is None
    try:
        collect(modified)
    except ValueError as exc:
        if str(exc) != "wrong target SHA-256":
            raise
    else:
        raise ValueError("modified capture accepted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    result = collect(image)
    controls(image, result)
    if args.check:
        if result != json.loads((HERE / "survey.json").read_text()):
            raise SystemExit("survey differs")
        print("PASS target digest, directory reconciliation, survey replay and five rejection controls")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
