"""Bind previous data registrations separately from the disjoint candidate bytes."""
import csv
import io
import json

import archives
import disjoint
import repacked
from scope import HERE, NODE, ROOT, load_registry, require, sha

DIRECTORY = "research/work-items/RE-009-i3910-unwind-review/"
LAYOUT = DIRECTORY + "layout.bin"
EVIDENCE = DIRECTORY + "records.json"
SECTIONS = {disjoint.H: "header", disjoint.F: "fde", disjoint.L: "lsda"}
HEADER = "section\taddress\tlength\tcomponent\tid\tsource\tencoding\toffset\tsha256"


def snapshot(rows, regions):
    body = [HEADER]
    for r in sorted(rows, key=lambda w: (w["address"], w["id"])):
        if r["target"] != "node115" or r["section"] not in SECTIONS or r["source"]["path"] == LAYOUT:
            continue
        if r["component"] != "storage" and not regions.intersection(range(r["address"], r["address"] + r["size"])):
            continue
        src = r["source"]
        require(src["body_sha256"] == r["target_body_sha256"] and src.get("length", r["size"]) == r["size"],
                "prior data digest or extent")
        fields = [r["section"], hex(r["address"]), r["size"], r["component"], r["id"], src["path"],
                  src["encoding"], src.get("offset", 0), r["target_body_sha256"]]
        body.append("\t".join(map(str, fields)))
    return "\n".join(body) + "\n"


def ranges(compiled, positions, image):
    result = set()
    start = image.secs[disjoint.H]["address"]
    for key, frame in compiled.items():
        p = positions[key]
        hdr = start + 12 + 8 * p["index"]
        result.update(range(hdr, hdr + 8))
        result.update(range(p["fde"], p["fde"] + len(p["encoded"])))
        if p["lsda"]:
            result.update(range(p["lsda"], p["lsda"] + len(frame["lsda"])))
    return result


def prior(image, baseline, counts):
    covered = set()
    for r in csv.DictReader(io.StringIO(baseline), delimiter="\t"):
        src, _ = repacked.historical(r["source"], archives.read(ROOT / r["source"]))
        require(r["encoding"] in ("binary", "hex"), "prior source encoding")
        if r["encoding"] == "hex":
            src = bytes.fromhex(src.decode())
        pos, size, addr = int(r["offset"]), int(r["length"]), int(r["address"], 16)
        raw = src[pos:pos + size]
        p = image._offset(r["section"], addr)
        require(len(raw) == size and raw == image.data[p:p + size] and sha(raw) == r["sha256"], "prior data bytes")
        cells = range(addr, addr + size)
        require(not covered.intersection(cells), "overlapping old registrations")
        covered.update(cells)
        counts["prior_storage_windows" if r["component"] == "storage" else "other_windows"] += 1
    return covered


def independent(image, compiled, frozen, counts):
    present = prior(image, (HERE / "data-scope.tsv").read_text(), counts)
    choices, reserved, allocated, observed = disjoint.prove(image, compiled, present)
    counts["previously_registered_records"] = len(allocated)
    counts["previously_registered_bytes"] = sum(len(raw) for _, raw, _ in allocated.values())
    counts["prior_extra_bytes"] = len(present) - counts["previously_registered_bytes"]
    counts["held_records"] = len(reserved)
    counts["held_bytes"] = sum(len(raw) for _, raw, _ in reserved.values())
    counts["probe_reads"] = len(observed)
    require(not (set(choices) & set(allocated) or set(reserved) & set(allocated) or set(choices) & set(reserved)),
            "overlapping entry sets")
    require(len(choices) + len(reserved) + len(allocated) == 2 * len(compiled) + counts["tables"],
            "incomplete metadata partition")
    # First comparisons for this predictor. These use its own predicted
    # locations, including those from the two simultaneous erase trials.
    layout, records, keep = bytearray(), [], []
    for (va, section), (at, raw, method) in sorted({**choices, **reserved, **allocated}.items(),
                                                 key=lambda item: item[1][0]):
        pos = image._offset(section, at)
        reference = image.data[pos:pos + len(raw)]
        require(reference == raw, "disjoint byte difference")
        if (va, section) in reserved:
            keep.append((hex(va), section, hex(at), len(raw), method))
        elif (va, section) in choices:
            counts["predicted_" + SECTIONS[section]] += 1
            records.append(dict(owner=frozen[va]["window"], start=hex(va), allocation=frozen[va]["allocation"],
                                section=section, address=at, size=len(raw), placement=method, source_offset=len(layout),
                                source_sha256=sha(raw), target_sha256=sha(reference)))
            layout.extend(raw)
    counts["proposed_windows"] = len(records)
    counts["proposed_bytes"] = len(layout)
    require((len(records), len(layout), len(keep)) == (434, 16380, 33), "proposal set changed")
    info = dict(node=NODE, poison=["00", "cc"], masks=[], source_sha256=sha(layout), windows=records)
    evidence = (json.dumps(info, indent=2, sort_keys=True) + "\n").encode()
    return bytes(layout), evidence, keep, [(section, hex(a), n, use) for section, a, n, use in observed]


TAIL = "research/work-items/RE-009-i3910-unwind-tail/"
# Independent RE-003 registrations for two paired records and two exact
# singletons. These identify the only allowed changes to the frozen basis.
SHARED = {
    "elf-data-core-dec24-w1-lsda-1767b0": (disjoint.L, 0x1767b0, 494957, "rust-alloc", (0x150d100,)),
    "elf-data-core-dec24-w1-lsda-17f458": (disjoint.L, 0x17f458, 495971, "rust-alloc", (0x15b58c0, 0x15b59e0)),
    "elf-data-core-dec24-w1-lsda-18cf88": (disjoint.L, 0x18cf88, 496011, "vendored-crates", (0x1696120,)),
    "elf-data-core-dec24-w2-fde-1057598": (disjoint.F, 0x1057598, 169380, "rust-alloc", (0x15b58c0, 0x15b59e0)),
}


def shared(rows, pinned, compiled, positions, frozen):
    copies = [w for w in rows if w["id"] in SHARED]
    if not copies:
        return frozen, set()
    require(len(copies) == len(SHARED) and {r["id"] for r in copies} == set(SHARED), "incomplete shared metadata")
    covered = set()
    for row in copies:
        section, at, off, dependency, owners = SHARED[row["id"]]
        base = "research/work-items/RE-003-node115-elf-data-core-dec24-"
        packet, file = ("w1/", "data.bin") if section == disjoint.L else ("w2/", "fde.bin")
        path, evidence = base + packet + file, base + packet + "records.tsv"
        raw = bytearray()
        for va in owners:
            frame = positions[va]
            pos, data = ((frame["lsda"], compiled[va]["lsda"]) if section == disjoint.L
                         else (frame["fde"], frame["encoded"]))
            require(pos == at + len(raw) and pos not in covered, "shared metadata extent")
            covered.add(pos)
            raw.extend(data)
        source = (ROOT / path).read_bytes()
        require(sha(source) == pinned[path] and sha((ROOT / evidence).read_bytes()) == pinned[evidence]
                and source[off:off + len(raw)] == raw, "shared metadata bytes")
        expected = dict(path=path, encoding="binary", offset=off, length=len(raw), body_sha256=sha(raw))
        require(row["target"] == "node115" and row["component"] == "storage" and row["section"] == section
                and row["address"] == at and row["size"] == len(raw) and row.get("dependency") == dependency
                and row["source"] == expected and row["evidence"] == evidence and row.get("relocations") is None
                and row["target_body_sha256"] == sha(raw), "shared metadata registration")
    # prior() has verified the frozen DB-FFI source. Require the exact same
    # complete LSDA in its replacement and remove only that one old identity.
    former = "\t".join((disjoint.L, "0x18cf88", "12", "storage", "node115-storage-db-ffi-lsda-18cf88",
                       "research/work-items/RE-009-i3910-db-ffi/unwind.bin", "binary", "93",
                       sha(compiled[0x1696120]["lsda"]))) + "\n"
    require(frozen.count(former) == 1, "missing frozen DB-FFI identity")
    return frozen.replace(former, ""), covered


def live_check(live, image, compiled, positions, records):
    live_data = load_registry(ROOT, "research/data-windows.json")
    rows = list(live.get("data_windows", [])) + list(live_data["data_windows"])
    pinned = live_data["evidence_sha256"]
    actual = rows
    rows = repacked.retained(actual, pinned, image, compiled, positions)
    baseline = repacked.offsets((HERE / "data-scope.tsv").read_text(), pinned)
    frozen, covered = shared(rows, pinned, compiled, positions, baseline)
    other = [r for r in rows if r["id"] not in SHARED and r["source"]["path"] != TAIL + "layout.bin"]
    require(snapshot(other, ranges(compiled, positions, image)) == frozen, "prior metadata registration changed")

    def check(directory, candidates, count):
        actual = [w for w in rows if w["source"]["path"] == directory + "layout.bin"]
        expected = [w for w in candidates["data_windows"] if w["address"] not in covered]
        require(len(expected) == count and sorted(actual, key=lambda r: r["address"]) == expected,
                "unwind registration changed")
        for path, digest in candidates["evidence_sha256"].items():
            require(pinned[path] == digest == sha((ROOT / path).read_bytes()), "unwind data digest")

    def registered(directory):
        return (any(r["source"]["path"] == directory + "layout.bin" for r in rows)
                or directory + "layout.bin" in pinned or directory + "records.json" in pinned)

    if covered or registered(DIRECTORY):
        check(DIRECTORY, additions(records), 430 if covered else 434)
    if registered(TAIL):
        tail = (ROOT / TAIL / "records.json").read_bytes()
        require(covered and sha(tail) == "58dccc0926119046803b75c6044521f48ef97d99737a07a1a7b79f28da1dd449",
                "unreviewed tail evidence")
        check(TAIL, additions(tail, tail=True), 32)
    return actual


def additions(records, tail=False):
    layout = TAIL + "layout.bin" if tail else LAYOUT
    evidence = TAIL + "records.json" if tail else EVIDENCE
    prefix = "node115-storage-3910-unwind-tail" if tail else "node115-storage-3910-unwind"
    source_kind = ("Rust compiler unwind records placed by ordered intervals and disjoint outside bytes" if tail else
                   "Rust compiler frame, disjoint outside records, ordered placement and signed ELF fields")
    parsed = json.loads(records)
    rows = []
    for r in parsed["windows"]:
        section, size, at = r["section"], r["size"], r["address"]
        kind = SECTIONS[section]
        unit = {disjoint.H: "complete signed-offset search pair",
                disjoint.F: "complete linked FDE, including all CFA instructions and padding",
                disjoint.L: "complete semantic LSDA, including any action chains and terminated specifications"}[section]
        row = dict(component="storage", target="node115", evidence=evidence,
                   id=f"{prefix}-{kind}-{at:x}", address=at, section=section, size=size,
                   label=f"{kind.upper()} for {r['owner']} ({r['start']})",
                   source=dict(path=layout, offset=r["source_offset"], length=size, encoding="binary",
                               body_sha256=r["source_sha256"]),
                   source_kind=source_kind,
                   boundary_basis=f"One {unit} for the full Storage function at {r['start']}. "
                                  "All proposed entries erased together in two independent controls.",
                   target_body_sha256=r["target_sha256"])
        if r["allocation"] != "first-party":
            row["dependency"] = r["allocation"]
        rows.append(row)
    return dict(schema_version=1, windows=[], data_windows=rows,
                evidence_sha256={layout: parsed["source_sha256"], evidence: sha(records)})


if __name__ == "__main__":
    data = (HERE / "records.json").read_bytes()
    require(json.loads(data)["source_sha256"] == sha((HERE / "layout.bin").read_bytes()), "layout digest")
    print(json.dumps(additions(data), indent=2, sort_keys=True))
