"""Issue #3909. Compare the integrated process initializer with the #115 CGU."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
PARENT = runpy.run_path(str(HERE.parent / "verify.py"))
ROOT, digest, require = (PARENT[k] for k in ("ROOT", "digest", "require"))
NAMES = {
    0x1772FA0: "aws_name_path17h",
    0x1773FD0: "read_aws_name_fallback17h",
    0x1778270: "resolve_cham_dir28_",
    0x17782E0: "home_dir17h",
    0x17785F0: "StaticConfig4load17h",
}
OPEN = {0x17780C0: "resolve_cham_dir17h", 0x17783E0: "read_process_aws_name17h"}
# (instruction VA, GOT slot, RELATIVE addend). Each instruction is call [rip+disp32].
CALLS = (
    (0x1778608, 0x64E23E8, 0x17782E0), (0x1778621, 0x64E23F0, 0x17780C0),
    (0x1778698, 0x64E2418, 0x17783E0), (0x1777A21, 0x64E23F8, 0x1773FD0),
    (0x1777A3B, 0x64E23F8, 0x1773FD0), (0x1773FDE, 0x64E23E0, 0x1772FA0),
    (0x1772FAF, 0x64E23E8, 0x17782E0), (0x1772FCA, 0x64E23F0, 0x17780C0),
)


def check_call(insn, va, slot, dest, links):
    require(len(insn) == 6 and insn[:2] == b"\xff\x15", "indirect call")
    require(va+6+struct.unpack_from("<i", insn, 2)[0] == slot and links[slot] == dest,
            "call binding")


def references():
    path = ITEMS / "RE-015-i3909-cgu-reloc-placements/linked-comparison.json"
    return {r["start"]: r for r in json.loads(path.read_bytes())["records"]}


def replay(row, raw, fields, captured):
    """Reuse the prior harness addresses only as a control for the unlinked code."""
    require(len(raw) == row["length"] and digest(raw) == row["raw_compiled_sha256"],
            "compiler body")
    require(row["raw_equal"] and not row["residual_count"], "reference placement")
    code = bytearray(raw)
    for (offset, kind, add), field in zip(fields, row["placed_fields"], strict=True):
        require((offset, kind, add) == (field["offset"], field["kind"], field["addend"])
                and raw[offset:offset+4] == bytes(4), "relocation shape")
        struct.pack_into("<i", code, offset, field["destination"]+add-row["start"]-offset)
    require(code == captured, "target mismatch")


def compare(deps):
    image = PARENT["ELF"].read_bytes()
    frames, sec, links = PARENT["index"](image)
    prior = runpy.run_path(str(ITEMS / "RE-001-node115-l1map-pairs/rebuild.py"))
    unwind = runpy.run_path(str(ITEMS / "RE-015-node115-constants-json-default-order/verify.py"))
    read = prior["read_va"]
    for va, slot, dest in CALLS:
        check_call(read(image, va, 6), va, slot, dest, links)
    # The same build must still reproduce both outer LazyLock consumers.
    selectors, _, _ = PARENT["generate"](deps, image, frames, sec, links)
    require(selectors == json.loads((HERE.parent / "records.json").read_bytes()), "selectors")
    found = {}
    for path in deps.glob("factor_probe-*.global_constants-*.o"):
        obj = prior["NAME"]["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] == 2 and sym[2]:
                for start, label in (NAMES | OPEN).items():
                    if label in sym[0]:
                        require(start not in found, "duplicate body")
                        found[start] = obj, sym
    records, gaps, source = [], [], bytearray()
    known = references()
    for start, label in (NAMES | OPEN).items():
        obj, sym = found[start]
        raw = obj.section(sym[2])
        frame, row = frames[start], known[start]
        require(sym[3] == 0 and sym[4] == len(raw) and frame["end"] == row["end"], "extent")
        record = dict(start=start, name=label, size=len(raw), target_size=row["length"],
                      source_sha256=digest(raw))
        if start in OPEN:
            gaps.append(record)
            continue
        fields = [[o, k, a] for o, k, a, _ in obj.rels(sym[2])]
        captured = read(image, start, frame["end"]-start)
        replay(row, raw, fields, captured)
        profile = prior["profile"](image, frame, obj, sym, links)
        cfi = unwind["linked_unwind"](start, profile)
        require(cfi["linked_fde_sha256"] == cfi["target_fde_sha256"], "linked FDE")
        records.append(dict(**record, offset=len(source), fields=fields,
                            target_sha256=digest(captured), unwind=cfi))
        source.extend(raw)
    return dict(sha256=digest(image), calls=CALLS, records=records, gaps=gaps), source


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--manifest-path", HERE.parent / "probe/Cargo.toml"], check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=build, RUSTFLAGS="-Csave-temps"))
        report, source = compare(Path(build) / "release/deps")
    for filename, data in [("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()),
                           ("source.bin", source)]:
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, digest(data))
    for row in report["records"] + report["gaps"]:
        print(hex(row["start"]), row["size"], "vs", row["target_size"],
              "reference replay" if "fields" in row else "open")


if __name__ == "__main__":
    main()
