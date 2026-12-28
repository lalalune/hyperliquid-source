"""RE-010 #3924. Compare the two batch cancellation paths in Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-fp-ad-cancel-batches-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin",
         "-Csave-temps", "--emit=obj", "-Cllvm-args=--likely-branch-weight=51",
         "-Cllvm-args=--unlikely-branch-weight=49"]
# Batch -> client ID, role, conversion, result collection, (caller, size, site).
PATHS = {
    0x2c2c470: (False, "central", 0x231c580, 0x231d1c0,
                [(0x2608d60, 383, 0x2608dfb), (0x2c0ede0, 1387, 0x2c0f244)]),
    0x55687e0: (False, "recording", 0x5b2fa90, 0x5b31ea0, [(0x5208370, 436, 0x5208440)]),
    0x5568930: (False, "timed", 0x5b2fa90, 0x5b320d0, [(0x5208530, 436, 0x5208600)]),
    0x2c2f7d0: (True, "central", 0x231aec0, 0x231d1c0,
                [(0x250f1e0, 388, 0x250f280), (0x2c1fd40, 1380, 0x2c2019d)]),
    0x556f2c0: (True, "recording", 0x5b31050, 0x5b31ea0, [(0x5133120, 414, 0x51331da)]),
    0x556f420: (True, "timed", 0x5b31050, 0x5b320d0, [(0x5132f80, 414, 0x513303a)]),
}
SLOTS = {0x64df4a0: 0x635de30, 0x64e5ae8: 0x421a520, 0x64e6a80: 0x421a3c0}
SIZES = {0x635de30: 165, 0x421a520: 347, 0x421a3c0: 347, 0x231c580: 300,
         0x231aec0: 360, 0x231d1c0: 287, 0x5b2fa90: 319, 0x5b31050: 340,
         0x5b31ea0: 281, 0x5b320d0: 281}
COLLECT = re.escape("_ZN111_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec.."
                    "spec_from_iter_nested..SpecFromIterNested$LT$T$C$I$GT$$GT$9from_iter17h") + "[0-9a-f]{16}E"
PATTERNS = ["_rjem_sdallocx", COLLECT, "first", "second", COLLECT]


def build(deps, client, recording, control=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    cfg = (["--cfg", "client"] if client else []) + (["--cfg", "recording"] if recording else [])
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "batch.rs").read_text(encoding="utf-8")
        if control:
            require(src.count("n <= 10000") == 1, "control source")
            src = src.replace("n <= 10000", "n < 10000")
        Path(folder, "batch.rs").write_text(src, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, *cfg, "--extern", f"tikv_jemallocator={lib}",
                        f"-Ldependency={deps}", "batch.rs"], cwd=folder, check=True)
        objects = [p.read_bytes() for p in Path(folder).glob("batch.batch.*.rcgu.o")]
    data, = [b for b in objects if ELFFile(io.BytesIO(b)).get_section_by_name(".text.cancel")]
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name(".rela.text.cancel")
    idx = rela["sh_info"]
    section = elf.get_section(idx)
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("cancel")
    size = 343 if client else 331
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_value"], symbol["st_size"],
             section.name, section.data_size) == ("STT_FUNC", idx, 0, size, ".text.cancel", size), "extent")
    body = section.data()
    fields = []
    offsets = [56, 128, 193, 206, 312] if client else [55, 116, 181, 194, 300]
    helpers = {}
    for rel, off, kind, role in zip(rela.iter_relocations(), offsets, [9, 4, 9, 9, 4], PATTERNS, strict=True):
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)
                and body[off:off+4] == bytes(4) and sym["st_value"] == 0
                and re.fullmatch(role, sym.name), f"RELA {off:#x} {sym.name}")
        require(sym["st_shndx"] == "SHN_UNDEF", "external")
        if kind == 4:
            helper, = [obj.get_section_by_name(".text."+sym.name) for b in objects
                       if (obj := ELFFile(io.BytesIO(b))).get_section_by_name(".text."+sym.name)]
            helpers[str(off)] = dict(size=helper.data_size, sha256=digest(helper.data()))
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=sym.name))
    require(fields[1]["symbol"] != fields[4]["symbol"], "distinct collections")
    return body, fields, unwind.Object(data).frame(idx, 0), helpers

def extent(image, start, size):
    require(image.fdes[start]["end"] == start + size, "FDE")
    data = image.body(start, size)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(n for _, n, _, _ in md.disasm_lite(data, start)) == size, "decode")
    return data


def destination(data, va, field):
    return va + field + 4 + struct.unpack_from("<i", data, field)[0]


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"),
            label=f"Cancel {row['id_type']} {row['role']} batch {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, cancel callers, Rust FUNC and CFI",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def check(start, built, target, frame, edges):
    body, fields, compiled, _ = built
    _, _, convert, results, callers = PATHS[start]
    for edge, (_, _, site) in zip(edges, callers, strict=True):
        require(edge[0] == 0xe8 and destination(edge, site, 1) == start, "caller")
    cause = unwind.cause(compiled, frame)
    require(cause == "equal" and frame["lsda"] is None and frame["personality"] is None, "frame " + cause)
    dests = [destination(target, start, field["offset"]) for field in fields]
    require(dests == [0x64df4a0, convert, 0x64e5ae8, 0x64e6a80, results], "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == len(target)-20, "text")
    return metrics, dests


def controls(start, built, target, frame, edges):
    cases = [(flip(target, i), frame, edges) for i in range(len(target))]
    for key in ("cfa", "cie"):
        cases.append((target, dict(frame, **{key: flip(frame[key], 5)}), edges))
    for j, edge in enumerate(edges):
        for i in range(5):
            cases.append((target, frame, edges[:j]+[flip(edge, i)]+edges[j+1:]))
    for args in cases:
        try:
            check(start, built, *args)
        except ValueError:
            continue
        raise ValueError("accepted mutation")
    return len(cases)


def replay_shape(doc):
    # Preserve original monomorph names in the archive. A new source root can
    # change their hash suffix, but both symbols must resolve to the same code.
    for row in doc["records"]:
        fields = row["relocations"]
        require(fields[1]["symbol"] != fields[4]["symbol"], "collections")
        for field, role in zip(fields, PATTERNS, strict=True):
            require(re.fullmatch(role, field["symbol"]), "symbol")
            field["symbol"] = role
    return doc


def main(write):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node identity")
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    target_dir = work / "cancel-deps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
                    "-p", "ad_val_ref", "--target-dir", str(target_dir)], cwd=HARNESS, check=True)
    deps = target_dir / "release/deps"
    records, builds = [], {}
    blob = b""
    for slot, va in SLOTS.items():
        require(image.slots[slot] == hex(va), "GOT")
    helpers = {hex(a): dict(end=a+n, sha256=digest(extent(image, a, n))) for a, n in SIZES.items()}
    for start, (client, role, convert, results, callers) in PATHS.items():
        key = client, role == "recording"
        if key not in builds:
            built = build(deps, *key)
            require(built == build(deps, *key), "repeat build")
            control, rel, alt_frame, _ = build(deps, *key, control=True)
            require(rel == built[1] and alt_frame == built[2], "control shape")
            builds[key] = (len(blob), built, control)
            blob += built[0]
        offset, built, control = builds[key]
        body, fields, compiled, callees = built
        target = extent(image, start, len(body))
        sources, edges = [], []
        for parent, size, site in callers:
            source = extent(image, parent, size)
            edge = source[site-parent:site-parent+5]
            edges.append(edge)
            sources.append(dict(start=parent, end=parent+size, site=site,
                                witness_hex=edge.hex(), sha256=digest(source)))
        frame = image.frame(start)
        inputs = target, frame, edges
        metrics, dests = check(start, built, *inputs)
        n = controls(start, built, *inputs)
        baseline = compare(control, target, fields)
        require(baseline["non_relocation_difference_offsets"] == [33 if client else 36], "limit control")
        name = "client" if client else "numeric"
        print(name, role, hex(start), [hex(d) for d in dests])
        print(metrics, "equal frame, rejected", n, "mutations, control", baseline["non_relocation_difference_offsets"])
        records.append(dict(role=role, id_type=name, start=start, end=start+len(body), source_offset=offset,
                            source_body_sha256=digest(body), target_hex=target.hex(),
                            target_body_sha256=digest(target), relocations=fields,
                            callers=sources, compiled_collections=callees, destinations=dests,
                            comparison=metrics, fde=frame["fde"], cfa=frame["cfa"].hex(),
                            cie=frame["cie"].hex(), lsda=None, personality=None,
                            control_hex=control.hex(), control_comparison=baseline))
    require(len(builds) == 4 and len({b[1][0] for b in builds.values()}) == 4, "unique bodies")
    doc = dict(node_sha256=SHA, flags=FLAGS, lock_sha256=digest((HARNESS/"Cargo.lock").read_bytes()),
               slots={hex(k): v for k, v in SLOTS.items()}, helpers=helpers, records=records)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        bodies.write_bytes(blob)
        census.write_text(json.dumps(doc, indent=2)+"\n", encoding="utf-8")
    require(bodies.read_bytes() == blob, "compiler body")
    require(replay_shape(json.loads(census.read_bytes())) == replay_shape(json.loads(json.dumps(doc))), "archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
