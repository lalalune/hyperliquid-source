"""RE-010 #3924. Compare the three sub-account spot transfer paths in Linux node #115."""
import argparse
import io
import json
import os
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

WINDOW_PREFIX = "node115-fp-ad-sub-spot-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin",
         "-Csave-temps", "--emit=obj", "-Cllvm-args=--no-stack-coloring", "-Cllvm-args=--likely-branch-weight=51",
         "-Cllvm-args=--unlikely-branch-weight=49"]

TICK = HERE.parent / "RE-010-node115-tick-size-identity/probe"
PATHS = {
    0x2c032c0: ("central", 0x2c00460, [(0x285e5c0, 280, 0x285e687), (0x2c186f0, 1349, 0x2c18b99)]),
    0x54f3230: ("recording", 0x54eca90, [(0x534acf0, 506, 0x534ae8e)]),
    0x54f34a0: ("timed", 0x54ec710, [(0x534aef0, 506, 0x534b08e)]),
}
LOCATION = 0x6493b30
FILE = b"/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs"
SUFFIX = struct.pack("<QII", len(FILE), 762, 26)
SLOTS = {0x64df620: 0x1680cbf, LOCATION: 0x449ca9}
SIZES = {0x4717440: 363, 0x3ed25b0: 290, 0x1680cbf: 61,
         0x2c00460: 893, 0x54eca90: 893, 0x54ec710: 893}
RUST = r"[a-f0-9]{16}E(?:\.llvm\.\d+)?"
PATTERNS = [
    re.escape("_ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h") + RUST,
    re.escape("_ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$12get_index_of17h") + RUST,
    "_ZN10ad_val_ref4spot6submit17h" + RUST,
    r"(?:anon\.[a-f0-9]{32}\.\d+|alloc_[a-f0-9]{32})(?:\.llvm\.\d+)?",
    r"_RNvNtCs[a-zA-Z0-9]+_4core9panicking18panic_bounds_check",
]


def dependencies():
    cargo = ["cargo", "+1.95.0"]
    offline = ["--offline", "--locked"]
    common = ["build", "--release", *offline, "-j4"]
    work = ROOT / "work"
    first, second = work / "sub-spot-harness", work / "sub-spot-indexmap"
    subprocess.run([*cargo, *common, "-p", "ad_val_ref", "--target-dir", first], cwd=HARNESS, check=True)
    metadata = json.loads(subprocess.check_output(
        [*cargo, "metadata", *offline, "--format-version=1"], cwd=TICK))
    path, = [Path(p["manifest_path"]).parent for p in metadata["packages"]
             if p["name"] == "indexmap" and p["version"] == "2.10.0"]
    env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS=f"--remap-path-prefix={path}={Path(FILE.decode()).parents[1]}")
    subprocess.run([*cargo, *common, "-p", "indexmap", "--target-dir", second], cwd=TICK, env=env, check=True)
    deps = [first / "release/deps", second / "release/deps"]
    args = ["-Ldependency=" + str(d) for d in deps]
    for name in ("eq_lib", "tikv_jemallocator", "indexmap"):
        lib, = deps[int(name == "indexmap")].glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib}"])
    return args


def definition(objects, name):
    hits = []
    for obj in objects:
        symtab = obj.get_section_by_name(".symtab")
        for sym in symtab.get_symbol_by_name(name) or []:
            if isinstance(sym["st_shndx"], int):
                section = obj.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and section.data_size == sym["st_size"], "definition")
                hits.append((obj, section))
    hit, = hits
    return hit


def check_location(obj, section):
    require(section.data() == bytes(8) + SUFFIX, "compiler Location")
    rel = obj.get_section_by_name(".rela" + section.name)
    r, = rel.iter_relocations()
    require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0), "path R_X86_64_64")
    path = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
    require(path["st_value"] == 0 and obj.get_section(path["st_shndx"]).data()[:len(FILE)] == FILE,
            "compiler path")


def build(deps, recording, control=False, tests=False):
    cfg = ["--cfg", "recording"] if recording else []
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "transfer.rs").read_text(encoding="utf-8")
        if control:
            require(src.count("x.len() <= 100") == 1, "control source")
            src = src.replace("x.len() <= 100", "x.len() < 100")
        Path(folder, "main.rs").write_text(src, encoding="utf-8")
        Path(folder, "other.rs").write_bytes((HARNESS / "ad_val_ref/src/other.rs").read_bytes())
        cmd = ["rustc", "+1.95.0", *cfg, *deps, "main.rs", "--crate-name", "ad_val_ref"]
        if tests:
            Path(folder, "spot.rs").write_bytes((HERE / "spot.rs").read_bytes())
            subprocess.run([*cmd, "--test", "--edition=2021", "-O", "-o", "unit"], cwd=folder, check=True)
            subprocess.run(["./unit", "--test-threads=1"], cwd=folder, check=True)
            return
        subprocess.run([*cmd, *FLAGS], cwd=folder, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in Path(folder).glob("ad_val_ref.ad_val_ref.*.rcgu.o")]
    elf, section = definition(objects, "transfer")
    rela = elf.get_section_by_name(".rela.text.transfer")
    idx = rela["sh_info"]
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("transfer")
    require((symbol["st_info"]["type"], symbol["st_shndx"], section.name, section.data_size)
            == ("STT_FUNC", idx, ".text.transfer", 616), "extent")
    body = section.data()
    fields, helpers = [], {}
    offsets = [220, 236, 571, 600, 612]
    for rel, off, kind, role in zip(rela.iter_relocations(), offsets, [4, 4, 4, 2, 9], PATTERNS, strict=True):
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)
                and body[off:off+4] == bytes(4) and sym["st_value"] == 0
                and re.fullmatch(role, sym.name), f"RELA {off:#x} {sym.name}")
        require(sym["st_shndx"] == "SHN_UNDEF", "external")
        if kind != 9:
            obj, helper = definition(objects, sym.name)
            if kind == 2:
                check_location(obj, helper)
            else:
                helpers[str(off)] = dict(size=helper.data_size, sha256=digest(helper.data()))
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=sym.name))
    return body, fields, unwind.Object(elf.stream.getvalue()).frame(idx, 0), helpers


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
            label=f"Sub-account spot transfer {row['role']} processor {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, arm 33 callers, Rust FUNC and CFI",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def check(start, built, target, frame, edges):
    body, fields, compiled, _ = built
    _, submit, callers = PATHS[start]
    for edge, (_, _, site) in zip(edges, callers, strict=True):
        require(edge[0] == 0xe8 and destination(edge, site, 1) == start, "caller")
    cause = unwind.cause(compiled, frame)
    require(cause == "equal" and frame["lsda"] is None and frame["personality"] is None, "frame " + cause)
    dests = [destination(target, start, field["offset"]) for field in fields]
    require(dests == [0x4717440, 0x3ed25b0, submit, LOCATION, 0x64df620], "destinations")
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
        for field, role in zip(fields, PATTERNS, strict=True):
            require(re.fullmatch(role, field["symbol"]), "symbol")
            field["symbol"] = role
    return doc


def references(start, target, fields, dests):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(target, start))
    refs = [i for i in insns if i.mnemonic == "call" or "rip" in i.op_str]
    require([i.mnemonic for i in refs] == ["call", "call", "call", "lea", "call"], "references")
    for insn, field, dest in zip(refs, fields, dests, strict=True):
        off = insn.address - start
        if insn.disp_size:
            require(insn.disp_size == 4 and field["offset"] == off + insn.disp_offset and
                    insn.address + insn.size + insn.disp == dest, "RIP operand")
        else:
            require(insn.imm_size == 4 and field["offset"] == off + insn.imm_offset and
                    insn.operands[0].imm == dest, "direct call")
    return len(insns)


def main(write):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node identity")
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    at = image._offset(".data.rel.ro", LOCATION)
    path = image._offset(".rodata", SLOTS[LOCATION])
    require(image.data[at:at+24] == bytes(8) + SUFFIX and image.data[path:path+len(FILE)] == FILE,
            "node Location")
    deps = dependencies()
    records, builds = [], {}
    blob = b""
    for slot, va in SLOTS.items():
        require(image.slots[slot] == hex(va), "GOT")
    helpers = {hex(a): dict(end=a+n, sha256=digest(extent(image, a, n))) for a, n in SIZES.items()}
    for start, (role, submit, callers) in PATHS.items():
        key = role == "recording"
        if key not in builds:
            built = build(deps, key)
            require(built == build(deps, key), "repeat build")
            control, rel, alt_frame, _ = build(deps, key, control=True)
            require([r["offset"] for r in rel] == [r["offset"] for r in built[1]] and alt_frame == built[2], "control shape")
            builds[key] = (len(blob), built, control)
            blob += built[0]
        offset, built, control = builds[key]
        body, fields, compiled, callees = built
        target = extent(image, start, len(body))
        sources, edges = [], []
        for parent, size, site in callers:
            source = extent(image, parent, size)
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            require((site, 5, "call", hex(start)) in md.disasm_lite(source, parent), "caller decode")
            edge = source[site-parent:site-parent+5]
            edges.append(edge)
            sources.append(dict(start=parent, end=parent+size, site=site,
                                witness_hex=edge.hex(), sha256=digest(source)))
        frame = image.frame(start)
        inputs = target, frame, edges
        metrics, dests = check(start, built, *inputs)
        require(references(start, target, fields, dests) == 148, "instructions")
        n = controls(start, built, *inputs)
        baseline = compare(control, target, fields)
        require(baseline["non_relocation_difference_offsets"] == [532], "limit control")
        print(role, hex(start), [hex(d) for d in dests])
        print(metrics, "equal frame, rejected", n, "mutations, control", baseline["non_relocation_difference_offsets"])
        records.append(dict(role=role, start=start, end=start+len(body), source_offset=offset,
                            source_body_sha256=digest(body), target_hex=target.hex(),
                            target_body_sha256=digest(target), relocations=fields,
                            callers=sources, compiled_helpers=callees, destinations=dests,
                            comparison=metrics, fde=frame["fde"], cfa=frame["cfa"].hex(),
                            cie=frame["cie"].hex(), lsda=None, personality=None,
                            control_hex=control.hex(), control_comparison=baseline))
    require(len(builds) == 2 and len({b[1][0] for b in builds.values()}) == 2, "unique bodies")
    doc = dict(node_sha256=SHA, flags=FLAGS, location=dict(va=LOCATION, path=FILE.decode(), line=762, column=26),
               locks={p.parent.name: digest((p/"Cargo.lock").read_bytes()) for p in [HARNESS,TICK]},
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
    parser.add_argument("--tests", action="store_true")
    args = parser.parse_args()
    if args.tests:
        deps = dependencies()
        for recording in (False, True):
            build(deps, recording, tests=True)
    else:
        main(args.write)
