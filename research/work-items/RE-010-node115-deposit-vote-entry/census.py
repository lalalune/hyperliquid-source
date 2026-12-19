"""RE-010 #3924. Compare the three deposit vote paths in Linux node #115."""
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

WINDOW_PREFIX = "node115-fp-ad-deposit-vote-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"

FLAGS = ("--crate-type bin --edition 2021 --emit=obj -Copt-level=3 -Coverflow-checks=yes "
         "-Ccodegen-units=16 -Clto=thin -Csave-temps --crate-name probe").split()
TYPES = HERE.parent / "RE-010-node115-order-batch-and-validator-vote/types.rs"
PATHS = {
    0x283cc50: ("central", 0x2c00e90, [(0x2bdbaa0, 4293, 0x2bdc5d3), (0x2c14de0, 1087, 0x2c150e7)]),
    0x5869820: ("timed", 0x54ee070, [(0x5517080, 1898, 0x5517697), (0x55f99b0, 4297, 0x55fa4cf)]),
    0x5869b50: ("recording", 0x54ee690, [(0x552ea80, 1898, 0x552f097), (0x55faa80, 4297, 0x55fb59f)]),
}
SLOTS = {0x64e6478: 0x36ca5b0, 0x64e6a30: 0x44d6400}
SIZES = {0x36ca5b0: 907, 0x44d6400: 636, 0x2c00e90: 1256, 0x54ee070: 1557, 0x54ee690: 1564}
PATTERNS = ["lookup", "add", r"[.]text[.]_ZN5probe6finish17h[a-f0-9]{16}E"]


def dependencies():
    work = ROOT / "work" / "sub-spot-harness"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j4",
                    "-p", "ad_val_ref", "--target-dir", work], cwd=HARNESS, check=True)
    deps = work / "release/deps"
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    return [f"-Ldependency={deps}", "--extern", f"tikv_jemallocator={lib}"]


def build(deps, recording, control=False, tests=False):
    cfg = ["--cfg", "recording"] if recording else []
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "vote.rs").read_text()
        if control:
            # Same key, different lifetime. Capture it and construct the signer inside run.
            start = src.index("    let signer = Signer")
            end = src.index("        let now = s.now;")
            src = src[:start] + """
    let key = unsafe { lookup(&s.keys, caller, s.keys[11]) }?;
    let mut run = || -> Check {
        let signer = Signer { hash: Some(key), user: None };
""" + src[end:]
        Path(folder, "vote.rs").write_text(src)
        Path(folder, "types.rs").write_bytes(TYPES.read_bytes())
        cmd = ["rustc", "+1.95.0", *cfg, *deps, "vote.rs"]
        if tests:
            Path(folder, "cases.rs").write_bytes((HERE / "cases.rs").read_bytes())
            subprocess.run([*cmd, "--test", "--edition=2021", "-O", "-o", "unit"], cwd=folder, check=True)
            subprocess.run(["./unit", "--test-threads=1"], cwd=folder, check=True)
            return
        subprocess.run([*cmd, *FLAGS], cwd=folder, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in Path(folder).glob("probe.probe.*.rcgu.o")]
    (elf, symbol), = [(o, sym) for o in objects for sym in o.get_section_by_name(".symtab").iter_symbols()
                      if re.fullmatch(r"_ZN5probe4vote17h[a-f0-9]{16}E", sym.name)
                      and sym["st_info"]["type"] == "STT_FUNC"]
    idx = symbol["st_shndx"]
    section = elf.get_section(idx)
    rela = elf.get_section_by_name(".rela" + section.name)
    require((symbol["st_value"], symbol["st_size"], section.data_size, rela["sh_info"])
            == (0, 812, 812, idx), "extent")
    body = section.data()
    fields, helpers = [], {}
    for r, off, kind, role in zip(rela.iter_relocations(), [47, 250, 515], [9, 9, 4], PATTERNS, strict=True):
        sym = elf.get_section(rela["sh_link"]).get_symbol(r["r_info_sym"])
        name = sym.name
        if kind == 4:
            require(sym["st_info"]["type"] == "STT_SECTION", "finish section")
            helper = elf.get_section(sym["st_shndx"])
            name = helper.name
            helpers["finish"] = dict(size=helper.data_size, sha256=digest(helper.data()))
        else:
            require(sym["st_shndx"] == "SHN_UNDEF", "external")
        require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, kind, -4)
                and body[off:off+4] == bytes(4) and sym["st_value"] == 0
                and re.fullmatch(role, name), f"RELA {off:#x} {name}")
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=name))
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
            label=f"Deposit vote {row['role']} processor {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, vote callers, Rust FUNC and CFI",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def check(start, built, target, frame, edges):
    body, fields, compiled, _ = built
    _, finish, callers = PATHS[start]
    for edge, (_, _, site) in zip(edges, callers, strict=True):
        require(edge[0] == 0xe8 and destination(edge, site, 1) == start, "caller")
    cause = unwind.cause(compiled, frame)
    require(cause == "equal" and frame["lsda"] is None and frame["personality"] is None, "frame " + cause)
    dests = [destination(target, start, field["offset"]) for field in fields]
    require(dests == [0x64e6478, 0x64e6a30, finish], "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == len(target)-12, "text")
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
    require([i.mnemonic for i in refs] == ["call", "call", "call"], "references")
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
    deps = dependencies()
    records, builds = [], {}
    blob = b""
    for slot, va in SLOTS.items():
        require(image.slots[slot] == hex(va), "GOT")
    helpers = {hex(a): dict(end=a+n, sha256=digest(extent(image, a, n))) for a, n in SIZES.items()}
    for start, (role, finish, callers) in PATHS.items():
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
        require(references(start, target, fields, dests) == 145, "instructions")
        n = controls(start, built, *inputs)
        baseline = compare(control, target, fields)
        require(baseline["non_relocation_difference_offsets"] == [111, 113, 119, 121], "lifetime control")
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
    doc = dict(node_sha256=SHA, flags=FLAGS, types_sha256=digest(TYPES.read_bytes()),
               lock_sha256=digest((HARNESS/"Cargo.lock").read_bytes()),
               slots={hex(k): v for k, v in SLOTS.items()}, helpers=helpers, records=records)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        bodies.write_bytes(blob)
        census.write_text(json.dumps(doc, indent=2)+"\n")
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
