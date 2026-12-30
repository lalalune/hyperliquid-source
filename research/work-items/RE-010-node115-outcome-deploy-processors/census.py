"""RE-010 #3924. Compare three OutcomeDeploy handlers in Linux node #115."""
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

WINDOW_PREFIX = "node115-fp-ad-outcome-core-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"

FLAGS = ("--crate-type bin --edition 2021 --emit=obj -Copt-level=3 -Coverflow-checks=yes "
         "-Ccodegen-units=16 -Clto=thin -Csave-temps --crate-name probe").split()
CALLERS = [(0x2bdbaa0, 4293, 0x2bdcab1), (0x2c15b40, 1233, 0x2c15e75)]
SIZES = {0x4ef4480: 213, 0x55cfe90: 8544, 0x55d1ff0: 8544, 0x5c87d50: 540,
         0x561fc40: 93, 0x5613900: 93, 0x3d1e770: 43, 0x3c09c90: 1259, 0x2a8a770: 367, 0x2c59960: 8544}
ZERO = r"_ZN5probe4zero4ZERO17h[a-f0-9]{16}E"
PATTERNS = ["lookup", ZERO, ZERO, r"anon[.][0-9a-f]{32}[.]0[.]llvm[.]\d+",
            r"[.]text[.]_ZN5probe7account17h[a-f0-9]{16}E",
            r"[.]text[.]_ZN5probe6finish17h[a-f0-9]{16}E"]
LITERALS = {0x60e8f0: bytes(20), 0x60e904: b"deployment disabled",
            0x928d27: bytes(20), 0x92a50a: b"deployment disabled",
            0x44e31f: b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"}
DATA = {0x64aa698: struct.pack("<5Q", 0, 8, 8, 0, 0), 0x64aa6c0: struct.pack("<QQII", 0, 76, 219, 20)}
SLOTS = {0x64e6a28: 0x3c09c90, 0x64e71a8: 0x64fd9b0, 0x64df9f0: 0x5c87d50,
         0x64aa6b0: 0x561fc40, 0x64aa6b8: 0x5613900, 0x64aa6c0: 0x44e31f, 0x64fd9b0: 0x3d1e770}
PATHS = {
    0x283c2d0: ("central", CALLERS, 0x2c59960),
    0x4fe9d90: ("timed", [(0x5527ea0, 2065, 0x55284f6), (0x55f99b0, 4297, 0x55fa9c5)], 0x55cfe90),
    0x4fea170: ("recording", [(0x5522e00, 2065, 0x5523456), (0x55faa80, 4297, 0x55fba95)], 0x55d1ff0),
}
ANON = r"[.]data[.]rel[.]ro[.][.]Lanon[.][0-9a-f]{32}[.]"
UPPER = PATTERNS[:5] + ["EMPTY", ANON+"0", ANON+"2", r"_RNvMs0_.*4once5futexNtB5_4Once4call", "EMPTY", PATTERNS[-1]]


def check_data(elf, section, off):
    data = section.data()
    require(data == DATA[0x64aa698 if off == 745 else 0x64aa6c0], "vtable or Location")
    rela = elf.get_section_by_name(".rela" + section.name)
    symbols = elf.get_section(rela["sh_link"])
    for r, where in zip(rela.iter_relocations(), [24, 32] if off == 745 else [0], strict=True):
        require((r["r_offset"], r["r_info_type"]) == (where, 1), "data relocation")
        target = elf.get_section(symbols.get_symbol(r["r_info_sym"])["st_shndx"])
        addend = r["r_addend"]
        if where:
            require(addend == 0 and ("vtable.shim" if where == 24 else "call_once_force") in target.name, "vtable")
            # Both foundation rows cite this unlinked 93-byte Once body.
            require(digest(target.data()) == "db6e0633151f39733856fd0edad12bc1ce9595d300f191d8bc8e3c511595763b",
                    "Once body")
        else:
            require(target.data()[addend:addend+76] == LITERALS[0x44e31f], "once path")


def dependencies():
    work = ROOT / "work" / "sub-spot-harness"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j4",
                    "-p", "ad_val_ref", "--target-dir", work], cwd=HARNESS, check=True)
    deps = work / "release/deps"
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    return [f"-Ldependency={deps}", "--extern", f"tikv_jemallocator={lib}"]


def build(deps, role, control=False, tests=False):
    upper = role != "central"
    cfg = (["--cfg", "upper"] if upper else []) + (["--cfg", "recording"] if role == "recording" else [])
    size = 991 if upper else 856
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "deploy.rs").read_text(encoding="utf-8")
        if control:
            start = src.index("    let user = {")
            end = src.index("    #[cfg(upper)]", start)
            src = src[:start] + "    let user = auth(s, r, caller)?;\n" + src[end:]
        Path(folder, "deploy.rs").write_text(src, encoding="utf-8")
        cmd = ["rustc", "+1.95.0", *deps, *cfg, "deploy.rs"]
        if tests:
            Path(folder, "cases.rs").write_bytes((HERE / "cases.rs").read_bytes())
            subprocess.run([*cmd, "--test", "--edition=2021", "-O", "-o", "unit"], cwd=folder, check=True)
            subprocess.run(["./unit", "--test-threads=1"], cwd=folder, check=True)
            return
        subprocess.run([*cmd, *FLAGS], cwd=folder, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in Path(folder).glob("probe.probe.*.rcgu.o")]
    (elf, symbol), = [(o, sym) for o in objects for sym in o.get_section_by_name(".symtab").iter_symbols()
                      if re.fullmatch(r"_ZN5probe6deploy17h[a-f0-9]{16}E", sym.name)
                      and sym["st_info"]["type"] == "STT_FUNC"]
    idx = symbol["st_shndx"]
    section = elf.get_section(idx)
    rela = elf.get_section_by_name(".rela" + section.name)
    require((symbol["st_value"], symbol["st_size"], section.data_size, rela["sh_info"])
            == (0, size, size, idx), "extent")
    body = section.data()
    fields, helpers = [], {}
    offsets = [64, 200, 218, 266, 663, 670, 745, 752, 776, 783, 872] if upper else [61, 185, 203, 251, 644, 743]
    kinds = [9, 2, 2, 2, 4, 9, 2, 2, 9, 9, 4] if upper else [9, 2, 2, 2, 4, 4]
    for r, off, kind, pattern in zip(rela.iter_relocations(), offsets, kinds, UPPER if upper else PATTERNS, strict=True):
        sym = elf.get_section(rela["sh_link"]).get_symbol(r["r_info_sym"])
        name = sym.name
        if off in (745, 752):
            require(sym["st_info"]["type"] == "STT_SECTION", "data section")
            datum = elf.get_section(sym["st_shndx"])
            name = datum.name
            check_data(elf, datum, off)
        elif kind == 4:
            require(sym["st_info"]["type"] == "STT_SECTION", "helper section")
            helper = elf.get_section(sym["st_shndx"])
            name = helper.name
            helpers["account" if off in (644, 663) else "finish"] = dict(size=helper.data_size, sha256=digest(helper.data()))
        else:
            require(sym["st_shndx"] == "SHN_UNDEF", "external")
        if kind == 2 and off < 300:
            (obj, definition), = [(o, d) for o in objects for d in o.get_section_by_name(".symtab").iter_symbols()
                                  if d.name == name and isinstance(d["st_shndx"], int)]
            data = obj.get_section(definition["st_shndx"]).data()
            literal = LITERALS[0x60e904 if off in (251, 266) else 0x60e8f0]
            require(definition["st_value"] == 0 and definition["st_size"] == len(literal)
                    and data == literal, "compiler constant")
        addend = 12 if off in (203, 218) else -4
        require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, kind, addend)
                and body[off:off+4] == bytes(4) and sym["st_value"] == 0
                and re.fullmatch(pattern, name), f"RELA {off:#x} {name}")
        fields.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name))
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
            label=f"{row['role'].title()} OutcomeDeploy {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, arm 90 callers, Rust FUNC and CFI",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def check(start, built, target, frame, edges):
    body, fields, compiled, _ = built
    for edge, (_, _, site) in zip(edges, PATHS[start][1], strict=True):
        require(edge[0] == 0xe8 and destination(edge, site, 1) == start, "caller")
    cause = unwind.cause(compiled, frame)
    require(cause == "equal" and frame["lsda"] is None and frame["personality"] is None, "frame " + cause)
    dests = [destination(target, start, field["offset"]) for field in fields]
    role, _, finish = PATHS[start]
    expected = ([0x64e6a28, 0x60e8f0, 0x60e900, 0x60e904, 0x2a8a770, finish] if role == "central" else
                [0x64e6a28, 0x928d27, 0x928d37, 0x92a50a, 0x4ef4480, 0x64e71a8,
                 0x64aa698, 0x64aa6c0, 0x64df9f0, 0x64e71a8, finish])
    require(dests == expected, "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == len(target)-4*len(expected), "text")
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
    # Source roots can change Rust hash suffixes and anonymous section names.
    for row in doc["records"]:
        fields = row["relocations"]
        for field, role in zip(fields, PATTERNS if row["role"] == "central" else UPPER, strict=True):
            require(re.fullmatch(role, field["symbol"]), "symbol")
            field["symbol"] = role
    return doc


def references(start, target, fields, dests):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(target, start))
    refs = [i for i in insns if i.mnemonic == "call" or "rip" in i.op_str]
    names = ["call", "movdqu", "movd", "lea", "call"]
    if start != 0x283c2d0:
        names += ["mov", "lea", "lea", "call", "mov"]
    require([i.mnemonic for i in refs] == names + ["call"], "references")
    for insn, field, dest in zip(refs, fields, dests, strict=True):
        off = insn.address - start
        if insn.disp_size:
            # Capstone 5.0.7 reports disp_size=2 on the 66 0f 6e load.
            # Check the four encoded bytes against the signed decoded value.
            require(insn.size == insn.disp_offset + 4 and insn.bytes[-4:] == struct.pack("<i", insn.disp)
                    and field["offset"] == off + insn.disp_offset and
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
    for slot, target in SLOTS.items():
        require(image.slots[slot] == hex(target), "target pointer")
    for addr, datum in DATA.items():
        at = image._offset(".data.rel.ro", addr)
        require(image.data[at:at+len(datum)] == datum, "target data")
    at = image._offset(".data", 0x64fd9b0)
    require(image.data[at:at+72] == bytes(64)+struct.pack("<Q", 3), "lazy static")
    for addr, literal in LITERALS.items():
        at = image._offset(".rodata", addr)
        require(image.data[at:at+len(literal)] == literal, "target constant")
    helpers = {hex(a): dict(end=a+n, sha256=digest(extent(image, a, n))) for a, n in SIZES.items()}
    records = []
    blob = b""
    for start, (role, callers, _) in PATHS.items():
        built = build(deps, role)
        require(built == build(deps, role), "repeat build")
        control, rel, alt_frame, _ = build(deps, role, control=True)
        require([r["offset"] for r in rel] == [r["offset"] for r in built[1]] and alt_frame == built[2], "control shape")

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
        require(references(start, target, fields, dests) == (174 if role == "central" else 198), "instructions")
        n = controls(start, built, *inputs)
        baseline = compare(control, target, fields)
        delta = 0 if role == "central" else 15
        require(baseline["non_relocation_difference_offsets"] == [x+delta for x in [611, 612, 613, 614, 615, 617, 619]],
                "lifetime control")
        print(role, hex(start), [hex(d) for d in dests])
        print(metrics, "equal frame, rejected", n, "mutations, control", baseline["non_relocation_difference_offsets"])
        records.append(dict(role=role, start=start, end=start+len(body), source_offset=len(blob),
                            source_body_sha256=digest(body), target_hex=target.hex(),
                            target_body_sha256=digest(target), relocations=fields,
                            callers=sources, compiled_helpers=callees, destinations=dests,
                            comparison=metrics, fde=frame["fde"], cfa=frame["cfa"].hex(),
                            cie=frame["cie"].hex(), lsda=None, personality=None,
                            control_hex=control.hex(), control_comparison=baseline))
        blob += body
    require(len({row["source_body_sha256"] for row in records}) == 3, "distinct layouts")
    doc = dict(node_sha256=SHA, flags=FLAGS, lock_sha256=digest((HARNESS/"Cargo.lock").read_bytes()),
               slots={hex(a): v for a, v in SLOTS.items()}, helpers=helpers, records=records,
               constants={hex(a): literal.hex() for a, literal in LITERALS.items()})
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
        for role, _, _ in PATHS.values():
            build(deps, role, tests=True)
    else:
        main(args.write)
