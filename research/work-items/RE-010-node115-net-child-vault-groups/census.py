"""RE-010 #3924. Rebuild the ordered asset selector of #115, group arm 13."""
import argparse
import importlib.util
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
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require

# Reuse the FDE extent, object symbol, and signed displacement checks.
HELPERS = HERE.with_name("RE-010-node115-sub-spot-processors") / "census.py"
spec = importlib.util.spec_from_file_location("spot115", HELPERS)
spot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(spot)

WINDOW_PREFIX = "node115-fp-ad-net-child-groups-"
START, SIZE = 0x25E3C50, 981
TABLE, CALL = 0x60A1F0, 0x2BDBA8C
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=16",
         "-Clto=thin", "--crate-type=bin", "--crate-name=probe", "--emit=obj"]
OPTION = "-Cllvm-args=--phi-node-folding-threshold=0"
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
LOCATION = bytes(8) + struct.pack("<QII", len(PATH), 534, 47)
INSERT = "_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry"
DROP = "_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"
CORE = "_RNvNtCsgEmfK2I1SDS_4core"
BINDINGS = [
    (0x92, 4, INSERT, 0x26D59A0),
    (0x218, 9, "resolve", 0x64E5B38),
    (0x390, 4, DROP, 0x24722C0),
    (0x3AC, 2, "Location", 0x642FBC0),
    (0x3B2, 9, CORE + "6option13unwrap_failed", 0x64DF830),
    (0x3C1, 4, DROP, 0x24722C0),
    (0x3C9, 4, "_Unwind_Resume", 0x63F0A50),
    (0x3CF, 9, CORE + "9panicking16panic_in_cleanup", 0x64DF4C0),
]
SLOTS = {0x64E5B38: 0x46AAC00, 0x64DF830: 0x1680C10, 0x64DF4C0: 0x1680CAB, 0x642FBC0: 0x43A956}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check_location(obj, section):
    require(section.data() == LOCATION, "compiler Location")
    rel = obj.get_section_by_name(".rela" + section.name)
    row, = rel.iter_relocations()
    require((row["r_offset"], row["r_info_type"], row["r_addend"]) == (0, 1, 0), "path relocation")
    path = obj.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"])
    require(path["st_value"] == 0 and obj.get_section(path["st_shndx"]).data()[:len(PATH)] == PATH,
            "compiler path")


def build(deps, extra):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        subprocess.run(["rustc", "+1.95.0", *deps, *FLAGS, *extra, str(HERE / "groups.rs")],
                       cwd=folder, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(folder).glob("probe.probe.*.rcgu.o"))]
    obj, section = spot.definition(objects, "net_groups")
    body = section.data()
    rel = obj.get_section_by_name(".rela.text.net_groups")
    symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name("net_groups")
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_size"])
            == ("STT_FUNC", rel["sh_info"], len(body)), "Rust extent")
    fields = []
    for row, (_, kind, wanted, _) in zip(rel.iter_relocations(), BINDINGS, strict=True):
        sym = obj.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"])
        name = re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$", "", sym.name)
        off = row["r_offset"]
        if kind == 2:
            check_location(*spot.definition(objects, sym.name))
            name = "Location"
        require((row["r_info_type"], row["r_addend"], name, body[off:off+4])
                == (kind, -4, wanted, bytes(4)), f"operand {off:#x} {name}")
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=name))
    return body, fields, unwind.Object(obj.stream.getvalue()).frame(rel["sh_info"], 0)


def dependencies():
    work = ROOT / 'work' / 'sub-spot-harness'
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j4',
                    '-p', 'ad_val_ref', '--target-dir', work], cwd=spot.HARNESS, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deps = work / 'release/deps'
    lib, = sorted(deps.glob('libtikv_jemallocator-*.rlib'))
    return [f'-Ldependency={deps}', '--extern', f'tikv_jemallocator={lib}']


def operands(body, start):
    result = []
    size = 0
    for op in MD.disasm(body, start):
        size += op.size
        if op.mnemonic == "call" and op.imm_size == 4:
            kind, off = 4, op.imm_offset
        elif "rip" in op.op_str:
            kind, off = 2 if op.mnemonic == "lea" else 9, op.disp_offset
            require(op.disp_size == 4, "disp32")
        else:
            continue
        require(off + 4 == op.size, "PC relative field")
        result.append((kind, op.address - start + off))
    require(size == len(body), "decode")
    return result


def validate(body, fields, frame, target, destinations, start, original):
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"], "unexplained bytes")
    for f, va in zip(fields, destinations, strict=True):
        require(spot.destination(target, start, f["offset"]) == va, "destination")
    require(unwind.cause(frame, original) == "equal", "unwind records")


def controls(built, target, destinations, start, original):
    # Every changed byte must fail, including those at the eight linked fields.
    cases = [(spot.flip(target, i), original) for i in range(len(target))]
    for k in ("cie", "cfa", "lsda"):
        cases.append((target, {**original, k: spot.flip(original[k], 5)}))
    for data, metadata in cases:
        try:
            validate(*built, data, destinations, start, metadata)
        except ValueError:
            continue
        raise ValueError("accepted corruption")
    return len(cases)


def target_edges(image):
    elf = ELFFile(io.BytesIO(image.data))
    imports = elf.get_section_by_name(".dynsym")
    at = image._offset(".plt", 0x63f0a50)
    raw = image.data[at:at+6]
    require(raw[:2] == b"\xff\x25" and spot.destination(raw, 0x63f0a50, 2) == 0x64ee178,
            "unwind PLT")
    jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_offset"] == 0x64ee178]
    require(jump["r_info_type"] == 7 and imports.get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume",
            "unwind import")
    for slot, va in SLOTS.items():
        require(image.slots[slot] == hex(va), "slot binding")
    for va, size in [(0x26D59A0, 236), (0x24722C0, 730), (0x46AAC00, 558),
                     (0x1680C10, 25), (0x1680CAB, 20)]:
        require(image.fdes[va]["end"] == va + size, "callee extent")
    at = image._offset(".data.rel.ro", 0x642FBC0)
    path = image._offset(".rodata", 0x43A956)
    require(image.data[at:at+24] == LOCATION and image.data[path:path+len(PATH)] == PATH, "node Location")
    router = spot.extent(image, 0x2BDB920, 374)
    require(spot.destination(router, 0x2BDB920, 0x17) == TABLE, "table base")
    index = image._offset(".rodata", TABLE + 4 * 13)
    arm = TABLE + struct.unpack_from("<i", image.data, index)[0]
    require(arm == 0x2BDB9FB and image.body(arm, 23) == bytes.fromhex(
        "488d4620 48817e3011270000 727d 66c7075801 48894708"), "set address, length guard and rejection")
    require(image.body(0x2BDBA86, 7) == bytes.fromhex("4889fb4889c6e8") and
            spot.destination(router, 0x2BDB920, CALL + 1 - 0x2BDB920) == START, "arm 13 call")
    print("arm 13", hex(TABLE), hex(arm), "call", hex(CALL), "to", hex(START))


def build_delta(records, bodies_sha, census_sha):
    record, = records
    require(record["comparison"]["relocation_qualified"] and record["unwind"] == "equal", "unqualified")
    rel = HERE.relative_to(ROOT).as_posix()
    code, evidence = rel + "/bodies.bin", rel + "/census.json"
    window = dict(
        id=WINDOW_PREFIX + "25e3c50", component="action-dispatch", target="node115",
        label="NetChildVaultPositions ordered group selector, arm 13 (0x25e3c50)",
        start=START, end=START+SIZE, target_body_sha256=record["target_body_sha256"],
        boundary_basis="Full #115 FDE, arm 13 call, Rust FUNC, CIE, unwind program and LSDA",
        source_kind="first-party clean-room rebuild", evidence=evidence,
        source=dict(path=code, offset=0, encoding="binary", body_sha256=bodies_sha),
        relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, evidence: census_sha})


def frame_data(frame):
    return dict(cie=frame["cie"].hex(), cfa=frame["cfa"].hex(), lsda=frame["lsda"].hex(),
                sites=frame["sites"], personality=frame["personality"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = unwind.load_target()
    print("RE-010 #3924 node #115 sha256", digest(image.data))
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    target_edges(image)
    target = spot.extent(image, START, SIZE)
    original = image.frame(START)
    deps = dependencies()
    negative, built = [build(deps, flags) for flags in ([], [OPTION])]
    require(negative == build(deps, []) and built == build(deps, [OPTION]), "repeat build")
    require(len(negative[0]) == 947, "default control changed")
    print("default", len(negative[0]), "bytes versus", SIZE, "unmatched")
    body, fields, frame = built
    expected = [(kind, offset) for offset, kind, _, _ in BINDINGS]
    require(len(body) == SIZE and operands(body, 0) == operands(target, START) == expected
            and expected == [(f["kind"], f["offset"]) for f in fields], "field positions")
    want = [va for _, _, _, va in BINDINGS]
    validate(body, fields, frame, target, want, START, original)
    rejected = controls(built, target, want, START, original)
    metrics = compare(body, target, fields)
    print(OPTION, "raw", metrics["raw_equal_bytes"], "of", SIZE, "outside",
          metrics["equal_non_relocation_bytes"], "of", metrics["non_relocation_bytes"],
          "unwind equal, rejected", rejected)
    record = dict(start=START, end=START+SIZE, source_offset=0, fde=image.fdes[START]["fde"],
                  caller=CALL, destinations=want, slots=SLOTS, rejected=rejected,
                  target_body_sha256=digest(target), source_body_sha256=digest(body),
                  target_hex=target.hex(), source_hex=body.hex(), relocations=fields,
                  comparison=metrics, unwind="equal", frames=[frame_data(frame), frame_data(original)])
    inputs = [HERE / "groups.rs", HELPERS, spot.HARNESS / "Cargo.lock", ROOT / "tools/unwind_compare_115.py"]
    doc = dict(sha256=digest(image.data), flags=FLAGS + [OPTION], records=[record],
               control=dict(flags=FLAGS, body=negative[0].hex(), relocations=negative[1],
                            frame=frame_data(negative[2])),
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in inputs})
    for name, data in [("census.json", (json.dumps(doc, indent=2) + "\n").encode()), ("bodies.bin", body)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, f"{name} differs")


if __name__ == "__main__":
    main()
