"""RE-010 #3919. Rebuild the upper resting-side lookup and verify its call chain."""
import argparse
import io
import json
import os
from pathlib import Path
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
from bole_rate115 import load_image
from byte_progress import compare, digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x4483860
VENDOR = ROOT / "src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0"
PREFIX = "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap"
LOCATION = (PREFIX + "/src/map.rs", 762, 26)
# offset, ELF type, symbol marker, exact VA, FDE length for direct calls
PLAN = [
    (0x12, 4, "IndexMap$LT$K$C$V$C$S$GT$3get17h", 0x47171f0, 205),
    (0x54, 4, "IndexMap$LT$K$C$V$C$S$GT$4hash17h", 0x47172c0, 371),
    (0x65, 4, "IndexMapCore$LT$K$C$V$GT$12get_index_of17h", 0x3ed2d10, 244),
    (0xb0, 2, ".data.rel.ro.", 0x6493b30, None),
    (0xb9, 9, "4core9panicking18panic_bounds_check", 0x64df620, None),
]


def read_rela(elf, section):
    entries = elf.get_section_by_name(".rela" + section.name)
    require(elf.get_section(entries["sh_info"]).name == section.name, "wrong object section")
    symbols = elf.get_section(entries["sh_link"])
    for r in entries.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        require(sym["st_value"] == 0, "offset symbol")
        dest = None if sym["st_shndx"] == "SHN_UNDEF" else elf.get_section(sym["st_shndx"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], dest, sym.name


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS=f"--remap-path-prefix={VENDOR}={PREFIX}")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--quiet", "--target-dir", tmp, "--", "--emit=obj"], cwd=HERE, env=env, check=True)
        obj, = (Path(tmp) / "release/deps").glob("resting-*.o")
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
    section = elf.get_section_by_name(".text.resting")
    fields, names, helpers = [], [], []
    for pos, kind, add, dest, symbol in read_rela(elf, section):
        fields.append(dict(offset=pos, kind=kind, width=4, addend=add))
        names.append(dest.name if dest else symbol)
        if kind == 4:
            # Compare the body actually named by each relocation, not a sibling instantiation.
            offsets = [(p, k, a) for p, k, a, _, _ in read_rela(elf, dest)]
            helpers.append((dest.data(), offsets))
        elif kind == 2:
            (p, k, start, path, _), = read_rela(elf, dest)
            require((p, k) == (0, 1) and path.name.startswith(".rodata"), "Location RELA")
            ptr, n, line, col = struct.unpack("<QQII", dest.data())
            require(ptr == 0 and (path.data()[start:start+n].decode(), line, col) == LOCATION,
                    "object Location")
        else:
            require(dest is None, "unexpected local GOT reference")
    return section.data(), fields, names, helpers


def fde(image, start, length):
    require(image.exact_fde(start) == (start, start+length), "wrong FDE")
    pos = image.offset(start)
    data = image.blob[pos:pos+length]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(s for _, s, _, _ in md.disasm_lite(data, start)) == length, "partial decode")
    return data


def dest(data, base, pos):
    return base + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def check(body, fields, names, native, caller, limits, slots, location):
    for (pos, kind, marker, va, _), field, name in zip(PLAN, fields, names, strict=True):
        require(field == dict(offset=pos, kind=kind, width=4, addend=-4)
                and marker in name and body[pos:pos+4] == bytes(4), "source operand")
        require(dest(native, START, pos) == va, "wrong destination")
    require(location == LOCATION and slots == [0x447fe90, START, 0x1680cbf], "Location or GOT")
    require(caller[0x73:0x7b].hex() == "4c89e74489e9ff15" and dest(caller, 0x2ef3f00, 0x7b) == 0x64e5b20
            and caller[0x85:0x8c].hex() == "4981c4a8000000"
            and caller[0x9b:0xac].hex() == "488b5500488d7424204c89e74489e9ff15"
            and dest(caller, 0x2ef3f00, 0xac) == 0x64e8ba0
            and caller[0xed:0xf0].hex() == "4829d0", "caller context")
    require(limits[0x277:0x27f].hex() == "498dbc24a8000000" and limits[0x2a9] == 0xe8
            and dest(limits, 0x447fe90, 0x2aa) == 0x47171f0, "trade limits account lookup")
    metrics = compare(body, native, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 169,
            "body mismatch")
    return metrics


def main(save):
    image = load_image(expected=SHA)
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    (ROOT / "work").mkdir(exist_ok=True)
    first = build()
    require(first == build(), "two clean builds")
    body, fields, names, helpers = first
    print("Two clean release builds agree on the wrapper, symbols and three helper sections")
    for (_, _, _, va, length), (raw, offsets) in zip(PLAN[:3], helpers, strict=True):
        target = fde(image, va, length)
        # A shape check only. No credit for the helpers or their internal edges.
        rels = [dict(offset=p, kind=k, addend=a) for p, k, a in offsets]
        m = compare(raw, target, rels)
        require(m["relocation_qualified"], f"helper shape {va:#x}: {m}")
        print(hex(va), "dependency control", length, "bytes,", m["non_relocation_bytes"], "fixed bytes")
    rel = image.relative()
    got = image.named[".got"]
    sites = (0x64e5b20, 0x64e8ba0, 0x64df620)
    require(all(got["address"] <= s <= got["address"] + got["size"] - 8 for s in sites), "outside GOT")
    fde(image, 0x1680cbf, 61)
    slots = [rel[s] for s in sites]
    location = image.location(0x6493b30, rel)
    native = fde(image, START, 189)
    caller = fde(image, 0x2ef3f00, 333)
    limits = fde(image, 0x447fe90, 4671)
    args = [body, fields, names, native, caller, limits, slots, location]
    metrics = check(*args)
    print("0x2ef3f79 -> 0x447fe90 -> 0x47171f0 and 0x2ef3faa -> 0x4483860 -> 0x47171f0")
    print("0x4483860", metrics)
    print("Destinations", [hex(p[3]) for p in PLAN], "Location", location, "bounds", hex(slots[2]))
    for index, poses in [(3, range(189)), (2, range(5)), (4, [0x7b, 0x88, 0xac, 0xed]),
                         (5, [0x27b, 0x2aa]), (6, range(3)), (7, [1, 2])]:
        for pos in poses:
            bad = args.copy()
            changed = list(args[index])
            changed[pos] = "wrong" if index == 2 else changed[pos] ^ 1
            bad[index] = bytes(changed) if index in (3, 4, 5) else tuple(changed) if index == 7 else changed
            try:
                check(*bad)
            except ValueError:
                continue
            raise ValueError(f"accepted mutation {index} {pos}")
    print("Rejected 189 byte changes, 5 symbol substitutions, 6 caller/limit changes, 3 GOT and 2 Location changes")
    row = dict(start=START, end=START+189, source_offset=0, source_body_sha256=digest(body), target_body_sha256=digest(native),
               target_hex=native.hex(), relocations=fields, destinations=[hex(p[3]) for p in PLAN],
               symbols=names, comparison=metrics)
    data = dict(target_sha256=SHA, records=[row], got={hex(s):hex(rel[s]) for s in sites},
                location=location, caller_hex=caller[0x73:0xf0].hex())
    path, code = HERE / "bindings.json", HERE / "rebuilt.hex"
    if save:
        path.write_text(json.dumps(data, indent=2) + "\n")
        code.write_text(body.hex() + "\n")
    archived = json.loads(path.read_text())
    # Rust section hashes can depend on the checkout. Preserve both clean-build
    # comparisons above, then compare the archived roles without their hashes.
    for d in (archived, data):
        for name, spec in zip(d["records"][0].pop("symbols"), PLAN, strict=True):
            require(spec[2] in name, "archived role")
    require(json.loads(json.dumps(data)) == archived and bytes.fromhex(code.read_text()) == body, "archive replay")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
