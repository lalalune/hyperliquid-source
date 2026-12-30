"""RE-010 #3924. Selection key insert, unplaced rustc code only."""
import argparse
import hashlib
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
import byte_progress
import unwind_compare_115 as unwind
import x86_115

WINDOW_PREFIX = "node115-selection-key-insert-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SOURCE = HERE.parent / "RE-010-node115-asset-key-try-fold/keys.rs"
START, TABLE = 0x51d26b0, 0x91dd6c
PROBE_SOURCE = HERE / "insert.rs"
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes"]
TYPES = ["--crate-type=rlib", "-Zshare-generics=yes", "-Ccodegen-units=16", "-Cembed-bitcode=yes"]
PROBE = ["-Csymbol-mangling-version=v0", "--crate-type=bin", "--emit=obj", "--crate-name=probe", "--cfg", "timed", "-Clto=thin",
         "-Ccodegen-units=4", "--extern", "types=libtypes.rlib"]
check = unwind.require


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fields(elf, sc):
    rel = elf.get_section_by_name(".rela" + elf.get_section(sc).name)
    check(rel["sh_info"] == sc, "relocation owner")
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                   symbol=name.split(".llvm.")[0], addend=r["r_addend"])


def build(deps, control=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    source = SOURCE.read_text(encoding="utf-8")
    first = source.index("#[derive")
    last = source.index("/// Stand-in", first)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        types = source[first:last] + "pub fn order(keys:&mut [Key]) { keys.sort() }\n"
        if control:
            types = types.replace("Explicit(bool)", "Explicit(u8)")
        (out/"types.rs").write_text(types, encoding="utf-8")
        (out/"keys.rs").write_bytes(PROBE_SOURCE.read_bytes())
        rustc = ["rustc", "+1.95.0", *FLAGS]
        subprocess.run([*rustc, *TYPES, "types.rs"], cwd=out, check=True,
                       env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
        subprocess.run([*rustc, *PROBE, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), "keys.rs"], cwd=out, check=True)
        objects = []
        definitions = {}
        for path in sorted(out.glob("probe.probe.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            objects.append((obj, elf))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym.name and sym["st_shndx"] != "SHN_UNDEF":
                    definitions.setdefault(sym.name.split(".llvm.")[0], []).append((elf, sym))
        matches = []
        for obj, elf in objects:
            for names, sc, off, n in obj.functions():
                for name in names:
                    if all(t in name for t in ("8BTreeMap", "9SetValZST", "6insert")) and "recursing" not in name:
                        matches.append((obj, elf, sc, off, n, name))
        (obj, elf, sc, off, n, name), = matches
        text = elf.get_section(sc)
        check(off == 0 and n == text.data_size, "symbol extent")
        rel = list(fields(elf, sc))
        result = dict(symbol=name, raw=text.data(), relocations=rel, frame=obj.frame(sc, off))
        if control:
            return result
        table, = [i for i, section in enumerate(elf.iter_sections()) if section.name == ".rodata." + name]
        check(elf.get_section(table).data() == bytes(20), "unplaced table")
        result["rows"] = list(fields(elf, table))

        def resolve(field):
            (owner, sym), = definitions[field["symbol"]]
            section = owner.get_section(sym["st_shndx"])
            start = sym["st_value"]
            return owner, section, start, section.data()[start:start+sym["st_size"]]

        _, _, _, message = resolve(rel[4])
        owner, section, off, location = resolve(rel[5])
        pointer, = [r for r in fields(owner, owner.get_section_index(section.name)) if r["offset"] == off]
        check(pointer["kind"] == 1 and pointer["addend"] == 0, "Location filename relocation")
        pointer["width"] = 8
        _, _, _, path = resolve(pointer)
        return dict(result, message=message, location=location, filename=path, pointer=pointer)


def word(b, i):
    return struct.unpack_from("<i", b, i)[0]


FIELDS = [
    (0x45, 2, TABLE, ".rodata."),
    (0x177, 4, 0x4c7c5f0, "16insert_recursing"),
    (0x189, 9, 0x64df480, "_rjem_malloc"),
    (0x1ff, 9, 0x64df490, "18handle_alloc_error"),
    (0x206, 2, 0x4585c0, "anon."),
    (0x20d, 2, 0x649a4b0, "anon."),
    (0x218, 9, 0x64df730, "9panicking5panic"),
]
SLOTS = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df730: 0x1680e60, 0x649a4b0: 0x4344f8}


def compare(data, build):
    check(len(data) == 540 + 20 + 32 + 24 + 91, "combined extent")
    code, table, message, loc, path = data[:540], data[540:560], data[560:592], data[592:616], data[616:]
    rel = build["relocations"]
    check(len(build["raw"]) == len(code), "text extent")
    stats = byte_progress.compare(build["raw"], code, rel)
    check(stats["relocation_qualified"], "unmatched text")
    for r, (i, kind, dest, token) in zip(rel, FIELDS, strict=True):
        check((r["offset"], r["kind"], r["addend"]) == (i, kind, -4), "field")
        check(token in r["symbol"] and START+i+4+word(code, i) == dest, "destination")
    check(rel[0]["symbol"] == ".rodata."+build["symbol"], "table base")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = {ins.address for ins in decoder.disasm(bytes(code), START)}
    for r, i in zip(build["rows"], range(0, 20, 4), strict=True):
        check((r["offset"], r["kind"], r["symbol"]) == (i, 2, ".text."+build["symbol"]), "case field")
        case = START + r["addend"] - i
        check(case in starts and TABLE+word(table, i) == case, "case address")
    check(message == build["message"] and loc == build["location"], "panic data")
    check(path+b"\0" == build["filename"] and struct.unpack_from("<QII", loc, 8) == (91, 670, 9), "Location")
    return stats


def callers(image):
    result = []
    for site in (0x52564e0, 0x5256bd0, 0x5434c30, 0x59d9710):
        extent = image.frame(site)["range"]
        code = image.body(site, extent)
        pair = site in (0x52564e0, 0x5256bd0)
        offset = 0x3c2 if pair else 0x59
        setup = bytes.fromhex("4488b4248800000048c7842480000000060000004889e7488db42480000000"
                              if pair else "4c8974242048c7442418040000004889e7488d742418")
        check(code[offset-len(setup):offset] == setup, "key payload, discriminator or arguments")
        check(code[offset] == 0xe8 and site+offset+5+word(code, offset+1) == START, "insert call")
        result.append(dict(start=site, end=site+extent, call=site+offset, word=6 if pair else 4,
                           excerpt=code[offset-len(setup):offset+5].hex()))
    return result


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="Selection key BTreeMap insert",
            component="foundation", dependency="rust-alloc", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, selector calls, rustc symbol and unwind",
            source_kind="Rust 1.95.0 alloc specialization", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], length=end-start,
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    check(sha(image.data) == x86_115.SHA256, "node")
    target = ROOT / "work/RE-010-node115-evm-handlers/target"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked",
                    "-j", "4", "-p", "ad_val_ref"], cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    deps = target / "release/deps"
    result = build(deps)
    check(result == build(deps), "repeat build")
    negative = build(deps, control=True)
    check(len(negative["raw"]) == 556, "u8 control")
    frame = image.frame(START)
    check(unwind.cause(result["frame"], frame) == "equal" and frame["lsda"] is None, "unwind")
    code = image.body(START, frame["range"])
    check(len(code) == 540 and image.frame(0x4c7c5f0)["range"] == 2356, "FDE ranges")
    for slot, dest in SLOTS.items():
        check(image.slots[slot] == hex(dest), "slot")

    def read(sec, addr, n):
        off = image._offset(sec, addr)
        image._offset(sec, addr+n-1)
        return image.data[off:off+n]

    data = (code + read(".rodata", TABLE, 20) + read(".rodata", 0x4585c0, 32)
            + read(".data.rel.ro", 0x649a4b0, 24) + read(".rodata", 0x4344f8, 91))
    stats = compare(data, result)
    for i in range(len(data)+2):
        bad = bytearray(data)
        if i < len(data):
            bad[i] ^= 1
        elif i == len(data):
            del bad[539]
        else:
            bad.insert(540, 0)
        try:
            compare(bad, result)
        except ValueError:
            continue
        raise ValueError("accepted mutation " + str(i))
    raw = result.pop("raw")
    candidates = [a for a, f in image.fdes.items() if f["end"]-a == len(raw)]
    matches = [a for a in candidates if byte_progress.compare(
        raw, image.body(a, len(raw)), result["relocations"])["relocation_qualified"]]
    check(matches == [START], "other peer")
    record = dict(start=START, end=START+len(raw), source_offset=0, source_body_sha256=sha(raw),
                  target_body_sha256=sha(code), target_hex=code.hex(), target_data_hex=data[540:].hex(),
                  bindings=FIELDS, slots=SLOTS, comparison=stats, target_frame=frame, **result)
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS, types=TYPES, probe=PROBE,
               source_sha256=sha(SOURCE.read_bytes()), lock_sha256=sha((HARNESS/"Cargo.lock").read_bytes()),
               probe_sha256=sha(PROBE_SOURCE.read_bytes()), records=[record], callers=callers(image),
               same_extent=len(candidates), matches=matches, u8_control=negative)
    for file, body in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()),
                       ("bodies.bin", raw)]:
        if args.write:
            (HERE/file).write_bytes(body)
        check((HERE/file).read_bytes() == body, file)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    print(hex(START), hex(START+540), stats["raw_equal_bytes"], "raw, 512/512 outside seven fields")
    print("Repeat equal, frame equal. One match among", len(candidates), "540-byte FDEs")
    print("Four caller bindings, five table cases, node.rs 670:9. u8 control 556 bytes")
    print("Rejected 540 text mutations, 167 data mutations and two extent errors")


if __name__ == "__main__":
    main()
