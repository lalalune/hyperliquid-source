"""RE-010 #3924. EVM action product, unplaced rustc code only."""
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

WINDOW_PREFIX = "node115-evm-action-product-"
CRATE = ROOT / "src/node115-l1-block-number-precompile"
SOURCE = CRATE / "vendor/ruint-1.21.1/src/algorithms/mul.rs"
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=16",
         "-Clto=thin", "--crate-type=bin", "--crate-name=cost", "--emit=obj"]
MUL = 0x15511c0
# start, extent, kind, incoming direct calls (and subsequent addition)
CASES = [
    (MUL, 1127, "overflowing_mul", [(a, i, None) for a in (0x29b07e0, 0x4f0dfb0)
                                   for i in (0x45, 0x5c)]),
    (0x29b07e0, 147, "price", [(0x2a1dd50, 0xa2e, 0x29fc880)]),
    (0x4f0dfb0, 147, "price", [(0x4fb8990, 0xa2e, 0x4fb12f0),
                              (0x4fb7b60, 0xa2e, 0x4fb12f0)]),
]
FIELDS = {
    "overflowing_mul": [(0x451, 2, 0x466fff), (0x458, 2, 0x63fde38), (0x463, 9, 0x64df6b8)],
    "price": [(0x46, 4, MUL), (0x5d, 4, MUL)],
}
check = unwind.require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def referent(elf, table, rel):
    sym = elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
    check(sym["st_value"] == 0, "nonzero symbol offset")
    if sym["st_shndx"] == "SHN_UNDEF":
        return sym.name, None
    section = elf.get_section(sym["st_shndx"])
    return section.name, section


def source_data(elf, sections):
    literal, location, _ = sections
    check(literal.data() == b"mid > len", "panic string")
    rel = elf.get_section_by_name(".rela" + location.name)
    item, = rel.iter_relocations()
    check((item["r_offset"], item["r_info_type"], item["r_addend"]) == (0, 1, 0), "path field")
    _, path = referent(elf, rel, item)
    zero, size, line, column = struct.unpack("<QQII", location.data())
    name = path.data()[:size].decode()
    check((zero, line, column) == (0, 73, 24) and name.endswith("ruint-1.21.1/src/algorithms/mul.rs"),
          "source Location")
    return dict(literal=literal.data(), filename=name, line=line, column=column)


def build(deps):
    lib, = deps.glob("libruint-*.rlib")
    out = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "-Ldependency=" + str(deps),
                        "--extern", "ruint=" + str(lib), str(HERE / "price.rs")], cwd=tmp, check=True)
        for path in Path(tmp).glob("*.o"):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sec, off, size in obj.functions():
                for name in names:
                    key = next((k for k in FIELDS if k+"17h" in name), None)
                    if key is None:
                        continue
                    section = elf.get_section(sec)
                    check(off == 0 and size == section.data_size and key not in out, "symbol extent")
                    table = elf.get_section_by_name(".rela" + section.name)
                    check(table["sh_info"] == sec, "wrong relocations")
                    fields, sections = [], []
                    for r in table.iter_relocations():
                        symbol, ref = referent(elf, table, r)
                        sections.append(ref)
                        fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                           addend=r["r_addend"], symbol=symbol))
                    if key == "overflowing_mul":
                        check(fields[-1]["symbol"].endswith("9panicking9panic_fmt"), "panic import")
                        out["data"] = source_data(elf, sections)
                    out[key] = section.name, section.data(), fields, obj.frame(sec, off)
    check(all(f["symbol"] == out["overflowing_mul"][0] for f in out["price"][2]), "multiply edge")
    return out


def target_data(image, source):
    elf = ELFFile(io.BytesIO(image.data))

    def read(addr, length):
        offsets = elf.address_offsets(addr, length)
        pos, = offsets
        return image.data[pos:pos+length]

    slots = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_offset"] in (0x63fde38, 0x64df6b8)}
    for slot, dest in ((0x63fde38, 0x442c71), (0x64df6b8, 0x1680e80)):
        r = slots[slot]
        check((r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, dest), "RELATIVE")
    check(image.frame(0x1680e80)["range"] > 0, "panic FDE")
    check(read(0x466fff, 9) == source["literal"], "linked panic message")
    zero, size, line, column = struct.unpack("<QQII", read(0x63fde38, 24))
    path = read(0x442c71, size)
    check((zero, size, line, column) == (0, 65, source["line"], source["column"])
          and path.endswith(b"/ruint/src/algorithms/mul.rs"), "linked Location")
    return dict(filename_sha256=sha(path), filename_length=size, suffix="ruint/src/algorithms/mul.rs",
                line=line, column=column, filename_va=0x442c71, panic=0x1680e80)


def compare(start, key, raw, fields, target):
    check(len(target) == len(raw) and len(fields) == len(FIELDS[key]), "extent")
    for f, (i, kind, addr) in zip(fields, FIELDS[key]):
        check((f["offset"], f["width"], f["kind"], f["addend"]) == (i, 4, kind, -4), "field")
        check(raw[i:i+4] == bytes(4) and start+i+4+struct.unpack_from("<i", target, i)[0] == addr,
              "binding")
    stats = byte_progress.compare(raw, target, fields)
    check(stats["relocation_qualified"], "outside-field mismatch")
    return stats


def evidence(image, case, build, offset):
    start, size, key, callers = case
    section, raw, fields, frame = build[key]
    want = image.frame(start)
    check(want["range"] == len(raw) == size and want["lsda"] is None, "FDE")
    cause = unwind.cause(frame, want)
    check(cause in ("equal", "padding"), "unwind")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    paths = []
    for va, site, add in callers:
        code = image.body(va, image.frame(va)["range"])
        ins = {a-va: (op, arg) for a, n, op, arg in decoder.disasm_lite(code, va)}
        check(ins[site] == ("call", hex(start)), "incoming call")
        if add:
            check(ins[0x9f5] == ("xorps", "xmm0, xmm0")
                  and ins[0x9f8] == ("movups", "xmmword ptr [rsp + 0xb8], xmm0")
                  and ins[0xa19] == ("lea", "rdi, [rsp + 0x130]")
                  and ins[0xa26] == ("lea", "rdx, [rsp + 0xb0]")
                  and ins[0xa00] == ("mov", "qword ptr [rsp + 0xc8], 0")
                  and ins[0xa11] == ("mov", "qword ptr [rsp + 0xb0], rax")
                  and ins[0xa57] == ("lea", "rdi, [rsp + 0xb0]")
                  and ins[0xa5f] == ("lea", "rsi, [rsp + 0x130]")
                  and ins[0xa67] == ("call", hex(add)), "addition path")
        paths.append(dict(start=va, site=site, add=add,
                          code_hex=(code[0x9f5:0xa74] if add else code[site:site+12]).hex()))
    target = image.body(start, size)
    stats = compare(start, key, raw, fields, target)
    for i in range(size+2):
        if i < size:
            bad = bytearray(target)
            bad[i] ^= 1
        else:
            bad = target[:-1] if i == size else target + bytes(1)
        try:
            compare(start, key, raw, fields, bad)
        except ValueError:
            continue
        raise ValueError("accepted mutation " + str(i))
    return dict(start=start, end=start+size, source_offset=offset, source_body_sha256=sha(raw),
                target_body_sha256=sha(target), target_hex=target.hex(), section=section,
                relocations=fields, bindings=FIELDS[key], paths=paths, frame_result=cause,
                compiled_frame=frame, target_frame=want, comparison=stats)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="EVM four-limb product via ruint addmul",
            component="action-dispatch", dependency="vendored-crates", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, direct calls, rustc symbol and unwind",
            source_kind="Rust 1.95.0 ruint addmul projection", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], length=end-start,
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = unwind.load_target()
    check(sha(image.data) == x86_115.SHA256, "node")
    target = ROOT / "work/RE-010-node115-evm-action-product"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked",
                    "-j", "4", "-p", "ruint", "--target-dir", str(target)], cwd=CRATE, check=True)
    deps = target / "release/deps"
    first = build(deps)
    check(first == build(deps), "repeat build")
    records = [evidence(image, c, first, 0 if c[0] == MUL else 1127) for c in CASES]
    payload = first["overflowing_mul"][1] + first["price"][1]
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS,
               source_sha256=sha((HERE/"price.rs").read_bytes()), mul_sha256=sha(SOURCE.read_bytes()),
               lock_sha256=sha((CRATE/"Cargo.lock").read_bytes()), records=records,
               source_data=first["data"], target_data=target_data(image, first["data"]))
    for name, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()),
                       ("bodies.bin", payload)]:
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    for row in records:
        start, end = row["start"], row["end"]
        print(hex(start), hex(end), row["comparison"]["raw_equal_bytes"], "raw equal,",
              end-start-4*len(row["relocations"]), "outside fields, unwind", row["frame_result"])
    print("two builds agree, 1421 bit flips and six extent changes rejected")
    print("panic message and mul.rs:73:24 verified, filename prefixes differ")


if __name__ == "__main__":
    main()
