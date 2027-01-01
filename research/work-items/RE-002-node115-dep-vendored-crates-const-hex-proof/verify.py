"""Offline RE-002 array32 boundary. Run from repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARRAY, SLICE, PARENT = 0x2a31740, 0x167a9c0, 0x26e32c0
VENDOR = Path("src/node115-db/vendor")
HEX = VENDOR / "const-hex-1.20.0"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(value, reason):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def packet(name):
    return json.loads((BASE / ("RE-002-" + name + ".json")).read_text())


def audit_archive(crate):
    pin = "dec64a10a1f3012c9950a1759c99e09444a61087441a9b1ced0039c21365f859"
    check(sha(crate.read_bytes()) == pin, "archive")
    with tarfile.open(crate) as archive:
        published = {m.name.split("/", 1)[1]: archive.extractfile(m).read()
                     for m in archive if m.isfile() and m.name.startswith(HEX.name + "/src/")}
    local = {str(f.relative_to(HEX)): f.read_bytes()
             for f in sorted((HEX / "src").rglob("*")) if f.is_file()}
    check(local == published and len(local) == 14, "published source")
    print("1.20.0 archive", pin, "all 14 src files equal")


def build(out):
    rust = ["rustc", "+1.95.0"]
    version = subprocess.check_output(rust + ["-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
          "host: x86_64-unknown-linux-gnu" in version, "compiler")
    print(version.strip(), "capstone", capstone.__version__)
    flags = rust + ["-O", "--crate-type=rlib", "--edition=2021"]
    extern = []
    for name, directory, pin in [
        ("cfg_if", Path("src/net-utils/vendor/cfg-if-1.0.5"),
         "7ae0fbe7e82786a31a1a13850f850e1b6cb7cf33550db1725e40cadfa34debf4"),
        ("cpufeatures", VENDOR / "cpufeatures-0.3.1",
         "76581a03b701fe35b274c4fd83a47f5da876231d479831e57dba81e7bbabe6cd"),
        ("const_hex", HEX,
         "4bb87702155e2aabf6f1693244a9bb9336b4cab2fa541a0dcb583a59f0801d4c"),
    ]:
        listing = "".join(f"{sha(f.read_bytes())}  {f.relative_to(directory)}\n"
                          for f in sorted((directory / "src").rglob("*.rs"), key=str))
        check(sha(listing.encode()) == pin, name)
        print(directory, pin)
        lib = out / f"lib{name}.rlib"
        extra = []
        if name == "const_hex":
            extra = extern + ["--cfg", 'feature="std"', "--cfg", 'feature="alloc"',
                              f"--emit=link={lib},obj={out}/hex.o"]
        else:
            extra = ["-o", lib]
        subprocess.run(flags + ["--crate-name", name, directory / "src/lib.rs"] + extra,
                       check=True)
        extern.extend(["--extern", f"{name}={lib}"])
    subprocess.run(flags + ["--emit=obj", "-L", out, HERE / "probe.rs",
                            "-o", out / "array.o"] + extern, check=True)
    with (out / "array.o").open("rb") as f:
        obj = ELFFile(f)
        raw = obj.get_section_by_name(".text.array32").data()
        rel = obj.get_section_by_name(".rela.text.array32")
        r, = rel.iter_relocations()
        symbol = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name
        check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (24, 9, -4)
              and "const_hex21decode_to_slice_inner" in symbol, "object relocation")
        print("GOTPCREL +24 -4", symbol)
    with (out / "hex.o").open("rb") as f:
        helper = ELFFile(f).get_section_by_name(".text." + symbol).data()
    return raw, helper


def fde(elf, start, end, record):
    def read(va, count):
        elf.stream.seek(next(elf.address_offsets(va, count)))
        return elf.stream.read(count)

    frame = elf.get_section_by_name(".eh_frame")
    check(0 <= record - frame["sh_addr"] < frame["sh_size"], "frame section")
    delta, size = struct.unpack("<iI", read(record + 8, 8))
    check(record + 8 + delta == start and size == end - start, "pcrel FDE extent")
    data = read(start, size)
    instructions = {i.address: i for i in MD.disasm(data, start)}
    check(sum(i.size for i in instructions.values()) == size, "incomplete decode")
    print(f"FDE {record:#x} [{start:#x},{end:#x})", size, sha(data))
    return data, instructions


def trace(ins, start, end):
    for va, i in ins.items():
        if start <= va < end:
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def link(raw, slot, target):
    linked = bytearray(raw)
    struct.pack_into("<i", linked, 24, slot - 4 - (ARRAY + 24))
    check(linked == target, "linked body mismatch")
    return linked


def main():
    if len(sys.argv) == 2:
        audit_archive(Path(sys.argv[1]))
        return
    check(len(sys.argv) == 1, "usage: verify.py [archive for separate source audit]")
    check(sha(NODE.read_bytes()) == SHA, "target")
    print("RE-002 #3929 #115", SHA, "python3", HERE.relative_to(Path.cwd()) / "verify.py")
    inv = packet("node115-vendor-inventory/inventory")
    prov = packet("build-provenance/provenance-115")
    row, = [x for x in inv["vendored"] if x["directory"] == "const-hex"]
    fact, = [x for x in prov["facts"] if x["key"] == "crate.z_vendor_dir"
             and x["value"]["dir"] == "const-hex"]
    path = b"z_vendor/const-hex/src/lib.rs"
    check(inv["target"]["sha256"] == prov["sha256"] == SHA and
          row["version_in_path"] is fact["value"]["version_in_path"] is None and
          row["source_files"] == ["src/lib.rs"] and
          int(fact["evidence"]["file_offset"], 16) == 0x4499e8, "inventory")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        raw, helper = build(Path(tmp))
    with NODE.open("rb") as f:
        elf = ELFFile(f)
        ro = elf.get_section_by_name(".rodata")
        check(ro.data().count(path) == 1 and
              ro.data().index(path) + ro["sh_offset"] == 0x4499e8, "path")
        print("unversioned .rodata 0x4499e8", path.decode())
        target, wrapper = fde(elf, ARRAY, 0x2a3178d, 0xd79800)
        callee, decode = fde(elf, SLICE, 0x167abfb, 0xcc27d8)
        _, caller = fde(elf, PARENT, 0x26e41b9, 0x11319d8)
        got = elf.get_section_by_name(".got")
        slot, = [a for a, kind, dest in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data())
            if kind == 8 and dest == SLICE and
            got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"]]
    prior = BASE / "RE-002-node115-const-codecs-link/linked-code.bin"
    check(prior.read_bytes()[114:114+571] == callee, "prior linked decoder")
    census = packet("node115-thinlto-wave2-census/census")
    rec, = [r for r in census["records"] if r["start"] == ARRAY]
    offset = rec["source_offset"]
    bodies = BASE / "RE-002-node115-thinlto-wave2-census/bodies.bin"
    check(bodies.read_bytes()[offset:offset+77] == raw and
          sha(raw) == rec["source_body_sha256"] and
          sha(target) == rec["target_body_sha256"], "census replay")
    linked = link(raw, slot, target)
    print("raw", raw.hex(), sha(raw), "equal", sum(a == b for a, b in zip(raw, target)))
    print(f"slot {slot:#x} linked", linked.hex(), "equal 77/77")
    try:
        link(raw, slot + 8, target)
    except ValueError as error:
        print("corrupt GOT destination +8 rejected:", error)
    else:
        raise ValueError("wrong slot accepted")
    trace(caller, 0x26e38c2, 0x26e38ea)
    check([caller[a].mnemonic for a in (0x26e38d3, 0x26e38da, 0x26e38e4)]
          == ["jne", "call", "jne"], "caller CFG")
    check([caller[a].op_str for a in (0x26e38cf, 0x26e38d3, 0x26e38d5,
                                     0x26e38da, 0x26e38df, 0x26e38e4)] ==
          ["rdx, 0x42", "0x26e3951", "edx, 0x42", hex(ARRAY),
           "byte ptr [rsp + 8], 0", "0x26e3f23"], "parent edges")
    trace(wrapper, ARRAY, ARRAY + 77)
    trace(decode, SLICE + 11, SLICE + 60)
    trace(decode, 0x167aaa0, 0x167aaab)
    print("rebuilt 1.20.0 helper", len(helper), sha(helper))
    trace({i.address: i for i in MD.disasm(helper, 0)}, 9, 56)
    check(decode[0x167a9df].op_str == "byte ptr [rsi + 1], 0x78" and
          helper[0x19:0x25] == bytes.fromhex("0fb6460183c82083f8787508"),
          "prefix distinction")


if __name__ == "__main__":
    main()
