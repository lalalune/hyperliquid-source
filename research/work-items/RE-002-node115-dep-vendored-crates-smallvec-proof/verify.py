"""Offline SmallVec caller, peer, Location and CFI comparison for node 115."""
import contextlib
import csv
import hashlib
import io
import json
import struct
import subprocess
import tarfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("run without -O")

PACKET = Path(__file__).resolve().parent
WORK = Path("work/sv115")
PINS = {
    "1.13.2": "3c5e1a9a646d36c3599cd173a41282daf47c44583ad367b8e6837255952e5c67",
    "1.16.6": "3244542535d5de959d90ec55d1b5ff0fd2bb7b1310223907d5f11932847f7b59",
}
CALLERS = {59: 0x2ea5bf0, 17: 0x2ea5e90, 253: 0x2ea5f20}
PEERS = {59: 0x2ea63a0, 17: 0x2ea6560, 253: 0x2ea61d0}
SUPPORT = {"expect_failed": 0x1680bd0, "panic": 0x1680e60, "handle_alloc_error": 0x141e251}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_probe(version):
    name = "smallvec-" + version
    archive = Path("work", name + ".crate").read_bytes()
    assert digest(archive) == PINS[version]
    with tarfile.open(fileobj=io.BytesIO(archive)) as crate:
        crate.extractall(WORK, filter="data")
    rust = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
            "-O", "-C", "overflow-checks=yes"]
    features = ["union", "const_generics", "const_new", "write"]
    flags = [arg for f in features for arg in ("--cfg", f'feature="{f}"')]
    subprocess.run(rust + ["--crate-type=rlib", "--edition=2018", "--crate-name=smallvec",
                           *flags, name + "/src/lib.rs", "-o", "libsmallvec.rlib"],
                   cwd=WORK, check=True)
    subprocess.run(rust + ["--crate-type=lib", "--edition=2021", "--emit=obj",
                           "--extern", "smallvec=libsmallvec.rlib", str(PACKET / "probe.rs"),
                           "-o", name + ".o"], cwd=WORK, check=True)
    print(name, digest(archive))
    return ELFFile(io.BytesIO((WORK / (name + ".o")).read_bytes()))


def va(addr, size):
    offset = next(node.address_offsets(addr, size))
    return raw[offset:offset + size]


def frame(address):
    row = fdes[address]
    f = int(row["fde_va"], 16)
    length, back, delta, size, aug = struct.unpack("<IIiIB", va(f, 17))
    assert f + 8 + delta == address and size == int(row["size"])
    assert row["section"] == ".text" and aug == 0
    assert f + 4 - back == int(row["cie_va"], 16) == 0xca6ed8
    body = va(address, size)
    assert digest(body) == registry[address]["target_body_sha256"]
    assert registry[address]["end"] == address + size
    return body, va(f + 17, length - 13)


def decode(data, start):
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    boundaries = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in boundaries
    return ins


def relocs(section):
    for r in obj.get_section_by_name(".rela" + section.name).iter_relocations():
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        dest = obj.get_section(idx) if isinstance(idx, int) else None
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym.name, dest


def location(section):
    (off, typ, add, _, path), = relocs(section)
    assert (off, typ) == (0, 1)
    _, size, line, col = struct.unpack("<QQII", section.data())
    assert path.data()[add:add + size].endswith(b"smallvec-" + version.encode() + b"/src/lib.rs")
    return line, col


def target_location(addr):
    _, size, line, col = struct.unpack("<QQII", va(addr, 24))
    assert va(relative[addr], size).endswith(b"/z_vendor/smallvec/src/lib.rs")
    return line, col


def peer_check(n, target, section):
    assert target == PEERS[n] and "try_grow" in section.name
    if not any(i.mnemonic == "cmp" and i.operands[-1].type == cs.CS_OP_IMM
               and i.operands[-1].imm == n + 1 for i in decode(section.data(), 0)[:16]):
        raise ValueError("wrong try_grow capacity")
    body, _ = frame(target)
    ins = decode(body, target)
    assert any(i.mnemonic == "cmp" and i.operands[-1].type == cs.CS_OP_IMM
               and i.operands[-1].imm == n + 1 for i in ins[:16])
    assert any(i.mnemonic == "lea" and i.operands[-1].mem.scale == 4 for i in ins)
    locs = []
    for i in ins:
        if i.mnemonic == "lea" and i.operands[-1].mem.base == cs.x86.X86_REG_RIP:
            dest = i.address + i.size + i.disp
            if dest in relative and struct.unpack("<Q", va(dest + 8, 8))[0] == 57:
                locs.append(target_location(dest))
    compiled = [location(s) for _, _, _, _, s in relocs(section)
                if s and s.name.startswith(".data.rel.ro") and s.data_size == 24]
    assert len(locs) == 2
    print(" peer", hex(target), "sizes", len(body), section.data_size, "locations", locs, compiled)
    return locs == compiled


def cfi_check(section, cfi):
    eh = obj.get_section_by_name(".eh_frame")
    assert eh.data()[:24] == va(0xca6ed8, 24)
    (offset,) = [o for o, t, a, _, s in relocs(eh) if s.name == section.name and (t, a) == (2, 0)]
    pos = offset - 8
    length, back, _, size, aug = struct.unpack_from("<IIiIB", eh.data(), pos)
    assert back == pos + 4 and size == section.data_size and aug == 0
    assert eh.data()[pos + 17:pos + 4 + length] == cfi


def compare(section):
    source = section.data()
    n = decode(source, 0)[2].operands[1].imm - 1
    start = CALLERS[n]
    body, cfi = frame(start)
    cfi_check(section, cfi)
    ins = decode(body, start)
    fields = {i.address - start + i.size - 4: i for i in ins
              if (i.mnemonic == "call" and i.imm_size == 4)
              or (i.disp_size == 4 and i.operands[-1].mem.base == cs.x86.X86_REG_RIP)}
    diff = [p for p, (a, b) in enumerate(zip(body, source)) if a != b]
    old = linked[start]
    with open(old["path"], "rb") as stream:
        stream.seek(old["offset"])
        previous = stream.read(old["length"])
    assert digest(previous) == old["body_sha256"] and len(previous) == len(body)
    prior_diff = [p for p, (a, b) in enumerate(zip(body, previous)) if a != b]
    assert prior_diff == registry[start]["raw_difference_offsets"]
    print(n, hex(start), "size", len(body), "registered_diff", registry[start]["raw_difference_offsets"])
    print(" object", source.hex())
    print(" node  ", body.hex(), "CFI", cfi.hex())
    print(" raw_diff", diff)
    mask = set()
    results = []
    for off, typ, add, sym, sec in relocs(section):
        i = fields.pop(off)
        assert add == -4 and source[off:off+4] == bytes(4)
        mask.update(range(off, off + 4))
        dest = i.address + i.size + struct.unpack_from("<i", body, off)[0]
        print(" ", off, typ, add, sym or sec.name, "=>", hex(dest), end="" if typ == 4 else " ")
        if typ == 4:
            assert i.mnemonic == "call" and i.imm_size == 4
            print()
            results.append(peer_check(n, dest, sec))
        elif typ == 9:
            assert i.mnemonic == "call" and i.disp_size == 4
            name, = [key for key in SUPPORT if sym.endswith(key)]
            assert relative[dest] == SUPPORT[name] and name in registry[relative[dest]]["label"]
            frame(relative[dest])
            print(hex(relative[dest]))
        else:
            assert typ == 2 and i.mnemonic == "lea"
            if sec.name.startswith(".rodata"):
                assert va(dest, sec.data_size) == sec.data() == b"capacity overflow"
                print(sec.data())
            else:
                actual, rebuilt = target_location(dest), location(sec)
                results.append(actual == rebuilt)
                print(actual, rebuilt)
    assert len(body) == len(source) and not fields and len(mask) == 32
    assert set(prior_diff) <= mask and set(diff) <= mask and len(results) == 3
    assert results == [version == "1.13.2"] * 3
    return n


raw = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(raw) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest(raw), "capstone", cs.__version__, "elftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
node = ELFFile(io.BytesIO(raw))
relative = {r["r_offset"]: r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8}
wanted = set(CALLERS.values()) | set(PEERS.values()) | set(SUPPORT.values())
with open("work/index/node-115-fde.tsv") as index:
    fdes = {int(r["start_va"], 16): r for r in csv.DictReader(index, delimiter="\t")
            if int(r["start_va"], 16) in wanted}
with open("research/catalogue/byte-coverage.json") as catalogue:
    registry = {r["start"]: r for r in json.load(catalogue, object_pairs_hook=_strict_object_pairs_262_2234)["windows"]
                if r["target"] == "node115" and r["start"] in wanted}
with open("research/byte-windows/dep-vendored-crates-01.json") as rows:
    linked = {r["start"]: r["source"] for r in json.load(rows, object_pairs_hook=_strict_object_pairs_262_2234)["windows"]
              if r["start"] in CALLERS.values()}
WORK.mkdir(exist_ok=True)
for version in PINS:
    obj = compile_probe(version)
    sections = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "reserve_one_unchecked" in s.name]
    assert sorted(map(compare, sections)) == sorted(CALLERS)

    # Corrupt only the first PLT32 symbol index in a disposable ET_REL copy.
    # Keep type, addend, instructions, unwind and all path coordinates unchanged.
    names = [s.name for s in sections]
    first, other = [obj.get_section_by_name(".rela" + name) for name in names[:2]]
    assert first.get_relocation(0)["r_info_type"] == other.get_relocation(0)["r_info_type"] == 4
    obj.stream.seek(0)
    damaged = bytearray(obj.stream.read())
    struct.pack_into("<I", damaged, first["sh_offset"] + 12, other.get_relocation(0)["r_info_sym"])
    obj = ELFFile(io.BytesIO(damaged))
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            compare(obj.get_section_by_name(names[0]))
    except ValueError as error:
        assert str(error) == "wrong try_grow capacity"
        print("PASS reject cross-wired PLT32:", error)
    else:
        raise AssertionError("wrong peer accepted")
