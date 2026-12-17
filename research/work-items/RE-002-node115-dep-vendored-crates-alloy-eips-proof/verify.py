"""Offline RE-002 alloy-eips comparison. Run from repository root."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).parent
vendor = Path("src/node115-db/vendor/alloy-eips-2.1.1")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
base = 0x143e6d0
slot = 0x64df860
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-eips"
sha = lambda b: hashlib.sha256(b).hexdigest()
data = target.read_bytes()
assert sha(data) == digest
print("RE-002 node115", digest)
elf = ELFFile(target.open("rb"))
text = elf.get_section_by_name(".text")
start = text["sh_addr"]
code = text.data()
rela = elf.get_section_by_name(".rela.dyn").data()
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", rela) if t == 8}


def read(a, n):
    off, = elf.address_offsets(a, n)
    return data[off:off+n]


def record(name):
    return json.loads((packet.parent / name).read_text())


inv = record("RE-002-node115-vendor-inventory/inventory.json")
prov = record("RE-002-build-provenance/provenance-115.json")
row, = [r for r in inv["vendored"] if r["directory"] == "alloy-eips"]
fact, = [r for r in prov["facts"] if r["key"] == "crate.z_vendor_dir"
         and r["value"]["dir"] == "alloy-eips"]
assert row["version_in_path"] is fact["value"]["version_in_path"] is None
assert inv["target"]["sha256"] == digest
paths = {m.start(): m[0] for m in re.finditer(prefix + rb"/src/[a-z0-9/]+\.rs", data)}
assert sorted(p[len(prefix)+1:].decode() for p in paths.values()) == row["source_files"]
assert fact["evidence"]["occurrences"] == len(paths) == data.count(b"z_vendor/alloy-eips/")
assert int(fact["evidence"]["file_offset"], 16) == min(paths)+prefix.index(b"z_vendor")
for a, path in paths.items():
    coords = []
    for loc, ptr in relative.items():
        if ptr == a:
            length, line, col = struct.unpack("<QII", read(loc+8, 16))
            assert length == len(path) and read(ptr, length) == path
            coords.append(f"{line}:{col}")
    assert coords
    print(hex(a), path[len(prefix)+1:].decode(), len(coords), *sorted(set(coords)))

# Check PC-relative sdata4 initial locations and extents in the actual .eh_frame.
sites = {
    0x2a2143a: 0x2a1fd20, 0x2a4bff1: 0x2a4bed0, 0x2a4c120: 0x2a4bed0,
    0x2a53751: 0x2a53630, 0x2a53880: 0x2a53630, 0x41fa02c: 0x41f9d50,
    0x4213204: 0x42131e0, 0x433e5c6: 0x433dc40,
}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
bodies = {}
with open("work/index/node-115-fde.tsv") as index:
    next(index)
    for line in index:
        fields = line.split()
        a = int(fields[0], 16)
        if a != base and a not in sites.values():
            continue
        fde, cie = (int(s, 16) for s in fields[4:6])
        size, back, delta, n = struct.unpack("<IIiI", read(fde, 16))
        assert size >= 12 and fde+4-back == cie and fde+8+delta == a
        assert n == int(fields[2]) and a+n == int(fields[1], 16)
        ins = list(md.disasm(read(a, n), a))
        assert sum(i.size for i in ins) == n
        bodies[a] = ins

assert relative[slot] == base
hits = {start+m.start() for m in re.finditer(rb"\xff[\x15\x25]", code)
        if start+m.end()+4+struct.unpack_from("<i", code, m.end())[0] == slot}
assert hits == set(sites)
for pc, owner in sites.items():
    body = bodies[owner]
    k, = [j for j, i in enumerate(body) if i.address == pc and i.mnemonic == "call"]
    window = body if owner == 0x42131e0 else body[max(0, k-11):k+5]
    if owner == 0x42131e0:
        assert body[1].operands[0].imm == body[-2].address
        assert body[-2].op_str == "eax, 0x5f5e100"
        assert body[k+2].op_str == "rax, 0x5f5e101"
        assert body[k+3].op_str == "ecx, 0x5f5e100"
        assert body[k+4].mnemonic == "cmovb"
    print(f"caller {owner:x} call {pc:x}", " | ".join((i.mnemonic+" "+i.op_str).rstrip() for i in window))
    if owner in (0x2a4bed0, 0x2a53630, 0x433dc40):
        assert [i.mnemonic for i in window[-14:]] == (
            "cmp jne mov mov mov mov xor push push call add cmp mov cmovae".split())
        tag = body[k-9].operands[0].mem
        assert body[k-9].operands[1].imm == 1
        assert body[k-10].op_str == body[k+3].op_str
        assert body[k-3].op_str == "r8d, r8d"
        for j, register, delta in [(-7, "rdx", 8), (-6, "rsi", 0x228), (-5, "rdi", 0x230)]:
            load = body[k+j]
            mem = load.operands[1].mem
            assert load.reg_name(load.operands[0].reg) == register
            assert (mem.base, mem.index, mem.scale, mem.disp) == (
                tag.base, tag.index, tag.scale, tag.disp+delta)
        assert body[k-8].operands[0].imm == body[k+5].address
        assert [body[k+j].operands[-1].imm for j in (-4, -2, -1, 2, 3)] == [
            8, 0, 2, 100000001, 100000000]
        assert body[k+4].mnemonic == "cmovae"

helper = vendor/"src/eip1559/helpers.rs"
assert sha(helper.read_bytes()) == "843975c0505fbe52f15d6572a4081af7f001525076e4be7a0ef305aa9849f064"
print("helper sha256", sha(helper.read_bytes()))
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp)/"fee.o"
    flags = ["--edition=2021", "--crate-type=lib", "-O", "-Coverflow-checks=yes",
             "--emit=obj", "--remap-path-prefix="+str(vendor.resolve())+"="+prefix.decode()]
    subprocess.run(rust+flags+[packet/"replay.rs", "-o", obj], check=True,
                   env=dict(os.environ, EIPS=str(vendor.resolve())))
    rebuilt = ELFFile(obj.open("rb"))
    rel, = [s for s in rebuilt.iter_sections()
            if s.name.startswith(".rela.text.") and "calc_next_block_base_fee" in s.name]
    raw = rebuilt.get_section(rel["sh_info"]).data()
    symbols = rebuilt.get_section(rel["sh_link"])
    expected = {}
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        assert r["r_addend"] == -4
        if r["r_info_type"] == 2:
            section = rebuilt.get_section(sym["st_shndx"])
            pathrel, = rebuilt.get_section_by_name(".rela"+section.name).iter_relocations()
            assert pathrel["r_offset"] == 0
            filename = rebuilt.get_section(symbols.get_symbol(pathrel["r_info_sym"])["st_shndx"])
            off = pathrel["r_addend"]
            length, = struct.unpack_from("<Q", section.data(), 8)
            value = (filename.data()[off:off+length], section.data()[8:])
        else:
            assert r["r_info_type"] == 9
            value = sym.name.split("panic_const")[-1] if "panic_const" in sym.name else sym.name
        expected[r["r_offset"]] = value

links = {
    "__udivti3": (0x64dfaf8, 0x63efec0),
    "_add_overflow": (0x64df520, 0x1681da0),
    "_sub_overflow": (0x64df848, 0x1681e40),
    "_mul_overflow": (0x64df870, 0x1681dc0),
    "_div_by_zero": (0x64df878, 0x1681d60),
}
assert len(expected) == 17 and len(raw) == sum(i.size for i in bodies[base]) == 558
mask = {off+j for off in expected for j in range(4)}
native = read(base, len(raw))
print("FDE", hex(base), sha(native), "raw equal", sum(a == b for a, b in zip(native, raw)),
      "of", len(raw), "masked", len(mask))
assert len(mask) == 68


def compare(buf, verbose=False):
    assert len(buf) == len(raw)
    assert all(buf[j] == raw[j] for j in range(len(raw)) if j not in mask), "body"
    ins = list(md.disasm(bytes(buf), base))
    starts = {i.address for i in ins}
    fields = {}
    for i in ins:
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].imm in starts
        if i.mnemonic in ("call", "lea") and "rip" in i.op_str:
            assert i.disp_size == 4 and i.disp_offset+4 == i.size
            fields[i.address-base+i.disp_offset] = i
    assert fields.keys() == expected.keys()
    for off, val in expected.items():
        i = fields[off]
        dest = i.address+i.size+i.disp
        if isinstance(val, tuple):
            assert i.mnemonic == "lea"
            path, meta = val
            assert read(relative[dest], len(path)) == path and read(dest+8, 16) == meta
            label = "location %d:%d" % struct.unpack("<II", meta[8:])
        else:
            assert i.mnemonic == "call"
            assert (dest, relative.get(dest)) == links[val], "call binding"
            label = val+" -> "+hex(relative[dest])
        if verbose:
            print(f"+{off:03x} {i.mnemonic} {dest:x} {label}")
    if verbose:
        print("instructions", len(ins), "local branches", sum(i.group(CS_GRP_JUMP) for i in ins))


compare(native, True)
for kind in ("body", "call binding"):
    corrupt = bytearray(native)
    if kind == "body":
        corrupt[0] ^= 1
    else:
        off = next(k for k, v in expected.items() if v == "_add_overflow")
        struct.pack_into("<i", corrupt, off, links["_sub_overflow"][0]-(base+off+4))
    try:
        compare(corrupt)
    except AssertionError as error:
        assert str(error) == kind
        print("rejected corrupt", kind)
    else:
        raise RuntimeError("corrupt input accepted")
