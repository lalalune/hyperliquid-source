"""Run from repository root. Only the newly compiled Rust probe executes."""
import json
import struct
import subprocess as sp
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha256(target.read_bytes()).hexdigest() == digest
print("node115", digest, "capstone", cs.__version__)
stream = target.open("rb")
elf = ELFFile(stream)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(addr, size, section=".text"):
    sec = elf.get_section_by_name(section)
    off = addr - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - size
    stream.seek(sec["sh_offset"] + off)
    return stream.read(size)


fde = 0x10d008c
length, delta, rel, size = struct.unpack("<IIiI", read(fde, 16, ".eh_frame"))
cie = fde + 4 - delta
assert length == 80 and cie == 0x103d604
assert read(cie + 8, 17, ".eh_frame").startswith(b"\x01zPLR\0")
assert read(cie + 24, 1, ".eh_frame") == b"\x1b"
start = fde + 8 + rel
assert (start, size) == (0x2021f80, 3275)
body = read(start, size)
ins = {i.address: i for i in md.disasm(body, start)}
assert sum(i.size for i in ins.values()) == size
print(f"FDE {fde:#x} {start:#x}..{start+size:#x} instructions={len(ins)}")
for i in ins.values():
    if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
        assert i.operands[0].imm in ins

prior = packet.parent / "RE-002-node115-deps-wave-content"
r, = [r for r in json.loads((prior / "census.json").read_text())["records"]
      if r["start"] == start]
off = r["source_offset"]
built = (prior / "bodies.bin").read_bytes()[off:off+size]
assert sha256(built).hexdigest() == r["source_body_sha256"]
diff = {i for i in range(size) if built[i] != body[i]}
fields = {f["offset"] + j for f in r["relocations"] for j in range(f["width"])}
assert diff <= fields and (len(diff), len(fields)) == (301, 328)
print(r["id"], "raw differences", len(diff), "inside", len(fields), "relocation bytes")

caller = 0x2b83cab
ins[caller] = next(md.disasm(read(caller, 5), caller))


def show(a, mnemonic):
    i = ins[a]
    assert i.mnemonic == mnemonic
    print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return i


def dest(a, mnemonic):
    return show(a, mnemonic).operands[0].imm


def rip(a, mnemonic):
    i = show(a, mnemonic)
    m = i.operands[-1].mem
    assert m.base == cs.x86.X86_REG_RIP
    return a + i.size + m.disp


assert dest(caller, "call") == start
assert show(0x2021fab, "cmp").operands[1].imm == 21
for a, op in [(0x2022081, "movzx"), (0x20220aa, "mov"), (0x20220da, "dec"),
              (0x20220dc, "cmp"), (0x20220e5, "mov"), (0x20220fc, "movsxd"),
              (0x2022100, "add"), (0x2022103, "jmp")]:
    show(a, op)
invalid = dest(0x20220df, "ja")
assert invalid == 0x2022532 and dest(0x2022546, "call") == 0x21df140
table = rip(0x20220f5, "lea")
cells = read(table, 60, ".rodata")
print("switch", hex(table), [hex(table + n) for n in struct.unpack("<15i", cells)])
assert all(table + n in ins for n in struct.unpack("<15i", cells))
assert show(0x2022105, "movzx").operands[1].size == 1
assert show(0x20220e5, "mov").operands[1].size == 8
assert rip(0x2022145, "call") == rip(0x202220b, "call") == 0x64e0910
assert dest(0x202214b, "jmp") == dest(0x2022211, "jmp") == 0x20222b6
for a, op, operands in [
    (0x2022128, "mov", "qword ptr [rsp + 0x38], rax"),
    (0x20221ee, "mov", "qword ptr [rsp + 0x38], rsi"),
    (0x20222bb, "mov", "al, 1"),
    (0x202233b, "xor", "eax, eax"),
    (0x202233d, "mov", "byte ptr [rsp + 8], al"),
    (0x20223a6, "cmp", "byte ptr [rsp + 8], 0"),
    (0x20223b1, "movzx", "eax, byte ptr [rsp + 9]"),
    (0x20223b6, "test", "eax, eax"),
    (0x20223ba, "cmp", "eax, 1"),
]:
    assert show(a, op).op_str == operands
assert dest(0x20222bd, "jmp") == 0x202233d
assert dest(0x2022349, "call") == 0x21d8eb0
assert dest(0x202234e, "jmp") == 0x20223a6
assert dest(0x20223ab, "jne") == 0x2022560
assert dest(0x20223b8, "je") == 0x2022430
assert dest(0x20223bd, "jne") == 0x20224a0
names = []
for guard, branch, call, decoder in [(0x2022439, "jne", 0x2022477, 0x1ff4ec0),
                                     (0x20223d0, "je", 0x2022409, 0x2120f20),
                                     (0x20224b1, "jne", 0x20224f9, 0x2009c20)]:
    duplicate = dest(guard, branch)
    n = show(duplicate, "mov").operands[1].imm
    names.append(read(rip(duplicate + ins[duplicate].size, "lea"), n, ".rodata").decode())
    assert dest(call, "call") == decoder
print("duplicate literals in decoder order", names)
arms = {}
for entry, width, tests in [(0x2022105, 8, [0x202210d, 0x2022116, 0x202211f]),
                            (0x20221d1, 64, [0x20221d1, 0x20221da, 0x20221e4])]:
    arms[entry] = {}
    for a in tests:
        cmp = show(a, "test" if a == tests[0] else "cmp")
        if width == 64:
            assert cmp.operands[0].size == 8
        value = 0 if cmp.mnemonic == "test" else cmp.operands[1].imm
        store = show(dest(a + cmp.size, "je"), "mov")
        assert store.operands[0].mem.disp == 9
        after = store.address + store.size
        assert after == 0x202233b or dest(after, "jmp") == 0x202233b
        arms[entry][value] = names[store.operands[1].imm]


def expected(data, tag, n):
    entry = table + struct.unpack_from("<i", data, 4 * (tag - 1))[0]
    if entry == invalid:
        return "type"
    return arms[entry].get(n, f"index={n}")


def excerpt(obj):
    with obj.open("rb") as f:
        e = ELFFile(f)
        count = 0
        for sec in e.iter_sections():
            if not sec.name.startswith(".rela.") or "MapKey5field" not in sec.name:
                continue
            base = e.get_section(sec["sh_info"])
            print(base.name, base.data().hex())
            for rel in sec.iter_relocations():
                count += 1
                sym = e.get_section(sec["sh_link"]).get_symbol(rel["r_info_sym"])
                assert rel["r_info_type"] == 2
                print(rel["r_offset"], "R_X86_64_PC32", e.get_section(sym["st_shndx"]).name,
                      rel["r_addend"])

        assert count > 0

Path("work").mkdir(exist_ok=True)
with TemporaryDirectory(dir="work") as temp:
    manifest = "src/node115-borrow-lend-content-assembly/Cargo.toml"
    cargo = ["cargo", "+1.95.0"]
    args = ["--offline", "--locked", "-j2", "--manifest-path", manifest, "--target-dir", temp]
    print(sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for profile in [[], ["--release"]]:
        out = sp.check_output(cargo + ["test", "-q"] + args + profile, text=True)
        print(profile or ["debug"], *[s.split(";")[0] for s in out.splitlines()
                                      if s.startswith("test result:")])
    sp.run(cargo + ["rustc", "-q", "--release", "--lib"] + args + ["--", "--emit=obj"], check=True)
    release = Path(temp) / "release"
    obj, = (release / "deps").glob("*assembly*.o")
    excerpt(obj)
    lib = "node115_borrow_lend_content_assembly"
    exe = Path(temp) / "probe"
    sp.run(["rustc", "+1.95.0", "--edition=2024", "-O", packet / "probe.rs",
            "-L", release / "deps", "--extern", f"{lib}={release}/lib{lib}.rlib",
            "-o", exe], check=True)
    rows = [line.split() for line in sp.check_output([exe], text=True).splitlines()]
    assert len(rows) == 1031
    for tag, n, result in rows:
        assert result == expected(cells, int(tag), int(n)), (tag, n, result)
    print("Rust vs static field outcomes", len(rows), "matched")
    damaged = bytearray(cells)
    damaged[4:8] = cells[:4]
    changed = [(tag, n) for tag, n, result in rows if result != expected(damaged, int(tag), int(n))]
    assert len(changed) == 257 and all(t == "2" for t, _ in changed)
    print("corrupt tag 2 redirected to tag 1 detected", len(changed), "mismatches")
