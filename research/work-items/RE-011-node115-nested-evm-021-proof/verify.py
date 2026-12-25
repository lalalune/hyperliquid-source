"""RE-011 #3918. Predict tag-10 TLS placement from the TSTORE writer."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_REG_FS, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")

child = Path("src/node115-transient-rollback-branches/physical")
binary = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(binary).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #3918 Linux AMD64 node #115", digest)
elf = ELFFile(BytesIO(binary))
text = elf.get_section_by_name(".text")
assert text["sh_addr"] - text["sh_offset"] == 4096
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}


def frame(fde, start, end):
    size, back, delta, span = unpack_from("<IIiI", binary, fde)
    cie = fde + 4 - back
    assert cie in (0xca6ed8, 0x103d604) and size >= 12
    assert unpack_from("<I", binary, cie + 4)[0] == 0
    assert (fde + 8 + delta, span) == (start, end - start)
    body = binary[start-4096:end-4096]
    decoded = list(md.disasm(body, start))
    assert sum(i.size for i in decoded) == span
    ins.update((i.address, i) for i in decoded)
    print(f"FDE {fde:x} CIE {cie:x} {start:x}..{end:x}", sha256(body).hexdigest())


frame(0xd73864, 0x2994e90, 0x2994f1e)
frame(0xd72a84, 0x2972390, 0x2972c20)
frame(0x13c8f34, 0x5be3400, 0x5be3b49)
frame(0xfd9fac, 0x5be1fd0, 0x5be222b)


def show(pc):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return i


def rip(pc, target):
    i = show(pc)
    assert i.operands[-1].mem.base == X86_REG_RIP
    assert i.address + i.size + i.disp == target


def path(pc, last, taken):
    # Follow one normal-return path. Check both successors of each branch.
    seen = set()
    while pc != last:
        assert pc not in seen
        seen.add(pc)
        i = ins[pc]
        assert not i.mnemonic.startswith("ret")
        if i.group(CS_GRP_JUMP):
            dest = i.operands[0].imm
            assert dest in ins
            if i.mnemonic == "jmp" or pc in taken:
                pc = dest
                continue
        pc += i.size
    assert taken <= seen and last in ins
    print(f"path to {last:x} instructions={len(seen)} taken", *map(hex, sorted(taken)))
    return seen


path(0x2994e90, 0x2994f0c, {0x2994eac})
rip(0x5be3417, 0x942248)
for pc in (0x5be3414, 0x5be341e, 0x5be3422, 0x5be3425):
    show(pc)
assert 0x942248 + unpack_from("<i", binary, 0x942248 + 4*10)[0] == 0x5be372b
writer = path(0x2972390, 0x2972712, {0x297244d, 0x29724ba})
undo = path(0x5be372b, 0x5be3a31, {0x5be3910})
for pc in (0x29723bf, 0x297244d, 0x29724ba, 0x29725d7, 0x297262a,
           0x5be3772, 0x5be3798, 0x5be37d4, 0x5be3851, 0x5be3910):
    assert pc in writer | undo
    show(pc)
for pc, dest in [(0x2994f0c, 0x2972390), (0x5be37c8, 0x5be1e70),
                 (0x5be3a2c, 0x5be1fd0)]:
    i = show(pc)
    assert i.mnemonic == "call" and i.operands[0].imm == dest

# Independent local-exec writer. Derive the TLS module offset before
# inspecting either displacement in the inlined local-dynamic consumer.
load, store = show(0x29725f7), show(0x297260b)
assert {load.address, store.address} <= writer
assert load.mnemonic == "xor" and store.mnemonic == "mov"
assert load.operands[0].reg == store.operands[1].reg
for op in (load.operands[1], store.operands[0]):
    assert op.size == 8 and op.mem.segment == X86_REG_FS
    assert not op.mem.base and not op.mem.index
assert load.disp == store.disp
tls, = elf.iter_segments(type="PT_TLS")
tbss = elf.get_section_by_name(".tbss")
assert tls["p_vaddr"] % tls["p_align"] == 0
extent = (tls["p_memsz"] + tls["p_align"] - 1) & -tls["p_align"]
offset = extent + load.disp
cell = tls["p_vaddr"] + offset
assert tls["p_filesz"] <= offset <= tls["p_memsz"] - 8
assert tbss["sh_type"] == "SHT_NOBITS" and tbss["sh_flags"] & 0x400
assert tbss["sh_addr"] <= cell <= tbss["sh_addr"] + tbss["sh_size"] - 8
print("PT_TLS filesz/memsz/alignment/offset/tbss-relative/tpoff",
      *map(hex, [tls["p_filesz"], tls["p_memsz"], tls["p_align"], offset,
                 cell - tbss["sh_addr"], offset - extent]))

for pc, expected in {
    0x29725ed: "movabs rax, 0x13198a2e03707344",
    0x2972600: "lea rdx, [rsp + 0x20]", 0x2972605: "mul rdx",
    0x2972608: "xor rax, rdx", 0x2972614: "movabs rdx, 0xa4093822299f31d0",
    0x297261e: "mul rdx", 0x297266d: "xor rdx, rax",
    0x2972699: "shl rax, 6", 0x297269d: "mov r12, r8",
    0x29726a0: "sub r12, rax", 0x29726f7: "neg rax",
    0x29726fa: "mov qword ptr [r8 + rax - 8], rdx",
    0x297270d: "xor rdx, qword ptr [r12 - 8]",
    0x5be37b7: "mov rbx, rsp", 0x5be3829: "mul rbx",
    0x5be388f: "xor rdx, rax", 0x5be38be: "shl rax, 6",
    0x5be38c2: "mov rsi, rcx", 0x5be38c5: "sub rsi, rax",
    0x5be3904: "neg rax", 0x5be3907: "mov qword ptr [rcx + rax - 8], rdx",
    0x5be3a18: "add rsi, -0x28", 0x5be1fee: "xor rdx, qword ptr [rsi + 0x20]",
}.items():
    i = show(pc)
    assert pc in writer | undo or pc == 0x5be1fee
    assert i.mnemonic + " " + i.op_str == expected

# Check distinct empty headers, including all relocations within each.
rela = elf.get_section_by_name(".rela.dyn")
assert rela["sh_entsize"] == 24
relas = [unpack_from("<QQQ", binary, j) for j in range(
    rela["sh_offset"], rela["sh_offset"] + rela["sh_size"], 24)]
for site, base in [(0x2972630, 0x6441bc8), (0x5be3857, 0x64bf8c8)]:
    rip(site, base + 16)
    rip(site + 12, base)
    pos, = elf.address_offsets(base, 32)
    assert binary[pos:pos+32] == bytes(32)
    rows = [r for r in relas if base <= r[0] < base + 32]
    assert rows == [(base, 8, 0x450150)]
    print("RELATIVE", hex(base), "-> 0x450150", binary[0x450150:0x450160].hex())
assert binary[0x450150:0x450160] == b"\xff"*16


def member(directory, name, marker):
    archive, = directory.glob("lib" + name + "-*.rlib")
    objects = [s for s in check_output(["ar", "t", archive], text=True).splitlines()
            if s.endswith(".o")]
    members = [ELFFile(BytesIO(check_output(["ar", "p", archive, obj]))) for obj in objects]
    selected, = [m for m in members if any(marker in s.name for s in m.iter_sections())]
    return selected


def build(folder):
    check_output(["cargo", "+1.95.0", "build", "--manifest-path", child/"Cargo.toml",
                  "--release", "--locked", "--offline", "-j2", "--target-dir", folder])
    deps = Path(folder)/"release/deps"
    wrapper = member(deps, "node115_transient_rollback_physical", "rollback_transient_record")
    lib = member(deps, "foldhash", "gen_per_hasher_seed")
    sym = lib.get_section_by_name(".symtab")
    fn, = [s for s in sym.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
           and "gen_per_hasher_seed" in s.name]
    calls, = [s for s in wrapper.iter_sections()
              if s.name.startswith(".rela.text.") and "rollback_transient_record" in s.name]
    edge, = [r for r in calls.iter_relocations() if r["r_offset"] == 0xad]
    assert (edge["r_info_type"], edge["r_addend"]) == (9, -4)
    assert wrapper.get_section(calls["sh_link"]).get_symbol(edge["r_info_sym"]).name == fn.name
    section = lib.get_section(fn["st_shndx"])
    raw = section.data()
    assert len(raw) == fn["st_size"] == 67
    reloc = lib.get_section_by_name(".rela" + section.name)
    rows = list(reloc.iter_relocations())
    assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rows] == [
        (4, 20, -4), (9, 4, -4), (29, 21, 0), (45, 21, 0)]
    assert sym.get_symbol(rows[1]["r_info_sym"]).name == "__tls_get_addr"
    idx, = {rows[j]["r_info_sym"] for j in (0, 2, 3)}
    var = sym.get_symbol(idx)
    storage = lib.get_section(var["st_shndx"])
    assert "PER_HASHER_NONDETERMINISM" in var.name
    assert var["st_info"]["type"] == "STT_TLS" and var["st_size"] == 8
    assert storage["sh_type"] == "SHT_NOBITS" and storage["sh_flags"] & 0x400
    print("wrapper +ad GOTPCREL ->", fn.name, "raw", raw.hex())
    print("TLSLD +4 DTPOFF32 +1d/+2d", storage.name[:16], var["st_size"])
    return raw


def predict(raw, module_offset):
    # AMD64 TLSLD + __tls_get_addr -> 12-byte local-exec TP load.
    assert raw[1:13] == bytes.fromhex("488d3d00000000e800000000")
    local = bytearray(raw)
    local[1:13] = bytes.fromhex("66666664488b042500000000")
    for off in (29, 45):
        assert raw[off:off+4] == bytes(4)
        local[off:off+4] = pack("<i", module_offset - extent)
    # Omit the out-of-line stack address materialization and its multiply.
    return (local[1:33], local[39:62])


def compare(raw, candidate):
    for start, expected in zip((0x5be3809, 0x5be382c), predict(raw, candidate)):
        assert start in undo and start + len(expected) in undo
        actual = binary[start-4096:start-4096+len(expected)]
        if expected != actual:
            return False
    return True


for attempt in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        raw = build(tmp)
    if attempt == 0:
        first = raw
    assert raw == first and compare(raw, offset)
    for start, part in zip((0x5be3809, 0x5be382c), predict(raw, offset)):
        print(f"{start:x} target", binary[start-4096:start-4096+len(part)].hex())
    assert not compare(raw, offset + 8)
    assert not compare(raw, offset - 8)
    for field in (29, 45):
        damaged = bytearray(raw)
        damaged[field-1] ^= 1
        assert not compare(damaged, offset)
    print("build", attempt+1, "matched 32+23 bytes", *(s.hex() for s in predict(raw, offset)))
    print("rejected adjacent cells +/-8 and separate load/store ModRM corruptions")
