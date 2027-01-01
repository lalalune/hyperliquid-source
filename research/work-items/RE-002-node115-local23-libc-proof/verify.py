"""RE-002 #3929. Static Linux AMD64 listener registration replay from repository root."""
import io
import json
import struct
import subprocess
import tempfile
import sys
import tarfile
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires Python assertions")

net = Path("src/net-utils")
vendor = net / "vendor"
items = Path("research/work-items")
node = Path("artifacts/node/115/hl-node").read_bytes()
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def sha(data):
    return sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.PIPE)


def decode(code, start):
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    return ins


def text(va, size):
    return node[va - 4096:va - 4096 + size]


assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(node))
inv = json.loads((items / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
facts = json.loads((items / "RE-002-build-provenance/provenance-115.json").read_bytes())["facts"]
assert inv["target"]["sha256"] == sha(node)
assert '"crate": "libc"' not in json.dumps(inv)
dirs = {f["value"]["dir"]: f for f in facts if f["key"] == "crate.z_vendor_dir"}
assert "libc" not in dirs and dirs["mio"]["value"]["version_in_path"] is None
off = int(dirs["mio"]["evidence"]["file_offset"], 16)
assert node.startswith(b"z_vendor/mio/src/event/events.rs", off)
assert b"libc.so.6\0" in node and "libc.so.6" in json.dumps(facts)
assert all(p not in node for p in (b"z_vendor/libc/", b"z_forks/libc/", b"z_forks/mio/"))
print("mio path", hex(off), "no libc vendor/fork directory")

# Decode the four indexed pcrel/sdata4 FDEs from the shared zPLR CIE.
assert node[0x103d604 + 8:0x103d604 + 24].startswith(b"\x01zPLR\0")
assert node[0x103d604 + 23] == 0x1b
reg, add = 0x5cf2580, 0x5cef190
polls = {0x2a64130: 0x2a649b4, 0x2b905a0: 0x2b90e16}
functions = {}
for start, fde in [(0x2a64130, 0x116e4d0), (0x2b905a0, 0x1186504),
                   (reg, 0x13d4450), (add, 0x13d3de8)]:
    cie, delta, size = struct.unpack_from("<Iii", node, fde + 4)
    assert fde + 4 - cie == 0x103d604 and fde + 8 + delta == start
    code = text(start, size)
    ins = functions[start] = decode(code, start)
    jumps = [i for i in ins.values() if i.group(CS_GRP_JUMP)]
    direct = [i for i in jumps if i.operands[0].type == X86_OP_IMM]
    assert all(i.operands[0].imm in ins for i in direct)
    print("FDE", hex(fde), hex(start), size, sha(code), "direct/indirect jumps",
          len(direct), len(jumps) - len(direct))

prior = items / "RE-002-node115-tokio-driver-link"
raw = (prior / "linked-code.bin").read_bytes()
assert sha(raw) == "69b7726baafb5a115baf8ab12798856ce5579d719a42fa3581880920cde1820c"
rows = json.loads((prior / "linked-comparison.json").read_bytes())["records"]
for start in (reg, add):
    row, = [r for r in rows if r["start"] == start]
    n, offset = row["length"], row["offset"]
    dst = text(start, n)
    assert raw[offset:offset+n] == dst
    census, pos = ("thinlto-wave3", 246479) if start == add else ("rust-vendor-wave6", 132925)
    src = (items / f"RE-002-node115-{census}-census/bodies.bin").read_bytes()[pos:pos+n]
    assert sha(src) == row["unlinked_sha256"] and sha(dst) == row["sha256"]
    diff = [i for i in range(n) if src[i] != dst[i]]
    fields = row["builds"][0]["fields"]
    assert set(diff) <= {p+i for p, *_ in fields for i in range(4)}
    assert n - len(diff) == row["before_raw_equal_bytes"]
    print(hex(start), "prior ET_REL", sha(src), "different offsets", *diff)

for start, pc in polls.items():
    block = [i for a, i in functions[start].items() if pc-47 <= a <= pc]
    assert [(i.mnemonic, i.op_str) for i in block[-5:]] == [
        ("mov", "rdi, rsp"), ("lea", "rsi, [rsp + 0x78]"), ("mov", "edx, 3"),
        ("mov", "rcx, rax"), ("call", hex(reg))]
    assert [i.mnemonic for i in block[:6]] == ["mov", "lea", "call", "mov", "mov", "lea"]
    assert block[0].op_str == "ebp, dword ptr [rsp + 4]"
    assert block[4].op_str == "dword ptr [rsp + 0x78], ebp"
    print("poll", hex(pc-47), text(pc-47, 52).hex(), "->", hex(reg))

bridge = [i for a, i in functions[reg].items() if a <= reg+48]
assert bridge[-1].mnemonic == "call" and bridge[-1].op_str == hex(add)
assert all(not {"rsi", "esi", "rdx", "edx"}.intersection(
    i.reg_name(r) for r in i.regs_access()[1]) for i in bridge[:-1])
assert functions[add][add+13].op_str == "r13, rdx"
assert functions[add][add+16].op_str == "r12, rsi"
assert functions[add][add+19].op_str == "r14, rdi"
print("bridge", hex(reg), text(reg, 53).hex(), "->", hex(add))

assert [(functions[add][a].mnemonic, functions[add][a].op_str) for a in
        (0x5cef1c6, 0x5cef1c9, 0x5cef1cd, 0x5cef1f2, 0x5cef204)] == [
    ("mov", "r15, rdx"), ("cmp", "rax, 1"), ("jne", "0x5cef1f2"),
    ("mov", "qword ptr [rsp], r15"), ("mov", "rax, qword ptr [rsp]")]
assert functions[add][0x5cef1c0].disp + 0x5cef1c6 == 0x64ecc70
imports = run("readelf", "-rW", "artifacts/node/115/hl-node").decode().splitlines()
assert any(s.startswith("00000000064ecc70 ") and "R_X86_64_RELATIVE" in s
           and s.endswith(" 5cf90a0") for s in imports)
print("allocate 0x5cef1c0 via 0x64ecc70 -> 0x5cf90a0 on fast path",
      text(0x5cef1c0, 0x48).hex())
for pc, name in [(0x5cef289, "epoll_ctl@GLIBC_2.3.2"), (0x5cef29e, "__errno_location@GLIBC_2.2.5")]:
    i = functions[add][pc]
    assert i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip +")
    got = pc + i.size + i.disp
    line, = [s for s in imports if s.startswith(f"{got:016x} ")]
    assert "R_X86_64_GLOB_DAT" in line and line.split()[4] == name
    print(hex(pc), "GLOB_DAT", hex(got), name)

libc = vendor / "libc-0.2.191"
files = sorted(f for f in sorted(libc.rglob("*")) if f.is_file())
tree = sha(b"".join(str(f.relative_to(libc)).encode()+b"\0"+sha256(f.read_bytes()).digest()
                    for f in files))
assert tree == "0f2e651c4767cd795ff32c62bce8ce3c6b2c2395df82ae43c441309859c4a067"
assert sha((net / "Cargo.lock").read_bytes()) == "2289a9a5a9f2553d40e365c5ed91397cc31392b9c1990e098729ec028ae9fd4d"
print("libc 0.2.191 files", len(files), tree)


if len(sys.argv) > 1:
    archive = Path(sys.argv[1])
    assert sha(archive.read_bytes()) == "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a"
    with tarfile.open(archive) as crate:
        assert sorted(m.name for m in crate if m.isfile()) == sorted(
            str(f.relative_to(vendor)) for f in files)
        for f in files:
            assert f.read_bytes() == crate.extractfile(str(f.relative_to(vendor))).read()
    print("archive", sha(archive.read_bytes()), "all files equal", file=sys.stderr)


def build(out):
    cargo = ["cargo", "+1.95.0", "build", "--manifest-path", net / "Cargo.toml",
             "--locked", "--offline", "--release", "-j2", "--features", "async-tcp",
             "--target-dir", out, "--quiet"]
    try:
        run(*cargo)
    except subprocess.CalledProcessError as error:
        sys.stderr.buffer.write(error.stderr)
        raise
    release = out / "release"
    libs = release / "deps"
    args = []
    for name in ("libc", "mio", "tokio"):
        path, = sorted(libs.glob(f"lib{name}-*.rlib"))
        fp, = sorted((release / ".fingerprint").glob(f"{name}-*/lib-{name}.json"))
        features = json.loads(json.loads(fp.read_bytes())["features"])
        if name == "mio":
            assert features == ["net", "os-ext", "os-poll"]
        if name == "libc":
            assert features == ["default", "std"]
        print(name, *features)
        args.extend(["--extern", f"{name}={path}"])
        if name == "mio":
            obj, = [s for s in run("ar", "t", path).splitlines() if s.endswith(b".o")]
            elf = ELFFile(io.BytesIO(run("ar", "p", path, obj)))
    tok = (vendor / "tokio-1.53.1/src/io/interest.rs").read_text()
    ep = (vendor / "mio-1.2.5/src/sys/unix/selector/epoll.rs").read_text()
    assert sha(tok.encode()) == "a359b014993e626ff47a797484472b2faeab4c0a6ddf1a5ea40c6fcc0d3c38a8"
    assert sha(ep.encode()) == "b952cb6d4225f442524d1a5a15bb7cecad6ad4738afaed5776e6b9d4a1203891"
    method = tok[tok.index("fn to_mio("):tok.index("pub(crate) fn mask")].strip()
    convert = ep[ep.index("fn interests_to_epoll("):ep.index("pub type Event")]
    source = Path(__file__).with_name("oracle.rs").read_text()
    source += "trait Convert { fn to_mio(self) -> mio::Interest; }\n"
    source += "impl Convert for Interest {" + method + "}\n" + convert.replace("interests: Interest", "interests: mio::Interest")
    (out / "oracle.rs").write_text(source)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Cpanic=abort",
                    "-L", f"dependency={libs}", *args, out / "oracle.rs",
                    "-o", out / "oracle"], check=True)
    rows = [tuple(map(int, line.split())) for line in run(out / "oracle").splitlines()]
    assert len(rows) == 15
    # Controlled feature contrast, no alternate dependency graph.
    cfg, = sorted((release / "build").glob("libc-*/output"))
    flags = [l for l in cfg.read_text().splitlines() if l.startswith("cargo:rustc-cfg=")]
    assert flags == ["cargo:rustc-cfg=linux_time_bits64"]
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Cpanic=abort", "-O",
            "-Ccodegen-units=1", "--crate-type=lib"]
    run(*rust, "--crate-name=libc", "--cfg", "linux_time_bits64",
        libc / "src/lib.rs", "-o", out / "liblibc.rlib")
    run(*rust, "--crate-name=mio", "--extern", f"libc={out}/liblibc.rlib",
        "--cfg", 'feature="net"', "--cfg", 'feature="os-ext"', "--cfg", 'feature="os-poll"',
        "--emit=obj", vendor / "mio-1.2.5/src/lib.rs", "-o", out / "mio.o")
    return elf, rows, ELFFile(io.BytesIO((out / "mio.o").read_bytes()))


def register_body(elf):
    syms = elf.get_section_by_name(".symtab")
    symbol, = [s for s in syms.iter_symbols() if "IoSourceState8register17h" in s.name]
    section = elf.get_section(symbol["st_shndx"])
    code = section.data()
    assert symbol["st_size"] == len(code) == 103
    print("Mio IoSourceState::register", sha(code), code.hex())
    reloc = elf.get_section_by_name(".rela" + section.name)
    fields = [(r["r_offset"], r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name,
               r["r_addend"]) for r in reloc.iter_relocations()]
    assert fields == [(67, 9, "epoll_ctl", -4), (84, 9, "__errno_location", -4)]
    print("ET_REL GOTPCREL", fields)
    return code


# Interpret only the integer and branch instructions in the two event builders.
# Concrete dummy addresses are separate from the captured image.
def event(ins, start, stop, interest, base, native):
    regs = {"rsp": 0x2000}
    memory = {0x3000: 17, 0x4000: 23}
    if native:
        regs.update(r13=interest, r12=0x3000, r14=0x3fc0, rax=base)
    else:
        regs.update(rcx=interest, rsi=0x4000, r8=17, rdx=base+128)
    aliases = {"cl": "rcx", "sil": "rsi", "al": "rax", "r8d": "r8", "r13b": "r13"}
    stores = {}

    def key(r):
        name = i.reg_name(r)
        return aliases.get(name, "r"+name[1:] if name.startswith("e") else name)

    def address(m):
        return regs[key(m.base)] + m.disp + (regs[key(m.index)] * m.scale if m.index else 0)

    def read(op):
        if op.type == X86_OP_IMM:
            return op.imm
        if op.type == X86_OP_MEM:
            return memory[address(op.mem)]
        return regs[key(op.reg)] & ((1 << (8*op.size))-1)

    def write(op, value):
        if op.type == X86_OP_MEM:
            stores[address(op.mem)] = value.to_bytes(op.size, "little")
        else:
            k = key(op.reg)
            high = regs.get(k, 0) & ~255 if op.size == 1 else 0
            regs[k] = high | (value & ((1 << (8*op.size))-1))

    pc = start
    for _ in range(70):
        if pc == stop:
            ptr = regs["rcx"]
            assert stores.keys() == {ptr, ptr+4}
            return regs["rdi"], regs["rsi"], regs["rdx"], stores[ptr]+stores[ptr+4]
        i = ins[pc]
        pc += i.size
        op = i.mnemonic
        if op in ("je", "jne", "jmp"):
            if op == "jmp" or zf == (op == "je"):
                pc = i.operands[0].imm
            continue
        a, b = i.operands
        if op == "test":
            zf = (read(a) & read(b)) == 0
        elif op == "lea":
            write(a, address(b.mem))
        elif op in ("mov", "movzx", "cmove"):
            if op != "cmove" or zf:
                write(a, read(b))
        else:
            x, y = read(a), read(b)
            write(a, {"sub": lambda: x-y, "and": lambda: x & y,
                      "or": lambda: x | y, "shr": lambda: x >> y}[op]())
    raise AssertionError("event slice did not reach call")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj, cases, contrast = build(Path(tmp))
    mio = register_body(obj)
    print("libc without feature cfgs")
    assert register_body(contrast) == mio

compiled = decode(mio, 0)
start, stop = 0x5cef208, 0x5cef289
target = text(start, stop-start)
print("add_source slice", hex(start), target.hex())
bases = (0x1000, 0x12345678ffffff80, 0xffffffffffffff00)
for bits, byte, flags in cases:
    for base in bases:
        expected = (23, 1, 17, struct.pack("<IQ", flags, base+128))
        assert event(compiled, 0, 65, byte, base, False) == expected
        assert event(functions[add], start, stop, bits, base, True) == expected
    print(f"tokio={bits:02x} mio={byte:02x} events={flags:08x}")

# Corrupt the read-half-close flag in an isolated copy of the input.
bad = bytearray(target)
field = functions[add][0x5cef254]
bad[field.address-start+field.imm_offset+1] ^= 0x20
changed = decode(bad, start)
misses = [bits for bits, _, flags in cases
          if event(changed, start, stop, bits, 0x1000, True)[3]
          != struct.pack("<IQ", flags, 0x1080)]
assert misses == [bits for bits, _, _ in cases if bits & 0x21]
print("45 packed comparisons passed; RDHUP corruption rejected for", len(misses), "masks")
