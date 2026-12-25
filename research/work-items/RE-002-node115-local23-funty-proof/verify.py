"""RE-002 #3929. Offline x86-64 object comparison only."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).parent
vendor = Path("src/node115-db/vendor")
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
reader, cold = 0x5bdf8e0, 0x5bdfa00
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(node.read_bytes()) == digest
print("node115", digest)
elf = ELFFile(node.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
windows = json.loads(Path("research/byte-windows/dep-vendored-crates-01.json").read_bytes())["windows"]


def data(a, size):
    elf.stream.seek(next(elf.address_offsets(a, size)))
    raw = elf.stream.read(size)
    assert len(raw) == size
    return raw


def differences(x, y):
    assert len(x) == len(y)
    return [i for i in range(len(x)) if x[i] != y[i]]


def body(start, fde, fields):
    w, = [w for w in windows if w["start"] == start]
    _, back, delta, size = struct.unpack("<IIiI", data(fde, 16))
    cie = fde + 4 - back
    assert cie == elf.get_section_by_name(".eh_frame")["sh_addr"]
    assert data(cie + 8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b"
    assert fde + 8 + delta == start and start + size == w["end"]
    target = data(start, size)
    src = w["source"]
    with open(src["path"], "rb") as f:
        f.seek(src["offset"])
        rebuilt = f.read(size)
    assert sha(target) == w["target_body_sha256"] and sha(rebuilt) == src["body_sha256"]
    diff = differences(target, rebuilt)
    assert diff and set(diff) <= {p+i for p in fields for i in range(4)}
    print(w["id"], "fde", hex(fde), size, "target", sha(target), "source", sha(rebuilt), "diff", diff)
    return target


caller = body(reader, 0xfd9b7c, [93, 267, 275])
helper = body(cold, 0xfd9bb4, [52])
dis = Cs(CS_ARCH_X86, CS_MODE_64)


def code(raw, va=0):
    ins = list(dis.disasm_lite(raw, va))
    assert sum(i[1] for i in ins) == len(raw)
    return [m + " " + op for _, _, m, op in ins]


def check_read(raw):
    arm = code(raw[0x5bdf98d-reader:0x5bdf9c7-reader], 0x5bdf98d)
    assert arm == [
        "mov rcx, qword ptr [rbx + 0x50]", "mov rsi, qword ptr [rbx + 0x58]",
        "mov qword ptr [rsp], rax", "mov rdx, rsi", "shr rdx, 3", "cmp rdx, rax",
        "jbe 0x5bdf9ef", "mov rdx, rcx", "and rdx, 0xfffffffffffffff8",
        "and ecx, 7", "and esi, 7", "lea rcx, [rsi + rcx*8]", "add rcx, rax",
        "mov eax, ecx", "shr eax, 6", "mov rax, qword ptr [rdx + rax*8]",
        "shr rax, cl", "jmp 0x5bdf9d3"]
    assert code(raw[0x5bdf9d3-reader:0x5bdf9d5-reader]) == ["and al, 1"]
    assert code(raw[-8:], reader + len(raw) - 8) == ["mov rdi, rsp", "call 0x5bdfa00"]
    return arm


print("read", " | ".join(check_read(caller)))
print("failure", caller[-8:].hex(), "helper", helper.hex())
slots = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
         if kind == 8 and a in (0x64df6c8, 0x64df6b8, 0x64bf1a8)}
assert slots == {0x64df6c8: 0x1689420, 0x64df6b8: 0x1680e80, 0x64bf1a8: 0x43a002}
suffix = b"bitvec/src/slice/api.rs"
length, line, col = struct.unpack("<QII", data(0x64bf1a8 + 8, 16))
assert data(slots[0x64bf1a8], length).endswith(suffix)
assert (line, col) == (2594, 4)
print("RELATIVE", " ".join(f"{a:#x}->{slots[a]:#x}" for a in sorted(slots)), suffix.decode(), line, col)


def build(out, corrupt=False):
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    assert version.startswith("rustc 1.95.0 ")
    if not corrupt:
        print(version, "x86_64-unknown-linux-gnu")
    for name, deps in [("funty", []), ("tap", []), ("radium", []), ("wyz", ["tap"]),
                       ("bitvec", ["funty", "tap", "radium", "wyz"]), ("probe", ["funty", "bitvec"])]:
        stdin = None
        edition = {"tap": 2015, "bitvec": 2021, "probe": 2021}.get(name, 2018)
        args = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--crate-name", name,
                "--crate-type", "rlib", f"--edition={edition}", "--cap-lints", "allow",
                "-Copt-level=3", "-Coverflow-checks=yes", "-L", out, "--out-dir", out]
        for dep in deps:
            args.extend(["--extern", dep])
        if name == "radium":
            for width in ("8", "16", "32", "64", "ptr"):
                args.extend(["--cfg", "radium_atomic_" + width])
        if name == "probe":
            args.extend(["--emit=obj", packet / "probe.rs"])
        else:
            path, = vendor.glob(name + "-*/src/lib.rs")
            if name == "funty":
                assert sha(path.read_bytes()) == "80ed0f32d074276978813085e7288e412f9100e9a082b0e3ae044006a8fc7fad"
            if not corrupt:
                print(path.parts[-3], sha(path.read_bytes()))
            if corrupt and name == "funty":
                original = path.read_bytes()
                marker = b"const ONE: Self = 1;"
                assert original.count(marker) == 1
                stdin = original.replace(marker, b"const ONE: Self = 2;")
                args.append("-")
            else:
                args.append(path)
        subprocess.run(args, check=True, input=stdin)


def compare(obj):
    sym = obj.get_section_by_name(".symtab")
    section = obj.get_section_by_name

    def bindings(sec):
        result = {}
        for r in section(".rela" + sec.name).iter_relocations():
            result[r["r_offset"]] = (r["r_info_type"], sym.get_symbol(r["r_info_sym"]), r["r_addend"])
        return result

    def resolve(binding, kind=2):
        typ, s, add = binding
        assert typ == kind
        return obj.get_section(s["st_shndx"]), s["st_value"] + add + (4 if kind == 2 else 0)

    def coordinate(binding):
        loc, off = resolve(binding)
        n, l, c = struct.unpack_from("<QII", loc.data(), off+8)
        path, pos = resolve(bindings(loc)[off], 1)
        assert path.data()[pos:pos+n].endswith(b"bitvec-1.1.1/src/slice/api.rs")
        return l, c

    assert sym.get_symbol_by_name("wide")[0]["st_shndx"] == sym.get_symbol_by_name("read")[0]["st_shndx"]
    shared, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "BitSliceIndex" in s.name]
    for name, pattern in [("read", "bt rax, rcx"), ("narrow", "shr rdx, 5"), ("reversed", "shl rax, cl")]:
        sec = section(".text." + name)
        (p, (kind, s, add)), = bindings(sec).items()
        assert kind == 4 and add == -4 and obj.get_section(s["st_shndx"]).name == shared.name
        assert sec.data()[p-4:p] == caller[-8:-4] and pattern in code(sec.data())
        print(name, "shared cold edge", p, "raw", sec.data().hex())
    sel = code(section(".text.selector").data())
    assert sel[:2] == ["bt rdi, rsi", "setb al"]
    assert code(section(".text.read").data())[-6:-4] == ["bt rax, rcx", "setb al"]
    print("wide aliases read | Integral selector", " ".join(sel).rstrip())
    rel = bindings(shared)
    assert {p: (t, a) for p, (t, _, a) in rel.items()} == {20:(9,-4),45:(2,-4),52:(2,-4),63:(9,-4)}
    assert "Display3fmt" in rel[20][1].name and "panic_fmt" in rel[63][1].name
    fmt, pos = resolve(rel[45])
    literal = fmt.data()[pos:pos+27]
    assert literal == data(0x434ef0, 27) == b"\x06index \xc0\x10 out of bounds: \xc0\0"
    assert coordinate(rel[52]) == (line, col)
    mut = coordinate(bindings(section(".text.mutable"))[140])
    assert mut == (2602, 23)
    print("immutable", line, col, "mutable", *mut, "literal", literal.hex())
    linked = bytearray(shared.data())
    print("probe helper", linked.hex(), "diff", differences(linked, helper))
    for p, dest in [(20,0x64df6c8), (45,0x434ef0), (52,0x64bf1a8), (63,0x64df6b8)]:
        assert linked[p:p+4] == bytes(4)
        struct.pack_into("<i", linked, p, dest-cold-p-4)
        print("bind", p, "kind", rel[p][0], hex(dest))
    assert linked == helper
    print("placed helper 67/67", sha(linked))
    return shared.data(), section(".text.read").data(), section(".text.selector").data()


with tempfile.TemporaryDirectory(dir="work") as tmp:
    build(tmp)
    with open(Path(tmp) / "probe.o", "rb") as stream:
        baseline = compare(ELFFile(stream))

with tempfile.TemporaryDirectory(dir="work") as tmp:
    build(tmp, corrupt=True)
    with open(Path(tmp) / "probe.o", "rb") as stream:
        mutant = ELFFile(stream)
        helpers = [s.data() for s in mutant.iter_sections()
                   if s.name.startswith(".text.") and "BitSliceIndex" in s.name]
        assert helpers == [baseline[0]]
        for i, name in enumerate(("read", "selector"), 1):
            changed = mutant.get_section_by_name(".text." + name).data()
            assert changed != baseline[i]
            assert "shr rax, cl | and eax, 2 | shr eax, 1" in " | ".join(code(changed))
            print("ONE=2 control", name, changed.hex(), "cold unchanged")

for va in (0x5bdf9bd, 0x5bdf9f3):
    bad = bytearray(caller)
    bad[va-reader] ^= 1
    try:
        check_read(bytes(bad))
    except AssertionError:
        print("rejected xor 1", hex(va))
    else:
        raise AssertionError("corrupt read accepted")

# For single-bit words the three selectors differ at known, disjoint positions.
for bit in range(64):
    for pos in range(64):
        word = 1 << pos
        actual = (word >> bit) & 1
        assert actual == bool(word & (1 << bit))
        assert ((word >> bit) & 2) >> 1 == (pos == bit + 1)
        assert ((word << bit) & (1 << 63) != 0) == (pos == 63 - bit)
print("one-hot pairs 4096 | Lsb0 64 hits | ONE=2 63 hits | Msb0 64 hits")
