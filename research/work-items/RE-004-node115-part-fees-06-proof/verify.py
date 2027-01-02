"""Offline Linux #115 fee iterator placement. Run at the repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("checks require Python without -O")

packet = Path(__file__).parent
src = Path("src/node115-fee-map-iteration")
target = Path("artifacts/node/115/hl-node")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == sha
print("RE-004 #3913 part-fees-06 node115", sha)
for path in sorted((src / "src").glob("*.rs")):
    print(path, hashlib.sha256(path.read_bytes()).hexdigest())
elf = ELFFile(target.open("rb"))
assert elf["e_machine"] == "EM_X86_64" and elf.elfclass == 64
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)


def read(section, address, size):
    s = elf.get_section_by_name(section)
    offset = address - s["sh_addr"]
    assert 0 <= offset <= s["sh_size"] - size
    elf.stream.seek(s["sh_offset"] + offset)
    data = elf.stream.read(size)
    assert len(data) == size
    return data


hdr = elf.get_section_by_name(".eh_frame_hdr")
base = hdr["sh_addr"]
table = hdr.data()
assert table[:4] == bytes.fromhex("011b033b")
count = struct.unpack_from("<I", table, 8)[0]
assert len(table) == 12 + 8 * count
frames = {base + pc: base + pos for pc, pos in struct.iter_unpack("<ii", table[12:])}


def body(addr, size):
    pos = frames[addr]
    length, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", pos, 16))
    cie = read(".eh_frame", pos + 4 - back, 32)
    assert cie[4:8] == bytes(4) and cie[8:10] == b"\x01z"
    assert pos + 8 + delta == addr and span == size and length >= 12
    data = read(".text", addr, size)
    ins = list(md.disasm(data, addr))
    assert ins[-1].address + ins[-1].size == addr + size
    print(f"FDE {pos:#x} {addr:#x}..{addr+size:#x} {size}B {len(ins)} instructions")
    return data, {i.address: i for i in ins}


def show(i):
    print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def call(code, addr):
    i = code[addr]
    assert i.mnemonic == "call" and i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM
    show(i)
    return i.operands[0].imm


_, validator = body(0x36a1c20, 5599)
scan = call(validator, 0x36a2651)
assert call(validator, 0x36a2a98) == 0x3c6d100
step = call(validator, 0x36a2ab6)
assert step == 0x4504fe0
def rip(i):
    assert i.operands[1].mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + i.disp


for a in (0x36a2a9d, 0x36a2aa5, 0x36a2abb, 0x36a2abe, 0x36a2ac4, 0x36a2aca,
          0x36a2ace, 0x36a2ad4, 0x36a2d7d, 0x36a2d83, 0x36a2d8b):
    show(validator[a])
for addr, value in ((0x36a2a9d, -0.0), (0x36a2d83, 1.0)):
    ptr = rip(validator[addr])
    assert read(".rodata", ptr, 8) == struct.pack("<d", value)
    print(f"literal {ptr:#x} {value}")
assert validator[0x36a2abe].operands[0].imm == 0x36a2d59
assert validator[0x36a2d8b].mnemonic == "ja"
assert validator[0x36a2aca].op_str == "xmm0, qword ptr [rdx]"
assert validator[0x36a2ad4].operands[0].imm == 0x36a2ab3

# Determine S before decoding the 70-byte step. Two distinct fee consumers.
peer = json.loads((packet.parent / "RE-004-fees-schedule-scan/census.json").read_text())
record, = peer["records"]
assert peer["target_sha256"] == sha and record["start"] == scan
scan_bytes, instructions = body(scan, 1173)
assert hashlib.sha256(scan_bytes).hexdigest() == record["target_body_sha256"]
rel, = record["relocations"]
assert rel["kind"] == 4 and rel["addend"] == -4 and rel["offset"] == 0x404
tree = call(instructions, scan + rel["offset"] - 1)
_, route = body(0x4479590, 1166)
assert call(route, 0x44797b5) == tree
show(route[0x44797d8])
assert route[0x44797d8].op_str == "xmm0, qword ptr [rdx]"
helper = peer["excluded_helper"]
assert tree == helper["start"] == rel["symbol_va"]
tree_bytes, tree_code = body(tree, 532)
assert hashlib.sha256(tree_bytes).hexdigest() == helper["target_body_sha256"]
for a in (tree + 0x1c1, tree + 0x1c5, tree + 0x1c9, tree + 0x1cd):
    show(tree_code[a])

# Prior helper placements are inputs, not newly inferred from this edge.
loc1, got, loc2, again = [r["symbol_va"] for r in helper["relocations"]]
assert got == again
dynamic = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8 and a in (loc1, loc2, got)}
for loc, info in zip((loc1, loc2), helper["locations"], strict=True):
    n, line, col = struct.unpack("<QII", read(".data.rel.ro", loc + 8, 16))
    assert (line, col) == (info["line"], info["column"])
    assert read(".rodata", dynamic[loc], n) == info["path"].encode()
    print(f"location {loc:#x} {info['path']} {line}:{col}")
assert dynamic[got] == 0x1680c10
print(f"GOT {got:#x} RELATIVE {dynamic[got]:#x}")


_, failure = body(dynamic[got], 25)
lea = failure[dynamic[got] + 7]
show(lea)
msg = read(".rodata", rip(lea), failure[dynamic[got] + 14].operands[1].imm)
assert msg == b"called `Option::unwrap()` on a `None` value"
print(msg.decode())


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def build(out):
    rust = ["rustc", "+1.95.0"]
    version = output(*rust, "-Vv")
    print(version)
    assert "host: x86_64-unknown-linux-gnu" in version
    print(output("ld", "--version").splitlines()[0])
    root = output(*rust, "--print", "sysroot")
    remap = f"{root}/lib/rustlib/src/rust=/rustc/{version.split('commit-hash: ')[1].splitlines()[0]}"
    subprocess.run([*rust, "--edition=2021", "-O", "-Coverflow-checks=yes",
                    "-Csymbol-mangling-version=v0", "--crate-type=lib", "-Csave-temps",
                    "--remap-path-prefix", remap, "--out-dir", out, packet / "probe.rs"], check=True)
    obj, = out.glob("*.rcgu.o")
    o = ELFFile(obj.open("rb"))
    symbols = o.get_section_by_name(".symtab")
    funcs = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    wrapper, = [s for s in funcs if "FeeIter" in s.name and s.name.endswith("4next")]
    callee, = [s for s in funcs if "5btree" in s.name and "4next" in s.name]
    assert callee.name.split("4nextC")[0] == rel["symbol"].split("4nextC")[0]

    def extract(sym, expected):
        sec = o.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
        print(sym.name, "object", sec.data().hex())
        names, actual = [], []
        for r in o.get_section_by_name(".rela" + sec.name).iter_relocations():
            s = symbols.get_symbol(r["r_info_sym"])
            name = s.name or o.get_section(s["st_shndx"]).name
            names.append(name)
            actual.append((r["r_offset"], r["r_info_type"], r["r_addend"]))
            print("RELA offset,type,addend", actual[-1], name)
        assert actual == expected
        return sec, names

    w, references = extract(wrapper, [(5, 4, -4)])
    h, (first, panic, second, other) = extract(callee, [(505, 2, -4), (511, 9, -4),
                                                       (520, 2, -4), (526, 9, -4)])
    assert references == [h.name] and panic == other and panic.endswith("unwrap_failed")
    script = out / "place.ld"
    script.write_text(f"""
{panic} = {dynamic[got]:#x};
SECTIONS {{
.tree {tree:#x} : {{ *({h.name}) }}
.step {step:#x} : {{ *({w.name}) }}
.second {loc2:#x} : {{ *({second}) }}
.first {loc1:#x} : {{ *({first}) }}
.got {got:#x} : {{ *(.got) }}
.got.plt : {{ *(.got.plt) }}
.paths : {{ *(.rodata.str1.1) }}
/DISCARD/ : {{ *(*) }}
}}
""")
    linked = out / "linked"
    command = ["ld", "--no-relax", "-T", script, "-o", linked, obj]
    subprocess.run(command, check=True)
    image = ELFFile(linked.open("rb"))
    for name, address in ((".first", loc1), (".second", loc2)):
        data = image.get_section_by_name(name).data()
        ptr, size = struct.unpack_from("<QQ", data)
        paths = image.get_section_by_name(".paths")
        off = ptr - paths["sh_addr"]
        assert paths.data()[off:off+size] == read(".rodata", dynamic[address], size)
        assert data[8:] == read(".data.rel.ro", address + 8, 16)
    assert image.get_section_by_name(".got").data() == struct.pack("<Q", dynamic[got])
    result = [(raw.data(), image.get_section_by_name(name).data())
              for raw, name in ((w, ".step"), (h, ".tree"))]
    # Corrupt only the placement input and ask ld to recompute all relocations.
    script.write_text(script.read_text().replace(f".tree {tree:#x}", f".tree {tree+16:#x}"))
    subprocess.run(command, check=True)
    wrong = ELFFile(linked.open("rb")).get_section_by_name(".step").data()
    return result, wrong


with tempfile.TemporaryDirectory(dir="work") as tmp:
    compiled, misplaced = build(Path(tmp))

step_bytes, code = body(step, 70)
for i in code.values():
    show(i)
assert code[step+3].mnemonic == "jne" and code[step+3].operands[0].imm == tree
assert code[step+24].operands[0].imm == step+51
assert code[step+49].operands[0].imm == step+63
for (raw, linked), expected in zip(compiled, (step_bytes, tree_bytes), strict=True):
    assert len(raw) == len(expected)
    diff = [i for i, (a, b) in enumerate(zip(raw, expected)) if a != b]
    print("raw unequal offsets", diff)
    print("linked", linked.hex())
    assert linked == expected
    print(f"equal {len(raw)-len(diff)}/{len(raw)} -> {len(raw)}/{len(raw)}, masks 0")
    if expected == step_bytes:
        assert diff == [5, 6, 7, 8]


def check_step(candidate):
    if candidate != step_bytes:
        raise ValueError("step differs")


check_step(compiled[0][1])
assert [i for i, (x, y) in enumerate(zip(misplaced, step_bytes, strict=True)) if x != y] == [5]
for label, candidate in (("tree placement +16", misplaced), ("truncated step", step_bytes[:-1])):
    try:
        check_step(candidate)
    except ValueError:
        print("rejected", label, candidate.hex())
    else:
        raise AssertionError(label)
