"""Static node #115 comparison. Invoke from the checkout root with Python 3.11+."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, pack, pack_into
from subprocess import check_output, run
from tempfile import TemporaryDirectory
import tomllib

import capstone as cs
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")


def digest(b):
    return sha256(b).hexdigest()


node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node", digest(node))
elf = ELFFile(BytesIO(node))
rust = ["rustc", "+1.95.0"]
root = Path(check_output(rust + ["--print", "sysroot"], text=True).strip()) / "lib/rustlib"
lock = tomllib.loads((root / "src/rust/library/Cargo.lock").read_text())
crate, = [c for c in lock["package"] if c["name"] == "miniz_oxide"]
assert crate["version"] == "0.8.9"
assert crate["checksum"] == "1fa76a2c86f704bdb222d66965fb3d63269ce38518b83cb0575fca855ebb6316"
rlib = root / "x86_64-unknown-linux-gnu/lib/libminiz_oxide-5ad929a15a8e6727.rlib"
assert digest(rlib.read_bytes()) == "28ab545bcb16803e6c8183553194da8c9c9c5ec327f2621ce464776e6635cf47"
print(check_output(rust + ["-Vv"], text=True).strip())
print(crate, rlib.name, digest(rlib.read_bytes()))
with TemporaryDirectory(dir="work") as tmp:
    run(rust + ["-O", "-C", "lto=thin", "-C", "overflow-checks=yes", "-C", "save-temps",
                Path(__file__).resolve().with_name("probe.rs")], cwd=tmp, check=True)
    path, = Path(tmp).glob("probe.miniz_oxide-*.rcgu.o.rcgu.o")
    obj = path.read_bytes()
print("post-LTO", digest(obj))
o = ELFFile(BytesIO(obj))
sym = o.get_section_by_name(".symtab")
ro = elf.get_section_by_name(".rodata")
relro = elf.get_section_by_name(".data.rel.ro")
got = elf.get_section_by_name(".got")
dyn = elf.get_section_by_name(".dynsym")
relative = {}
imports = {}
for p, t, a in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if t == 8:
        relative[p] = a
    if t & 0xffffffff == 6 and not a:
        imports[p] = dyn.get_symbol(t >> 32).name


def unique(section, data):
    i = section.data().find(data)
    assert i >= 0 and section.data().find(data, i + 1) < 0
    return section["sh_addr"] + i


def slot(mapping, value):
    p, = [k for k, v in mapping.items() if v == value and
          got["sh_addr"] <= k < got["sh_addr"] + got["sh_size"]]
    return p


# Solve the full run of 39 Rust Locations independently of caller operands.
locations = [s for s in o.iter_sections() if s.name.startswith(".data.rel.ro.")]
assert len(locations) == 39
strings = o.get_section_by_name(".rodata.str1.1").data()
paths = {}
for s in locations:
    r, = o.get_section_by_name(".rela" + s.name).iter_relocations()
    assert r["r_offset"] == 0 and r["r_info_type"] == 1 and s.data()[:8] == bytes(8)
    assert o.get_section(sym.get_symbol(r["r_info_sym"])["st_shndx"]).name == ".rodata.str1.1"
    name = strings[r["r_addend"]:].split(b"\0")[0]
    assert s.data()[8:16] == pack("<Q", len(name))
    paths[s.name] = unique(ro, name + b"\0")


def locate(records):
    blob = b"".join(records)
    start = unique(relro, blob)
    for i, s in enumerate(locations):
        assert relative[start + i * 24] == paths[s.name]
    return start


records = [s.data() for s in locations]
base = locate(records)
address = {s.name: base + i * 24 for i, s in enumerate(locations)}
print("locations", hex(base), len(records), "path VAs", sorted(map(hex, set(paths.values()))))
# Anonymous constants in object order, with their section alignment.
pool = bytearray()
offsets = {}
for s in o.iter_sections():
    if s.name.startswith(".rodata..Lanon.") and int(s.name.split(".")[-1]) <= 17:
        pool.extend(bytes(-len(pool) % s["sh_addralign"]))
        offsets[s.name] = len(pool)
        pool.extend(s.data())
start = unique(ro, pool)
print("constant run", hex(start), len(pool))
address.update({k: start + v for k, v in offsets.items()})
address[".rodata.cst32"] = unique(ro, o.get_section_by_name(".rodata.cst32").data())

# Prior raw-equal foundation anchors from the base catalogue.
anchors = {
    "panic_fmt": (0x1680e80, 44, "28fc3434a04bb9e49d5a0164306a5c31abf6bce26425d99d27031ac1c9beb2e3"),
    "slice_index_fail": (0x16817e0, 200, "002f50151d50c9884dc671db9023071d4db87bb150a52d4b510e653c39a293ba"),
    "panic_bounds_check": (0x1680cbf, 61, "227002bf18fe9ea4b27d659dabdfb57c2955b49007936198510e40007033c84d"),
    "apply_match": (0x475a0d7, 334, "ce38f07782cc2ee48d088c6ba63277b3bd951d1b0471352daf9bd9461b479a9f"),
}


def code(p, n):
    text = elf.get_section_by_name(".text")
    i = p - text["sh_addr"]
    assert 0 <= i <= text["sh_size"] - n
    i += text["sh_offset"]
    return node[i:i+n]


for p, n, h in anchors.values():
    assert digest(code(p, n)) == h
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(BytesIO(eh.data()), eh["sh_size"], eh["sh_addr"],
                       DWARFStructs(True, 32, 8), for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
windows = [("copy_within", 0x4758831, 0xefe824), ("5index5range", 0x475888b, 0xefe850),
           ("decompress_fast", 0x475a225, 0xefe8d8)]
plans = []
for key, va, fde in windows:
    sec, = [s for s in o.iter_sections() if s.name.startswith(".text.") and key in s.name]
    frame = frames._parse_entry_at(fde - eh["sh_addr"])
    assert frame["initial_location"] == va and frame["address_range"] == len(sec.data())
    body = bytearray(sec.data())
    fields = {}
    for r in o.get_section_by_name(".rela" + sec.name).iter_relocations():
        x = sym.get_symbol(r["r_info_sym"])
        t, off = r["r_info_type"], r["r_offset"]
        assert r["r_addend"] == -4 and body[off:off+4] == bytes(4)
        if t == 2:
            dest = address[o.get_section(x["st_shndx"]).name] + x["st_value"]
        elif t == 4:
            assert "11apply_match" in o.get_section(x["st_shndx"]).name
            dest = anchors["apply_match"][0]
        else:
            assert t == 9
            if x.name == "memmove":
                dest = slot(imports, x.name)
            elif "5index5range" in x.name:
                assert ".text." + x.name == next(s.name for s in o.iter_sections()
                                                if s.name.startswith(".text.") and "5index5range" in s.name)
                dest = slot(relative, windows[1][1])
            else:
                target, = [p for name, (p, _, _) in anchors.items() if x.name.endswith(name)]
                dest = slot(relative, target)
        fields[off] = dest
        pack_into("<i", body, off, dest - (va + off + 4))
    plans.append((key, va, body, fields))


def compare(expected, actual):
    assert expected == actual, [i for i, (a, b) in enumerate(zip(expected, actual)) if a != b][:20]


for key, va, body, fields in plans:
    actual = code(va, len(body))
    compare(body, actual)
    ins = list(md.disasm(actual, va))
    assert sum(i.size for i in ins) == len(body)
    starts = {i.address for i in ins}
    refs = {}
    branches = 0
    for i in ins:
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                refs[i.address + i.disp_offset - va] = i.address + i.size + op.mem.disp
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in starts
            branches += 1
        if i.group(cs.CS_GRP_CALL) and i.operands[0].type == cs.CS_OP_IMM:
            refs[i.address + i.imm_offset - va] = i.operands[0].imm
    assert refs == fields
    print(key, hex(va), len(body), "exact", digest(body), "local branches", branches)
    print(" ".join(f"+{off:x}->{dest:x}" for off, dest in fields.items()))


def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise RuntimeError("corruption accepted")


bad = records.copy()
bad[-1] = bad[-1][:16] + bytes([bad[-1][16] ^ 1]) + bad[-1][17:]
reject(locate, bad)
for _, va, body, fields in plans:
    for off in fields:
        bad = bytearray(code(va, len(body)))
        bad[off] ^= 1
        reject(compare, body, bad)
print("rejected one changed Location line and", sum(len(p[3]) for p in plans), "changed rel32 operands")

# Compare against immutable earlier packet slices, even after registry upgrades.
old = [
    ("external-slots-link", 116112, [0x1c, 0x48]),
    ("constant-references", 59765, [0x1c, 0x37]),
    ("constant-references", 59848, [0x2de, 0x388]),
]
linked = bytearray()
for (_, va, body, fields), (packet, offset, missing) in zip(plans, old, strict=True):
    path = Path(__file__).parent.parent / ("RE-002-node115-thinlto-" + packet) / "linked-code.bin"
    previous = path.read_bytes()[offset:offset + len(body)]
    delta = [i for i, (a, b) in enumerate(zip(previous, body, strict=True)) if a != b]
    assert all(i in fields for i in missing)
    assert delta == [i + j for i in missing for j in range(4)]
    print(hex(va), "prior", len(body) - len(delta), "now", len(body), "export offset", len(linked))
    linked.extend(body)
print("linked", len(linked), digest(linked))
Path("work/miniz-oxide-115-linked.bin").write_bytes(linked)
