# SPDX-License-Identifier: MIT
"""Predict the info route's two method bodies from disjoint placement witnesses."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
prior = Path("research/work-items/RE-002-axum-route-service")
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
file = node.open("rb")
elf = ELFFile(file)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    offset, = elf.address_offsets(va, size)
    file.seek(offset)
    data = file.read(size)
    assert len(data) == size
    return data


def frame(start, size):
    # .eh_frame with pcrel sdata4 start and four-byte range
    fde, cie, lsda = frames[start]
    length, back, delta, span = struct.unpack("<IIiI", read(fde, 16))
    assert fde + 4 - back == cie and fde + 8 + delta == start and span == size
    assert length >= 13 and read(cie + 9, 5) == b"zPLR\0"
    assert read(fde + 16, 1) == b"\x04"
    assert fde + 17 + struct.unpack("<i", read(fde + 17, 4))[0] == lsda
    print(f"fde {fde:#x} start={start:#x} size={span} lsda={lsda:#x}")
    return lsda


frames = {}
with open("work/index/node-115-fde.tsv") as index:
    for line in index:
        if line.startswith("0x"):
            cols = line.split("\t")
            if cols[6]:
                frames[int(cols[0], 16)] = tuple(int(v, 16) for v in cols[4:7])


def decode(data, va):
    ins = list(md.disasm(data, va))
    assert sum(i.size for i in ins) == len(data)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
    return {i.address: i for i in ins}


def edge(ins, site, mnemonic):
    i = ins[site]
    assert i.mnemonic == mnemonic
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


# Establish all target placements before reading either compared method.
constructor, rpc, poll = 0x2dd6b50, 0x2e4c690, 0x2e3ed10
frame(constructor, 127)
frame(rpc, 306)
frame(poll, 10179)
assert hashlib.sha256(read(poll, 10179)).hexdigest() == (
    "57400cb7fa96018895c3401962fd2162ae6eb4a36b090f190355bf53893f7403")
box = decode(read(constructor, 127), constructor)
peer = decode(read(rpc, 306), rpc)
service = edge(box, 0x2dd6b97, "lea")
outer = edge(peer, 0x2e4c749, "lea")
other = edge(peer, 0x2e4c710, "lea")
ok = edge(peer, 0x2e4c71c, "lea")
rel = {}
memcpy = []
dynsym = elf.get_section_by_name(".dynsym")
for addr, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if info == 8:
        rel[addr] = add
    elif info & 0xffffffff == 6 and dynsym.get_symbol(info >> 32).name == "memcpy":
        memcpy.append(addr)
copy, = memcpy
inner, = [a - 24 for a, dest in rel.items() if dest == poll
          and read(a - 16, 16) == struct.pack("<QQ", 1760, 8)]
assert inner != other and rel[inner] != rel[other]
assert rel[outer] == edge(peer, 0x2e4c79a, "call")
assert rel[service] == edge(box, 0x2dd6bbc, "call")
assert copy == edge(peer, 0x2e4c6ce, "call")
assert read(rel[service + 24], 3) == bytes.fromhex("31c0c3")
call, clone = rel[service + 32], rel[service + 40]
assert (call, clone) == (0x2e4c860, 0x2e33360)
for table in (service, inner, outer, other):
    print(f"table {table:#x} drop={rel[table]:#x} method={rel[table+24]:#x}",
          "size/align", *struct.unpack("<QQ", read(table+8, 16)))

helpers = {"memcpy": copy}
for tag, site, twin, dest in [
    ("_rjem_malloc", 0x2dd6b76, 0x2e4c6e1, 0x6355830),
    ("handle_alloc_error", 0x2dd6bae, 0x2e4c765, 0x141e251),
    ("panic_in_cleanup", 0x2dd6bc9, 0x2e4c78c, 0x1680cab),
    ("_Unwind_Resume", 0x2dd6bc4, 0x2e4c7b7, None),
]:
    addr = edge(box, site, "call")
    assert addr == edge(peer, twin, "call")
    if dest is not None:
        assert rel[addr] == dest
    else:
        stub = next(md.disasm(read(addr, 16), addr))
        slot = edge({addr: stub}, addr, "jmp")
        jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
                 if r["r_offset"] == slot and r["r_info_type"] == 7]
        assert dynsym.get_symbol(jump["r_info_sym"]).name == tag
    helpers[tag] = addr
    print(tag, hex(addr), hex(dest) if dest else "PLT")

build = Path("work/ci23/target")
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j2",
                "--release", "--bin", "service", "--target-dir", build,
                "--manifest-path", prior/"probe/Cargo.toml", "--config",
                "profile.release.package.route_probe.codegen-units=1",
                "--", "-Csave-temps", "-Ccodegen-units=4"], check=True)
deps = build/"release/deps"
exe, = [p for p in deps.glob("service-*") if p.samefile(build/"release/service")]
path, = deps.glob(exe.name + ".route_probe-*rcgu.o")
obj = ELFFile(path.open("rb"))
symbols = obj.get_section_by_name(".symtab")


def relocations(section):
    for r in obj.get_section_by_name(".rela" + section).iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], r["r_addend"], name


def method(tag):
    sym, = [s for s in symbols.iter_symbols() if tag in s.name and
            s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    sec = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
    return sec.name


clone_sec = method("9clone_box17")
call_sec = method("4call17")
svc_sec, = [s for _, k, _, s in relocations(clone_sec) if k == 2]
placements = {}
for sec in [svc_sec] + [s for _, k, _, s in relocations(call_sec)
                       if k == 2 and s.startswith(".data.rel.ro")]:
    raw = obj.get_section_by_name(sec).data()
    size, align = struct.unpack_from("<QQ", raw, 8)
    table = {40: service, 1760: inner, 32: outer}[size]
    assert align == 8 and raw == read(table, len(raw))
    fields = {off: name for off, kind, add, name in relocations(sec)
              if kind == 1 and add == 0}
    assert sorted(fields) == ([0, 24, 32, 40] if size == 40 else [0, 24])
    assert "drop_in_place" in fields[0]
    if size == 40:
        assert fields[32] == call_sec and fields[40] == clone_sec
    placements[sec] = table
    placements[fields[0]] = rel[table]
    print("object table", sec, raw.hex(), "drop", fields[0][:60])
assert len(placements) == 6

def route_errors(table, ins, start):
    # #115 Rust LSDA, omitted LPStart, indirect pcrel type table, ULEB call sites
    assert table[:2] == b"\xff\x9b" and table[3] == 1
    pos = 5
    end = pos + table[4]

    def number():
        nonlocal pos
        n = shift = 0
        while True:
            assert pos < end
            b = table[pos]
            pos += 1
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7

    routes = {}
    while pos < end:
        off, length, pad, action = [number() for _ in range(4)]
        assert start + off in ins
        if pad:
            assert start + pad in ins
            for site, i in ins.items():
                if i.mnemonic == "call" and off <= site-start < off+length:
                    assert site not in routes
                    routes[site] = (start + pad, action)
    return routes


def predict(sec, va, bindings, verbose=False):
    source = obj.get_section_by_name(sec).data()
    ins = decode(source, va)
    terms = {}
    for off, kind, add, name in relocations(sec):
        assert add == -4 and source[off:off+4] == bytes(4)
        i, = [i for i in ins.values() if i.address + i.size == va + off + 4]
        assert i.mnemonic == ("lea" if kind == 2 else "call")
        assert (i.imm_size if kind == 4 else i.disp_size) == 4
        if name in bindings:
            dest = bindings[name]
            assert kind == (2 if name.startswith(".data") else 4)
        elif "result6Result2Ok17" in name:
            assert kind == 2 and obj.get_section_by_name(name).data() == read(ok, 66)
            dest = ok
        else:
            tag, = [k for k in helpers if k in name]
            assert kind == (4 if tag == "_Unwind_Resume" else 9)
            dest = helpers[tag]
        word = struct.pack("<i", dest + add - (va + off))
        assert not terms.keys() & set(range(off, off+4))
        terms.update(enumerate(word, off))
        if verbose:
            print(f" +{off:03} R_X86_64_{ {2:'PC32',4:'PLT32',9:'GOTPCREL'}[kind] }",
                  name[:58], f"A={add} dest={dest:#x} expected={word.hex()}")
    return terms


def differences(source, target, terms):
    assert len(source) == len(target)
    return [n for n, b in enumerate(target) if terms.get(n, source[n]) != b]


for va, sec, size, expected in [(clone, clone_sec, 172, 6), (call, call_sec, 347, 14)]:
    lsda = frame(va, size)
    source = obj.get_section_by_name(sec).data()
    assert len(source) == size
    print(sec, source.hex())
    terms = predict(sec, va, placements, True)
    assert len(terms) == expected * 4
    target = read(va, size)
    print(f"target {va:#x}", target.hex())
    raw = differences(source, target, {})
    assert len(raw) == len(terms) and not differences(source, target, terms)
    ins = decode(target, va)
    assert len([i for i in ins.values() if i.mnemonic == "call"]) == (5 if va == clone else 11)
    print(f"raw={size-len(raw)}/{size} fields={expected} predicted={size}/{size}")
    table = obj.get_section_by_name(".gcc_except_table." + sec[6:]).data()
    assert table == read(lsda, len(table))
    routes = route_errors(table, ins, va)
    print("LSDA", table.hex())
    for site, (pad, action) in routes.items():
        print(f" {site:#x} -> {pad:#x} action={action}")
    assert routes == ({
        0x2e333e9: (0x2e333f1, 0), 0x2e333f9: (0x2e33406, 1)
    } if va == clone else {
        0x2e4c975: (0x2e4c9a2, 0), 0x2e4c987: (0x2e4c98f, 0),
        0x2e4c995: (0x2e4c99c, 1), 0x2e4c9a8: (0x2e4c9b5, 1)
    })
    # Substitute an actual sibling table AND its destructor as a coherent pair.
    if va == call:
        wrong = {s: {inner: other, rel[inner]: rel[other]}.get(a, a)
                 for s, a in placements.items()}
        failures = differences(source, target, predict(sec, va, wrong))
        assert failures == [190, 330]
        print("rejected RPC table and destructor, differing offsets", failures)
    damaged = bytearray(target)
    damaged[0] ^= 1
    assert differences(source, damaged, terms) == [0]
    damaged = bytearray(target)
    damaged[min(terms)] ^= 1
    assert differences(source, damaged, terms) == [min(terms)]
    print("rejected corrupt opcode and displacement", 0, min(terms))
