"""RE-002 #3929. Static GlobalContext dispatch and unwind comparison."""
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

if not __debug__:
    raise SystemExit("run with assertions enabled")

PAIR = Path("research/work-items/RE-001-node115-secp-global-contexts")
OUT = Path("work/ctxproof")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
hashof = lambda b: hashlib.sha256(b).hexdigest()
image = Path("artifacts/node/115/hl-node").read_bytes()
assert hashof(image) == SHA
print("RE-002 #3929 Linux AMD64 node #115", SHA)
elf = ELFFile(io.BytesIO(image))
links = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
         if k == 8}
frames = {r["start"]: r for r in fde_extents(image)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(a, n):
    off, = elf.address_offsets(a, n)
    return image[off:off+n]


def instructions(a):
    end = frames[a]["end"]
    block = list(md.disasm(read(a, end-a), a))
    assert block[-1].address + block[-1].size == end
    return block


def rip(ins):
    mem, = [o.mem for o in ins.operands if o.type == capstone.CS_OP_MEM]
    assert mem.base == X86_REG_RIP and not mem.index
    return ins.address + ins.size + mem.disp


def shape(block, names):
    assert [i.mnemonic for i in block] == names.split()


def caller(start, fast):
    block = instructions(start)
    index = {i.address: j for j, i in enumerate(block)}
    j = index[fast]
    hot = block[j:j+6]
    shape(hot, "mov test jne mov test je")
    assert [hot[k].op_str for k in (1, 4)] == ["eax, eax", "rdi, rdi"]
    assert hot[0].op_str.startswith("eax, ") and hot[3].op_str.startswith("rdi, ")
    state, context = rip(hot[0]), rip(hot[3])
    k = index[hot[2].operands[0].imm]
    cold = block[k:k+12]
    shape(cold, "mov lea mov lea lea lea lea xor call mov test jne")
    assert cold[0].op_str.endswith(", 1") and cold[7].op_str == "esi, esi"
    assert all(cold[i].op_str.startswith(reg + ", ") for i, reg in
               [(3, "rdi"), (4, "rcx"), (5, "r8"), (6, "rdx"), (9, "rdi")])
    assert rip(cold[3]) == state and rip(cold[9]) == context
    assert cold[10].op_str == "rdi, rdi"
    assert cold[11].operands[0].imm == block[j+6].address
    assert hot[5].operands[0].imm == block[k+12].address
    vt, loc, slot = map(rip, (cold[4], cold[5], cold[8]))
    assert links[slot] == 0x5c87d50
    length, line, col = struct.unpack("<QII", read(loc+8, 16))
    assert (line, col) == (48, 18)
    path = read(links[loc], length).split(b"/z_vendor/")[1].decode()
    print(f"caller {start:#x}..{frames[start]['end']:#x} fast={fast:#x} slow={cold[0].address:#x}",
          f"join={block[j+6].address:#x} null={block[k+12].address:#x} GOT={slot:#x}",
          f"Once={state:#x} table={vt:#x} context={context:#x} loc={loc:#x} {path}:{line}:{col}")
    return state, vt, context, path


def rels(obj, sec):
    rs = obj.get_section_by_name(".rela" + sec.name)
    syms = obj.get_section(rs["sh_link"])
    return [(r["r_offset"], r["r_info_type"], r["r_addend"],
             syms.get_symbol(r["r_info_sym"])) for r in rs.iter_relocations()]


def rejects(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise ValueError("corrupt input accepted")


def diff(a, b):
    assert len(a) == len(b)
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def compare(obj, shim, row, peer, user):
    state, vt, ctx, path = user
    start, target = row["shim"], row["start"]
    assert (vt, ctx) == (row["vtable"], row["context"])
    sec = obj.get_section(shim["st_shndx"])
    raw = sec.data()
    assert shim["st_value"] == 0 and len(raw) == shim["st_size"] == 18
    (off, kind, add, closure), = rels(obj, sec)
    assert (off, kind, add) == (12, 4, -4)
    assert closure.name.startswith("_ZN3std4sync4once4Once9call_once28_")
    cs = obj.get_section(closure["st_shndx"])
    assert hashof(cs.data()) == row["source_body_sha256"]
    assert hashof(read(target, frames[target]["end"]-target)) == row["target_body_sha256"]
    prefix, native = {
        "0.31.1": ("v0_11", 0x63399c0),
        "0.30.0": ("v0_10_0", 0x632b2f0),
    }[row["version"]]
    cr = rels(obj, cs)
    pos, typ, delta, ffi = cr[0]
    assert ffi.name == "rustsecp256k1_" + prefix + "_context_preallocated_size"
    assert (typ, delta) == (9, -4)
    got = target + pos + 4 + struct.unpack("<i", read(target+pos, 4))[0]
    assert links[got] == native
    print(row["version"], ffi.name, f"GOT {got:#x}->{native:#x}")
    print("shim", shim.name.split(".llvm.")[0], raw.hex())
    print(f"+{off:#x} R_X86_64_PLT32", closure.name.split(".llvm.")[0], add)
    block = instructions(start)
    shape(block, "push mov mov mov call pop ret")
    assert block[4].address + block[4].imm_offset == start + off and block[4].imm_size == 4

    def check_body(body):
        assert body[:off] == raw[:off] and body[off+4:] == raw[off+4:]
        assert start + off + struct.unpack_from("<i", body, off)[0] - add == target

    body = read(start, frames[start]["end"]-start)
    check_body(body)
    print(f"target {start:#x}", body.hex(), "diff", diff(raw, body), f"call->{target:#x}")
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        rejects(check_body, bad)

    # Identify the compiler table by both symbol edges, independently of target data.
    table, = [obj.get_section(r["sh_info"]) for r in obj.iter_sections()
              if r.name.startswith(".rela.data.rel.ro") and
              [(p, k, d, s.name) for p, k, d, s in rels(obj, obj.get_section(r["sh_info"]))]
              == [(24, 1, 0, shim.name), (32, 1, 0, closure.name)]]
    assert table.data() == read(vt, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0)
    assert [p for p in range(vt, vt+40) if p in links] == [vt+24, vt+32]

    def edges(a, b):
        assert (a, b) == (start, target)

    edges(links[vt+24], links[vt+32])
    rejects(edges, links[vt+24], links[peer["vtable"]+32])
    print(f"table {vt:#x}", table.data().hex(), "R_X86_64_64 +24 shim +32 closure -> RELATIVE")
    once, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
             if "GlobalContext" in s.name and "5deref4ONCE" in s.name]
    assert once["st_size"] == 4 and once["st_value"] == 0
    assert obj.get_section(once["st_shndx"]).data() == read(state, 4) == b"\x03\0\0\0"
    print(f"ONCE {state:#x}", read(state, 4).hex(), once.name.split(".llvm.")[0])

    # Join the consumer and producer by full ThinLTO symbols within this build.
    _, j = [i for i, r in enumerate(main_refs) if r[3].name == once.name]
    group = main_refs[j:j+5]
    assert [k for _, k, _, _ in group] == [2, 2, 2, 9, 2]
    assert table.name == ".data.rel.ro." + group[1][3].name
    loc = obj.get_section_by_name(".data.rel.ro." + group[2][3].name)
    assert struct.unpack_from("<II", loc.data(), 16) == (48, 18)
    assert group[3][3].name.endswith("5futexNtB5_4Once4call")
    context_refs = [(p, d) for p, k, d, s in cr if k == 2 and s.name == group[4][3].name]
    assert len(context_refs) == 5
    for pos, delta in context_refs:
        assert target + pos + struct.unpack("<i", read(target+pos, 4))[0] - delta == ctx
    print("probe main ONCE/table/location/Once::call/CONTEXT (offset,type,addend)",
          [r[:3] for r in group], "closure CONTEXT", context_refs)

    eh = obj.get_section_by_name(".eh_frame")
    (p, t, d, _), = [r for r in rels(obj, eh) if r[3]["st_shndx"] == shim["st_shndx"]]
    assert (t, d) == (2, 0)
    src = eh.data()[p-8:p+16]
    f = frames[start]
    dst = read(f["fde"], 24)
    assert eh.data()[:24] == read(f["cie"], 24)
    assert p-4-struct.unpack_from("<I", src, 4)[0] == 0
    assert f["fde"]+4-struct.unpack_from("<I", dst, 4)[0] == f["cie"]
    assert f["fde"]+8+struct.unpack_from("<i", dst, 8)[0] == start

    def unwind(record):
        assert record[:4] == src[:4] and record[12:] == src[12:]

    unwind(dst)
    rejects(unwind, dst[:19]+bytes([dst[19]^1])+dst[20:])
    print(f"FDE {f['fde']:#x} +8 R_X86_64_PC32 shim+0 CIE {f['cie']:#x}",
          src.hex(), dst.hex(), "diff", diff(src, dst))
    print("rejected 18 single-byte mutations, peer closure slot, changed CFA offset")


new = caller(0x143b4a0, 0x143bb2d)
assert caller(0x5c1e640, 0x5c1e72a) == new
old = caller(0x14353b0, 0x14354a0)
assert new[3] == "secp256k1/src/context.rs" and old[3] == "secp256k1-0.30.0/src/context.rs"
helper = {i.address: i for i in instructions(0x5c87d50)}
for a, op in [(0x5c87d61, "mov qword ptr [rbp - 0x50], rcx"),
              (0x5c87e40, "mov rax, qword ptr [rbp - 0x50]"),
              (0x5c87e44, "call qword ptr [rax + 0x20]")]:
    assert helper[a].mnemonic + " " + helper[a].op_str == op
    print(hex(a), op)
subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                "--manifest-path", PAIR/"Cargo.toml", "-j2", "--target-dir", OUT,
                "--", "-Csave-temps", "-Clinker=true"], check=True)
main_file, = (OUT/"release/deps").glob("context_pair-*.context_pair*.rcgu.o")
probe = ELFFile(io.BytesIO(main_file.read_bytes()))
main, = [s for s in probe.iter_sections() if s.name.startswith(".text._ZN12context_pair4main")]
main_refs = rels(probe, main)
objects = {}
for file in (OUT/"release/deps").glob("context_pair-*.secp256k1-*.rcgu.o"):
    obj = ELFFile(io.BytesIO(file.read_bytes()))
    for s in obj.get_section_by_name(".symtab").iter_symbols():
        if "vtable.shim" in s.name and "FnOnce" in s.name:
            c = rels(obj, obj.get_section(s["st_shndx"]))[0][3]
            key = rels(obj, obj.get_section(c["st_shndx"]))[0][3].name
            assert key not in objects
            objects[key] = obj, s
rows = json.loads((PAIR/"records.json").read_text(encoding="utf-8"))["records"]
for i, (prefix, user) in enumerate([("v0_11", new), ("v0_10_0", old)]):
    compare(*objects["rustsecp256k1_"+prefix+"_context_preallocated_size"],
            rows[i], rows[1-i], user)
