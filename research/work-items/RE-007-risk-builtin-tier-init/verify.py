"""#3916. Static normal-path induction and unwind comparison of the #115 tier initializer."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
VA = 0x38dfb50
END = 0x38e00fa
CELL = 0x64fb8f0
if not __debug__:
    raise SystemExit("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(body):
    ins = {i.address: i for i in md.disasm(body, 0)}
    assert sum(i.size for i in ins.values()) == len(body)
    for i in ins.values():
        if i.mnemonic.startswith("j"):
            assert i.operands[0].imm in ins
    return ins


def check(ins, off, *expected):
    for text in expected:
        i = ins[off]
        assert i.mnemonic + " " + i.op_str == text, (hex(off), i.mnemonic, i.op_str, text)
        off += i.size
    return off


def induction(ins, native):
    # Decode each store's actual displacement and vector source. The two RIP
    # operands are bound independently to the upper and lower halves below.
    base = 0xc8 if native else 0xe8
    check(ins, 0x34, "mov eax, 0x60")
    assert [ins[k].op_str.split(",")[0] for k in (0x39, 0x40)] == ["xmm0", "xmm1"]
    stores = []
    off = 0x50
    for _ in range(8):
        i = ins[off]
        dst, src = i.operands
        assert i.mnemonic == "movups" and dst.size == 16 and dst.mem.scale == 1
        assert (i.reg_name(dst.mem.base), i.reg_name(dst.mem.index)) == ("rsp", "rax")
        stores.append((dst.mem.disp, i.reg_name(src.reg)))
        off += i.size
    check(ins, off, "sub rax, -0x80", "cmp rax, 0x2060", "jne 0x50")
    chunks = sorted((r + disp - base, reg) for r in range(0x60, 0x2060, 128)
                    for disp, reg in stores)
    assert chunks == [(i, "xmm0" if i % 32 else "xmm1") for i in range(0, 8192, 16)]
    if native:
        check(ins, 0x96, "mov r15d, 1", "lea r14, [rsp + 0x48]",
              "lea r12, [rsp + 0xa8]", "lea r13, [rsp + 0x40]")
        check(ins, 0xba, "jmp 0x104")
        assert check(ins, 0x104, "mov qword ptr [rsp + 0x18], 0",
                     "mov qword ptr [rsp + 0x28], 0", "mov byte ptr [rsp + 0xa0], r15b",
                     "mov qword ptr [rsp + 0x98], 0", "mov qword ptr [rsp + 0x88], 0",
                     "lea rax, [rsp + 0x18]", "mov qword ptr [rsp + 0x40], rax",
                     "xorps xmm0, xmm0", "movups xmmword ptr [r14], xmm0",
                     "mov rdi, r12", "mov rsi, r13", "lea rdx, [rsp + 0x88]") == 0x155
        check(ins, 0x15a, "mov qword ptr [rsp + 0x10], r15", "inc r15")
        check(ins, 0x1cf, "mov rax, qword ptr [rsp + 0x10]")
        check(ins, 0xe8, "cmp qword ptr [rsp + 0x10], 0xff",
              "lea r12, [rsp + 0xa8]", "lea r13, [rsp + 0x40]", "je 0x523")
        index, branch, store, val, finish = 0x1d4, 0x420, 0xd7, 0x40, 0x523
    else:
        check(ins, 0x9c, "mov r12d, 1", "lea r14, [rsp + 0xa8]",
              "lea rbx, [rsp + 0xc8]", "lea rbp, [rsp + 0x38]")
        check(ins, 0xc4, "jmp 0x11b")
        assert check(ins, 0x11b, "mov qword ptr [rsp + 0x10], 0",
                     "mov qword ptr [rsp + 0x20], 0", "lea rax, [rsp + 0x10]",
                     "mov qword ptr [rsp + 0xa0], rax", "xorps xmm0, xmm0",
                     "movups xmmword ptr [r14], xmm0", "mov qword ptr [rsp + 0x38], 0",
                     "mov qword ptr [rsp + 0x48], 0", "mov byte ptr [rsp + 0x50], r12b",
                     "mov rdi, rbx", "lea rsi, [rsp + 0xa0]", "mov rdx, rbp") == 0x166
        check(ins, 0x1ee, "mov rax, r12")
        check(ins, 0xfc, "cmp r12, 0xff", "lea r12, [r12 + 1]",
              "lea rbx, [rsp + 0xc8]", "lea rbp, [rsp + 0x38]", "je 0x534")
        index, branch, store, val, finish = 0x1f1, 0x430, 0xe5, 0xc8, 0x534
    check(ins, index, "shl rax, 5", "lea rdx, [rsp + rax]", f"add rdx, {base:#x}",
          f"mov rax, qword ptr [rsp + rax + {base:#x}]", "mov rcx, rax", "neg rcx",
          f"jno {branch:#x}")
    check(ins, branch, f"jae {store:#x}")
    check(ins, store, f"movups xmm0, xmmword ptr [rsp + {val:#x}]",
          f"movups xmm1, xmmword ptr [rsp + {val+16:#x}]",
          "movups xmmword ptr [rdx + 0x10], xmm1", "movups xmmword ptr [rdx], xmm0")
    check(ins, finish, f"lea rsi, [rsp + {base:#x}]", "mov edx, 0x2000")
    # At entry to iteration i only rows below i have been replaced.
    # NEG on the zero capacity word leaves OF=CF=0, taking JNO then JAE.
    rows = [(i << 5, (i << 5) + 32, i & 255) for i in range(1, 256)]
    assert rows[0] == (32, 64, 1) and rows[-1] == (8160, 8192, 255)
    assert all(a[1] == b[0] for a, b in zip(rows, rows[1:]))
    return rows


# Field offset in node, destination, compiled symbol fragment, relocation type.
EDGES = [
    (60, 0x458830, "anon", 2), (67, 0x458820, "anon", 2),
    (177, 0x64df4a0, "_rjem_sdallocx", 9),
    (342, 0x370dff0, "insert_entry", 4), (448, 0x3db1bd0, "SpecFromIterNested", 4),
    (459, 0x3cc5bd0, "7convert", 4), (1338, 0x64df508, "memcpy", 9),
    (1384, 0x64df4a0, "_rjem_sdallocx", 9), (1391, 0x646ebc0, "anon", 2),
    (1397, 0x64df830, "unwrap_failed", 9), (1412, 0x38f0b50, "BTreeMap", 4),
    (1430, 0x38f1390, "Table$u3b", 4), (1438, 0x63f0a50, "_Unwind_Resume", 4),
    (1444, 0x64df4c0, "panic_in_cleanup", 9),
]


def dest(body, at, base=VA):
    return base + at + 4 + struct.unpack_from("<i", body, at)[0]


def landing(ins, frame, native):
    # Map actual LSDA protected PCs back to the calls, including cleanup calls.
    cleanup = (0x57b, 0x58a, 0x5a2) if native else (0x58c, 0x59b, 0x5b3)
    assert frame["personality"] == "rust_eh_personality"
    assert len(frame["sites"]) == 7 and frame["filters"] == {1: (-1,)}
    routes = []
    for i in ins.values():
        if i.mnemonic != "call":
            continue
        (pad, action), = [(p, a) for off, n, p, a in frame["sites"] if off <= i.address < off+n]
        if pad:
            assert pad in ins
            routes.append((i.address, pad, action))
    pcs = (0x155, 0x1bf, 0x1ca, 0x573, 0x583, 0x595) if native else (
        0x166, 0x1de, 0x1e9, 0x584, 0x594, 0x5a6)
    tree, array, panic = cleanup
    assert routes == list(zip(pcs, (tree, array, array, panic+6, panic, panic), (0,0,0,0,1,1))), routes
    assert ins[panic+6].mnemonic == "ud2"
    assert ins[tree].op_str == ins[array].op_str == "rbx, rax"
    check(ins, tree+3, "lea rdi, [rsp + 0x18]" if native else "lea rdi, [rsp + 0x10]")
    check(ins, array+3, "lea rdi, [rsp + 0xc8]" if native else "lea rdi, [rsp + 0xe8]")
    check(ins, pcs[-2]+5, f"jmp {array+3:#x}")
    check(ins, pcs[-1]+5, "mov rdi, rbx")
    return routes


def read_build(folder, target):
    units = [u.Object(p.read_bytes()) for p in sorted(folder.glob("init.margin.*.rcgu.o"))]
    functions = {}
    for obj in units:
        for names, sec, off, size in obj.functions():
            if off == 0 and size == len(obj.section(sec)):
                for name in names:
                    functions[name] = (obj, sec)
    (owner, cell), = [(o, s) for o in units for s in range(len(o.sh))
                      if o.section_name(s).startswith(".data._ZN6margin8BUILTINS")]
    data = owner.section(cell)
    at = target._offset(".data", CELL)
    assert len(data) == 8200 and data == target.data[at:at+8200]
    (pos, (kind, sym, add)), = owner.relocations(cell).items()
    assert (pos, kind, add) == (0, 1, 0)
    name = owner.symbol(sym)
    assert "9call_once" in name
    obj, sec = functions[name]
    code = obj.section(sec)
    frame = obj.frame(sec, 0)
    assert frame["range"] == len(code)
    raw = target.body(VA, END-VA)
    fields = []
    helpers = {}
    for (k, (kind, sym, add)), (j, address, label, want) in zip(
            sorted(obj.relocations(sec).items()), EDGES, strict=True):
        nm = obj.symbol(sym)
        assert label in nm and kind == want and add == (12 if j == 60 else -4), (k, nm)
        assert code[k:k+4] == bytes(4) and dest(raw, j) == address
        fields.append((k, kind, add, nm.split(".llvm.")[0], j, raw[j:j+4].hex(), hex(address)))
        if kind != 4 or label == "_Unwind_Resume":
            continue
        assert code[k-1] == raw[j-1] == 0xe8
        o, s = functions[nm]
        b = o.section(s)
        t = target.body(address, target.fdes[address]["end"] - address)
        refs = sorted(o.relocations(s).items())
        row = dict(length=len(b), target_length=len(t), sha256=sha(b), target_sha256=sha(t),
                   unwind_diff=u.differences(o.frame(s, 0), target.frame(address)))
        if len(b) == len(t):
            assert all(ty in (2, 4, 9) and b[pos:pos+4] == bytes(4)
                       for pos, (ty, _, _) in refs)
            mask = [(pos, 4) for pos, _ in refs]
            if address == 0x3cc5bd0:
                cf = o.frame(s, 0)["cfa"]
                tf = target.frame(address)["cfa"]
                assert cf == tf + bytes(4)
                print("conversion CFI lengths", len(cf), len(tf))
            assert u.same_code(b, mask, t), (hex(address), sha(b))
            row.update(raw_equal=sum(x == y for x, y in zip(b, t)), outside=len(b)-4*len(refs),
                       fields=[(pos, ty, a, o.symbol(idx).split(".llvm.")[0], hex(dest(t, pos, address)))
                               for pos, (ty, idx, a) in refs])
        helpers[hex(address)] = row
    assert obj.relocations(sec)[60][1] == obj.relocations(sec)[67][1]
    _, _, ro, off, _ = obj.syms[obj.relocations(sec)[60][1]]
    empty = struct.pack("<4Q", 0, 8, 0, 0)
    loc = target._offset(".rodata", 0x458820)
    assert obj.section(ro)[off:off+32] == empty == target.data[loc:loc+32]
    return code, frame, fields, helpers


def iterator(ins, native):
    # The two 32-byte ends of the iterator are built in different orders.
    if native:
        assert check(ins, 0x162, "mov rax, qword ptr [rsp + 0x18]", "mov rcx, rax",
                     "test rax, rax", "je 0x174", "mov rcx, qword ptr [rsp + 0x28]",
                     "mov rdx, qword ptr [rsp + 0x20]", "setne sil", "movzx esi, sil",
                     "mov qword ptr [rsp + 0x40], rsi", "mov qword ptr [rsp + 0x48], 0",
                     "mov qword ptr [rsp + 0x50], rax", "mov qword ptr [rsp + 0x58], rdx",
                     "mov qword ptr [rsp + 0x60], rsi", "mov qword ptr [rsp + 0x68], 0",
                     "mov qword ptr [rsp + 0x70], rax", "mov qword ptr [rsp + 0x78], rdx",
                     "mov qword ptr [rsp + 0x80], rcx", "mov rdi, r12", "mov rsi, r13") == 0x1bf
        assert check(ins, 0x1c4, "mov rdi, r13", "mov rsi, r12") == 0x1ca
    else:
        check(ins, 0x16b, "mov rcx, qword ptr [rsp + 0x10]", "test rcx, rcx", "je 0x1c0",
              "mov rdx, qword ptr [rsp + 0x18]", "mov rax, qword ptr [rsp + 0x20]",
              "mov qword ptr [rsp + 0x60], 0", "mov qword ptr [rsp + 0x68], rcx",
              "mov qword ptr [rsp + 0x70], rdx", "mov qword ptr [rsp + 0x80], 0",
              "mov qword ptr [rsp + 0x88], rcx", "mov qword ptr [rsp + 0x90], rdx",
              "mov ecx, 1", "jmp 0x1c4")
        assert check(ins, 0x1c0, "xor ecx, ecx", "xor eax, eax",
                     "mov qword ptr [rsp + 0x58], rcx", "mov qword ptr [rsp + 0x78], rcx",
                     "mov qword ptr [rsp + 0x98], rax", "mov rdi, rbp",
                     "lea rsi, [rsp + 0x58]") == 0x1de
        assert check(ins, 0x1e3, "mov rdi, rbx", "mov rsi, rbp") == 0x1e9


def controls(data, frame, native):
    # Last ID, scale, capacity branch, copy length and iterator tag.
    changes = (0xed, 0x1d7, 0x421, 0x52c, 0x17b) if native else (
        0xff, 0x1f4, 0x431, 0x53d, 0x1af)
    for off in changes:
        bad = bytearray(data)
        bad[off] ^= 1
        broken = decode(bytes(bad))
        try:
            induction(broken, native)
            iterator(broken, native)
        except AssertionError:
            print("rejected byte flip", hex(off))
        else:
            raise AssertionError(hex(off))
    bad = list(frame["sites"])
    bad[1] = (*bad[1][:2], bad[2][2], 0)
    try:
        landing(decode(data), dict(frame, sites=bad), native)
    except AssertionError:
        print("rejected insertion unwind bypassing tree cleanup")
    else:
        raise AssertionError("LSDA replacement accepted")


def main(folder):
    target = u.load_target()
    assert target.fdes[VA]["end"] == END
    with open(u.TARGET, "rb") as f:
        elf = ELFFile(f)
        memcpy = False
        slots = {CELL: VA, 0x64df4a0: 0x635de30, 0x64df830: 0x1680c10,
                 0x64df4c0: 0x1680cab, 0x646ebc0: 0x43a956}
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            addr = r["r_offset"]
            if addr in slots:
                assert r["r_info_type"] == 8 and r["r_addend"] == slots.pop(addr)
            if addr == 0x64df508:
                assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcpy"
                memcpy = True
        assert not slots and memcpy
    a = read_build(folder/"a", target)
    assert a == read_build(folder/"b", target)
    code, frame, fields, helpers = a
    raw, actual = target.body(VA, END-VA), target.frame(VA)
    assert len(code) == 1467 and len(raw) == 1450
    rec = dict(start=VA, end=END, target_sha256=u.SHA256, target_body_sha256=sha(raw),
               source_length=len(code), source_body_sha256=sha(code), helper_checks=helpers,
               paired_references=fields, unwind_diff=u.differences(frame, actual))
    print("RE-007 #3916 node #115", u.SHA256)
    for native, data, info, key in [(True,raw,actual,"node"), (False,code,frame,"rust")]:
        ins = decode(data)
        iterator(ins, native)
        rows = induction(ins, native)
        controls(data, info, native)
        routes = landing(ins, info, native)
        rec[key] = dict(frame=info, routes=routes, first=rows[0], last=rows[-1], count=len(rows))
        print(key, len(data), sha(data), len(ins), "instructions", len(rows), "nonempty slots")
        print("protected calls", routes)
        for i in ins.values():
            print(f"{i.address:03x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    print("helper comparisons", helpers)
    return code, rec


if __name__ == "__main__":
    code, rec = main(Path(sys.argv[1]))
    for path, data in [("builtin.bin", code), ("records.json", (json.dumps(
            rec, default=bytes.hex, indent=2, sort_keys=True) + "\n").encode())]:
        if "--write" in sys.argv:
            (HERE/path).write_bytes(data)
        assert (HERE/path).read_bytes() == data
