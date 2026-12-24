# SPDX-License-Identifier: MIT
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent / "RE-007-node115-dex-registry-limits/probe"
SRC = ROOT / "src/node115-risk-initial-shortfall"
LOW, HIGH, FOLD = 0x2c03530, 0x54f3710, 0x3bebd70
FLAGS = "-C save-temps --remap-path-prefix=src=l1/src/dex_registry"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(tmp):
    def cargo(cwd, args, flags):
        subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--release", "--offline",
                        "--locked", "-q", *args], cwd=cwd, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS=flags))

    cargo(PROBE, [], FLAGS)
    deps = tmp / "release/deps"
    found = []
    for path in deps.glob("dexreg_limits-*.rcgu.o"):
        data = path.read_bytes()
        if data.startswith(b"\x7fELF"):
            obj = ELFFile(io.BytesIO(data))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and "dexreg_limits5check17h" in sym.name:
                    assert sym["st_size"] == 622 and not sym["st_value"]
                    found.append((data, sym.name))
    (result,) = found
    cargo(SRC, ["-p", "margin", "-p", "book"], "")
    out = tmp / "layout.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-O",
                    "--emit=obj", "-L", f"dependency={deps}", "--extern",
                    f"book={tmp}/release/libbook.rlib", "--extern",
                    f"margin={tmp}/release/libmargin.rlib", HERE / "layout.rs", "-o", out], check=True)
    layout = ELFFile(io.BytesIO(out.read_bytes()))
    blob = layout.get_section_by_name(".rodata.BOOK_LAYOUT").data()
    assert not layout.get_section_by_name(".rela.rodata.BOOK_LAYOUT")
    return result, blob


def va(a, n):
    node.stream.seek(next(node.address_offsets(a, n)))
    return node.stream.read(n)


def i32(b, off):
    return struct.unpack_from("<i", b, off)[0]


def fde(a):
    hdr = node.get_section_by_name(".eh_frame_hdr")
    data = hdr.data()
    base = hdr["sh_addr"]
    assert data[:4] == bytes.fromhex("011b033b")
    lo, hi = 0, i32(data, 8)
    while lo < hi:
        mid = (lo + hi) // 2
        if base + i32(data, 12 + mid*8) < a:
            lo = mid+1
        else:
            hi = mid
    assert base + i32(data, 12 + lo*8) == a
    addr = base + i32(data, 16 + lo*8)
    record = va(addr, i32(va(addr, 4), 0)+4)
    assert addr + 8 + i32(record, 8) == a
    return addr, record


def cfg(a, size):
    addr, record = fde(a)
    assert i32(record, 12) == size
    ins = {x.address: x for x in md.disasm(va(a, size), a)}
    assert sum(x.size for x in ins.values()) == size
    edges = 0
    for x in ins.values():
        if x.group(cs.CS_GRP_JUMP):
            assert x.operands[0].type == cs.CS_OP_IMM and x.operands[0].imm in ins
            edges += 1
    print(f"FDE {addr:#x} {a:#x}+{size} instructions={len(ins)} branches={edges}")
    return ins


def reject(fn, name):
    try:
        fn()
    except AssertionError:
        print("rejected", name)
        return
    raise RuntimeError(name)


def dead_arg(ins):
    # Walk all paths until every incoming RDX bit has been killed.
    todo, seen, kills = [(FOLD, False)], set(), set()
    while todo:
        pc, low_written = todo.pop()
        if (pc, low_written) in seen:
            continue
        seen.add((pc, low_written))
        x = ins[pc]
        reads, writes = (set(map(x.reg_name, regs)) for regs in x.regs_access())
        if x.mnemonic == "xor" and x.op_str == "edx, edx":
            kills.add(pc)
            continue
        assert not reads.intersection({"rdx", "edx", "dx", "dh"})
        assert "dl" not in reads or low_written
        if "dl" in writes:
            assert x.mnemonic == "setne"
            low_written = True
        if writes.intersection({"rdx", "edx"}):
            assert x.mnemonic == "mov"
            kills.add(pc)
            continue
        assert x.mnemonic not in ("ret", "call")
        if x.group(cs.CS_GRP_JUMP):
            todo.append((x.operands[0].imm, low_written))
        if x.mnemonic != "jmp":
            todo.append((pc+x.size, low_written))
    assert kills == {0x3bebda7, 0x3bebdb9, 0x3bebde1}
    print("incoming rdx killed", *map(hex, sorted(kills)))


def fields(ins, blob):
    p, b, stride, pos, mode, by, bal, size, row, mark = struct.unpack("<10Q", blob)
    assert (p, mode) == (0, 0)
    for pc, expected in {
        0x3bebd7e: "mov rax, qword ptr [rdi]",
        0x3bebe04: f"mov r14, qword ptr [rdi + {b:#x}]",
        0x3bebe39: "mov r15, qword ptr [rsi + 8]",
        0x3bebe3d: "mov rbx, qword ptr [rsi + 0x10]",
        0x3bebeb1: f"lea rcx, [rax + {stride:#x}]",
        0x3bebeba: f"lea rcx, [rax + {pos}]",
        0x3bebed5: "call 0x37c5ba0",
        0x3bebeda: "mov rcx, rdx",
        0x3bebf06: "lea rax, [rdi + rdi*2]",
        0x3bebf0a: "shl rax, 5",
        0x3bebf0e: f"mov rsi, qword ptr [r15 + rax + {mark:#x}]",
        0x3bebf1c: f"imul rsi, qword ptr [rcx + {size:#x}]",
        0x3bebf27: "mov edi, dword ptr [rcx]",
        0x3bebf29: f"mov r8d, dword ptr [rcx + {by}]",
        0x3bebf2d: f"mov rcx, qword ptr [rcx + {bal}]",
        0x3bebf46: "div r8", 0x3bebf62: "div r8d",
        0x3bebf49: "cmp edi, 1", 0x3bebf65: "cmp edi, 1",
        0x3bebf71: "add r13, rcx",
    }.items():
        x = ins[pc]
        assert row == 3 << 5 and x.mnemonic+" "+x.op_str == expected, (hex(pc), x.op_str)
    print("BOOK_LAYOUT", blob.hex(), "no relocations")


def relas(section):
    table = obj.get_section_by_name(".rela"+section)
    symbols = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], r["r_addend"], name


def compare(label, source, target, terms):
    # Compare predicted field values, leaving both input buffers untouched.
    offsets = {i for o in terms for i in range(o, o+4)}
    assert len(source) == len(target) and len(offsets) == len(terms)*4
    diff = [i for i, (a, b) in enumerate(zip(source, target)) if a != b]
    assert set(diff) <= offsets
    for off, value in terms.items():
        assert i32(target, off) == value, (label, off)
    print(label, "raw", len(source)-len(diff), "/", len(source), "diff", diff,
          "predicted mismatches=0")


def placement(peer):
    text = ".text."+name
    body = obj.get_section_by_name(text).data()
    assert len(body) == 622
    print("compiler", body.hex())
    assert sha(body) == sha((PROBE.parent / "body.bin").read_bytes())
    terms, symbols = {}, {}
    for off, kind, add, symbol in relas(text):
        assert kind in (2, 4, 9) and not i32(body, off)
        x, = [x for x in peer.values() if x.address <= HIGH+off < x.address+x.size]
        assert x.address+x.size == HIGH+off+4
        if kind == 4:
            assert x.mnemonic == "call" and x.operands[0].type == cs.CS_OP_IMM
            dest = x.operands[0].imm
            if symbol == "_Unwind_Resume":
                assert dest == 0x63f0a50
            else:
                fde(dest)
        else:
            mem, = [o.mem for o in x.operands if o.type == cs.CS_OP_MEM]
            assert mem.base == cs.x86.X86_REG_RIP and x.disp_offset == HIGH+off-x.address
            dest = x.address+x.size+mem.disp
            if kind == 9:
                assert x.mnemonic == "call"
                fde(got[dest])
        base = dest-4-add
        assert symbols.setdefault(symbol, base) == base
        terms[off] = base+add-(LOW+off)
        print(off, kind, add, symbol, hex(x.address), x.bytes.hex(), hex(dest),
              hex(got[dest]) if kind == 9 else "-", terms[off])
        if off == 217:
            assert "support9shortfall" in symbol and got[dest] == FOLD
    assert len(terms) == 24 and 217 in terms
    target = va(LOW, len(body))
    compare("caller", body, target, terms)
    reject(lambda: compare("caller", body, target, {**terms, 217: terms[217]+8}), "adjacent GOT")


def unwind():
    ls = ".gcc_except_table."+name
    table = obj.get_section_by_name(ls).data()
    refs = list(relas(".eh_frame"))
    (ptr,) = [o for o, k, a, s in refs if s == ".text."+name and (k, a) == (2, 0)]
    start = ptr-8
    assert [r for r in refs if start <= r[0] < start+84] == [
        (ptr, 2, 0, ".text."+name), (ptr+9, 2, 0, ls)]
    print("FDE RELA", [(o-start, k, a, s) for o, k, a, s in refs if start <= o < start+84])
    raw = obj.get_section_by_name(".eh_frame").data()[start:start+84]
    assert len(table) == 36 and raw[16] == 4 and i32(raw, 0) == 80
    nxt, other = fde(0x2c037a0)
    assert other[16] == 4
    cie = nxt+4-i32(other, 4)
    assert b"zPLR\0" in va(cie, 32) and va(cie+23, 2) == b"\x1b\x1b"
    lsda = nxt+17+i32(other, 17)-len(table)
    addr, target = fde(LOW)
    assert nxt-addr == len(raw)
    print("compiler FDE", raw.hex(), "LSDA", table.hex())
    print("adjacent", hex(nxt), "CIE", hex(cie), "LSDA predicted", hex(lsda))
    terms = {4: addr+4-cie, 8: LOW-addr-8, 17: lsda-addr-17}
    compare("FDE", raw, target, terms)
    compare("LSDA", table, va(lsda, len(table)), {})
    reject(lambda: compare("FDE", raw, target, {**terms, 17: terms[17]+4}), "LSDA shifted")


node = ELFFile(open(ROOT / "artifacts/node/115/hl-node", "rb"))
node.stream.seek(0)
digest = hashlib.file_digest(node.stream, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
assert "host: x86_64-unknown-linux-gnu" in version and version.startswith("rustc 1.95.0 ")
print(digest, version.splitlines()[0], cs.__version__, elftools.__version__, FLAGS)
(ROOT / "work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
    first = build(Path(tmp)/"a")
    assert first == build(Path(tmp)/"b")
    (data, name), blob = first
    obj = ELFFile(io.BytesIO(data))
    print("two matching builds", name, sha(data))
got = {slot: add for slot, info, add in struct.iter_unpack(
    "<QQq", node.get_section_by_name(".rela.dyn").data()) if info == 8}
placement(cfg(HIGH, 622))
unwind()
lower = cfg(LOW, 622)
for pc in (0x2c035f2, 0x2c035f9, 0x2c035fd, 0x2c03604, 0x2c03607):
    x = lower[pc]
    print(hex(pc), x.bytes.hex(), x.mnemonic, x.op_str)
assert lower[0x2c035f9].op_str == "rdi, rax"
assert lower[0x2c035fd].op_str == "rsi, [rbx + 0x148]"
assert lower[0x2c03604].op_str == "rdx, rbx"
assert got[0x2c0360d + lower[0x2c03607].disp] == FOLD
fold = cfg(FOLD, 898)
dead_arg(fold)
fields(fold, blob)
bad = bytearray(blob)
bad[56] += 8
reject(lambda: fields(fold, bad), "size displaced by one word")
bad_ins = dict(fold)
bad_ins[0x3bebda7] = next(md.disasm(bytes.fromhex("4889d1"), 0x3bebda7))
reject(lambda: dead_arg(bad_ins), "incoming rdx consumed")
print("PASS")
