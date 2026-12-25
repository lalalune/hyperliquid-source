"""Offline comparison. Run from the checkout root with Python 3.12."""
import csv
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x366ce20
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def one(items):
    value, = items
    return value


def build(tmp):
    root = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(root) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    for cmd in (["rustc", "+1.95.0", "-V"], [lld, "-flavor", "gnu", "--version"]):
        print(subprocess.check_output(cmd, text=True).strip().split(" (/")[0])
    subprocess.run(["bash", HERE / "build.sh"], cwd=tmp, check=True)
    obj = one(tmp.glob("main.ob_jem.*rcgu.o"))
    return lld, obj, ELFFile(io.BytesIO(obj.read_bytes()))


def section(obj, prefix):
    return one(s for s in obj.iter_sections() if s.name.startswith(prefix))


def relocations(obj, sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rel["sh_link"])
    mask = set()
    rows = []
    for r in rel.iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        assert kind in (2, 4, 9, 41, 42) and off + 4 <= sec.data_size
        mask.update(range(off, off + 4))
        rows.append((off, kind, symbols.get_symbol(r["r_info_sym"]).name, r["r_addend"]))
    print(sec.name, sec.data().hex())
    for row in rows:
        print("RELA +%x type=%d %s A=%d" % row)
    return rows, mask


def fde(elf, va, n):
    with open("work/index/node-115-fde.tsv") as f:
        row = one(r for r in csv.DictReader(f, delimiter="\t") if r["start_va"] == hex(va))
    dwarf = elf.get_dwarf_info()
    eh = dwarf.eh_frame_sec
    addr = int(row["fde_va"], 16)
    info = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
    entry = info._parse_entry_at(addr - eh.address)
    assert (entry["initial_location"], entry["address_range"]) == (va, n)
    print("FDE", hex(addr), hex(va), n, "LSDA", hex(entry.lsda_pointer))
    return entry.lsda_pointer


def compare(sec, target, mask):
    assert len(target) == sec.data_size
    diff = [i for i, (a, b) in enumerate(zip(sec.data(), target)) if a != b]
    assert set(diff) <= mask
    print("raw differences", diff, "field bytes", len(mask))
    return len(diff)


def locate_peer(obj, elf, text, start):
    peer = section(obj, ".text._ZN6ob_jem5sweep17ob_sweep_t")
    rows, mask = relocations(obj, peer)
    # Locate by the longest contiguous relocation-free run, without caller operands.
    edges = [-4] + sorted(r[0] for r in rows) + [peer.data_size]
    a, b = max(zip(edges, edges[1:]), key=lambda p: p[1] - p[0])
    key = peer.data()[a+4:b]
    assert len(key) >= 32 and text.count(key) == 1
    off = text.index(key) - (a + 4)
    print("unique peer run", a + 4, len(key))
    fde(elf, start + off, peer.data_size)
    assert compare(peer, text[off:off+peer.data_size], mask) == 58
    return peer.name.removeprefix(".text."), start + off


def dynamic(elf, name, kind, table):
    sym = elf.get_section_by_name(".dynsym")
    rel = elf.get_section_by_name(table)
    idx = one(i for i, s in enumerate(sym.iter_symbols()) if s.name == name)
    return one((i, r["r_offset"]) for i, r in enumerate(rel.iter_relocations())
               if r["r_info_type"] == kind and r["r_info_sym"] == idx)


def imports(elf):
    _, got = dynamic(elf, "memmove", 6, ".rela.dyn")
    i, slot = dynamic(elf, "_Unwind_Resume", 7, ".rela.plt")
    plt = elf.get_section_by_name(".plt")
    off = 16 * (i + 1)
    resume = plt["sh_addr"] + off
    op = next(md.disasm(plt.data()[off:off+16], resume))
    assert op.mnemonic == "jmp" and op.address + op.size + op.disp == slot
    print("memmove GLOB_DAT", hex(got), "_Unwind_Resume PLT", hex(resume), "JUMP_SLOT", hex(slot))
    return got, resume


def check_lsda(data, calls, ops):
    stream = io.BytesIO(data)
    assert stream.read(3) == bytes.fromhex("ffff01")

    def uleb():
        n = 0
        for shift in range(0, 35, 7):
            byte = stream.read(1)[0]
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("bad ULEB")

    size = uleb()
    end = stream.tell() + size
    pads = []
    while stream.tell() < end:
        pos, length, pad, action = (uleb() for _ in range(4))
        assert action == 0
        if pad:
            sites = [c for c in calls if pos <= c - BASE < pos + length]
            site = one(sites)
            assert BASE + pos in ops and BASE + pos + length in ops
            assert site + ops[site].size == BASE + pos + length
            pads.append((site, BASE + pad))
    assert stream.tell() == end and len(pads) == 3
    for phase, (site, pad) in enumerate(pads):
        assert site == calls[phase+3] and pad in ops
        move, resume = calls[10-2*phase:12-2*phase]
        assert pad < move < resume
        store = one(op for va, op in ops.items() if move < va < resume
                    and op.mnemonic == "mov" and op.operands[0].type == cs.CS_OP_MEM)
        assert store.disp == 16 + 24 * phase
        print("cleanup", hex(site), "->", hex(pad), hex(store.address), store.mnemonic, store.op_str)


def prove(tmp, elf):
    lld, path, obj = build(tmp)
    sec = elf.get_section_by_name(".text")
    text, start = sec.data(), sec["sh_addr"]
    sym, peer = locate_peer(obj, elf, text, start)
    got, resume = imports(elf)
    caller = section(obj, ".text._ZN6ob_jem5sweep21ob_sweep_all")
    rows, mask = relocations(obj, caller)
    assert [(k, s, a) for _, k, s, a in rows] == (
        [(4, sym, -4)] * 6 + [(9, "memmove", -4), (4, "_Unwind_Resume", -4)] * 3)
    lsda = fde(elf, BASE, caller.data_size)
    script = tmp / "placement.ld"
    script.write_text(f"""SECTIONS {{
 .caller {BASE:#x} : {{ *(.text.*ob_sweep_all*) }}
 .got {got:#x} : {{ *(.got) }}
 /DISCARD/ : {{ *(.text* .data* .rodata* .gcc_except_table* .eh_frame) }}
}}
_Unwind_Resume = {resume:#x};
{sym} = {peer:#x};
""")
    print(script.read_text().strip())
    subprocess.run([lld, "-flavor", "gnu", "--no-relax", "--unresolved-symbols=ignore-all",
                    "-e", hex(BASE), "-T", script, "-o", tmp/"placed", path], check=True)
    linked = ELFFile(io.BytesIO((tmp/"placed").read_bytes()))
    result = linked.get_section_by_name(".caller").data()
    target = text[BASE-start:BASE-start+990]
    assert compare(caller, target, mask) == 42 and len(mask) == 48
    assert result == target
    print("linked 990/990", result.hex())
    ops = {op.address: op for op in md.disasm(target, BASE)}
    assert sum(op.size for op in ops.values()) == 990
    calls = []
    for va, op in ops.items():
        if op.group(cs.CS_GRP_JUMP):
            assert op.operands[0].imm in ops
        if op.mnemonic == "call":
            dest = op.operands[0].imm if op.size == 5 else va + op.size + op.disp
            assert dest == ([peer]*6 + [got, resume]*3)[len(calls)]
            print(hex(va), op.mnemonic, op.op_str, "->", hex(dest))
            calls.append(va)
    assert len(calls) == 12
    table = obj.get_section_by_name(".gcc_except_table." + caller.name[6:]).data()
    data = elf.get_section_by_name(".gcc_except_table")
    pos = lsda - data["sh_addr"]
    assert len(table) == 36 and data.data()[pos:pos+36] == table
    print("LSDA 36/36", table.hex())
    check_lsda(table, calls, ops)
    for offset, bit, label in [(11, 1, "extended range"), (11, 2, "short range"),
                               (12, 1, "landing pad")]:
        bad = bytearray(table)
        bad[offset] ^= bit
        try:
            check_lsda(bad, calls, ops)
        except AssertionError:
            print("REJECT corrupt LSDA", label, offset, hex(table[offset]), "->", hex(bad[offset]))
        else:
            raise AssertionError("accepted corrupt LSDA")


with open("artifacts/node/115/hl-node", "rb") as f, tempfile.TemporaryDirectory(dir="work") as d:
    assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    print(SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    prove(Path(d), ELFFile(f))
