"""Offline RE-004 comparison. Run from repository root with assertions enabled."""
import csv
from collections import Counter
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    sys.exit("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMPACT, EXTENDED = 0x5ab7f60, 0x5ab80d0
CASES = {
    COMPACT: ("compact", 0x561dba0, 0x543e100, 0x7c8,
              [0x5342fc3, 0x55cf73d, 0x560d0bb, 0x560f1f8]),
    EXTENDED: ("extended", 0x56195a0, 0x543dc50, 0x1338,
               [0x5343898, 0x55cfb9d, 0x560c33b, 0x560e478]),
}
digest = lambda b: hashlib.sha256(b).hexdigest()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def build(layout, out):
    cmd = ["rustc", "+1.95.0", "--crate-type", "lib", "-O", "-Crelocation-model=static",
           "-Cpanic=abort", "--emit=obj", str(HERE / "fold.rs"), "-o", str(out)]
    if layout == "extended":
        cmd += ["--cfg", "extended"]
    subprocess.run(cmd, check=True)
    with out.open("rb") as f:
        obj = ELFFile(f)
        assert obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"
        syms = obj.get_section_by_name(".symtab")
        fn, = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
        sec = obj.get_section(fn["st_shndx"])
        assert "3sum" in fn.name and fn["st_value"] == 0 and fn["st_size"] == sec.data_size == 363
        rel, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"
                and s["sh_info"] == fn["st_shndx"]]
        symbols = obj.get_section(rel["sh_link"])
        edges = []
        for r in rel.iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            assert sym["st_shndx"] == "SHN_UNDEF"
            assert r["r_info_type"] == 4 and r["r_addend"] == -4
            edges.append((r["r_offset"], sym.name))
        return sec.data(), sorted(edges)


def body(start):
    # Read actual .eh_frame PC-relative sdata4 fields, not adjacent start distances.
    end, ptr, cie = index[start]
    length, back, delta, size = struct.unpack_from("<IIiI", frames, ptr - frame_va)
    assert length >= 12 and ptr + 4 - back == cie
    assert ptr + 8 + delta == start and start + size == end
    data = text[start - base:end - base]
    assert len(data) == size
    return data


def decode(start, data):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def flow(start, data):
    ins = decode(start, data)
    pending, seen, calls, branches = [start], set(), {}, []
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        assert not any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                       for op in i.operands)
        if i.mnemonic == "ret":
            continue
        if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL):
            assert i.operands[0].type == cs.CS_OP_IMM
            dest = i.operands[0].imm
            if i.mnemonic == "call":
                assert i.bytes[0] == 0xe8 and i.size == 5
                calls[pc - start + 1] = dest
            else:
                pending.append(dest)
                branches.append((pc - start, dest - start))
        if i.mnemonic != "jmp":
            pending.append(pc + i.size)
    assert set(ins) == seen and len(calls) == 4
    return calls, sorted(branches), len(seen)


def compare(start, target, obj, rel, bindings):
    linked = bytearray(obj)
    calls, branches, count = flow(start, target)
    assert sorted(calls) == [off for off, _ in rel] == [84, 221, 261, 335]
    for off, name in rel:
        if calls[off] != bindings[name]:
            raise ValueError("wrong callee")
        # S + A - P for a locally bound PLT32, with A = -4.
        struct.pack_into("<i", linked, off, bindings[name] - 4 - (start + off))
    if linked != target:
        raise ValueError("body mismatch")
    return branches, count


def check(start, temp):
    layout, single, batch, lane, sites = CASES[start]
    bindings = {"accumulate_" + layout: single, "users_" + layout: batch}
    target = body(start)
    obj, rel = build(layout, temp / "a.o")
    assert (obj, rel) == build(layout, temp / "b.o")
    print(layout, hex(start), "fde", hex(index[start][1]), "target", digest(target))
    print("two builds", digest(obj), "PLT32", rel)
    assert (HERE / (layout + ".hex")).read_text().strip() == obj.hex()
    for dest, reg, offsets in [(single, "rdi", (0x42, 0x2d)), (batch, "rdx", (0xa8, 0x98))]:
        helper = body(dest)
        row = windows[dest]
        assert row["end"] == index[dest][0] and row["target_body_sha256"] == digest(helper)
        assert row["component"] == "fees" and row["relocation_qualified"]
        ins = decode(dest, helper)
        for offset, disp in zip(offsets, (lane, lane + 8)):
            i = ins[dest + offset]
            op = i.operands[1]
            assert i.mnemonic == "mov" and op.type == cs.CS_OP_MEM and op.size == 8
            assert i.reg_name(op.mem.base) == reg and op.mem.disp == disp
        print(row["id"], "list", hex(lane), hex(lane + 8))
    branches, count = compare(start, target, obj, rel, bindings)
    diffs = [n for n, (a, b) in enumerate(zip(obj, target)) if a != b]
    print("instructions", count, "branches", branches, "raw differences", diffs)
    print("raw", len(obj) - len(diffs), "/363 outside relocations 347/347 resolved 363/363")
    for site in sites:
        caller, = [lo for lo, (hi, _, _) in index.items() if lo <= site < hi]
        ins = decode(caller, body(caller))
        call = ins[site]
        assert call.mnemonic == "call" and call.bytes[0] == 0xe8 and call.operands[0].imm == start
        if site == sites[-1]:
            assert [ins[site + d].op_str for d in (-10, -5, -3, 5)] == [
                "rdi, [rsp + 0x70]", "esi, esi", "rdx, r12", "rbx, rax"]
            assert ins[site - 5].mnemonic == "xor"
        print("caller", hex(caller), hex(site), call.bytes.hex(), "->", hex(start))
    other = CASES[EXTENDED if start == COMPACT else COMPACT]
    for off, name in rel:
        corrupt = bytearray(target)
        wrong = other[2 if name.startswith("users") else 1]
        struct.pack_into("<i", corrupt, off, wrong - (start + off + 4))
        try:
            compare(start, corrupt, obj, rel, bindings)
        except ValueError as err:
            assert str(err) == "wrong callee"
        else:
            raise AssertionError("accepted sibling")
    corrupt = bytearray(target)
    corrupt[0x2a] ^= 1  # cmp cl,1 -> cmp cl,0, preserving the CFG
    try:
        compare(start, corrupt, obj, rel, bindings)
    except ValueError as err:
        assert str(err) == "body mismatch"
    else:
        raise AssertionError("accepted changed leading tag")
    print("rejected 4 sibling redirects and changed leading tag")


def scope():
    # Snapshot comparison only. Later registrations may change these counts.
    with (HERE.parent / "RE-004-node115-fees-mapped-inventory/inventory.tsv").open() as f:
        mapped = {(int(r["start_va"], 16), int(r["end_va"], 16)): r
                  for r in csv.DictReader(f, delimiter="\t")}
    exact = {(a, r["end"]): r["component"] for a, r in windows.items()}
    for group in ("all", "in_closure", "in_src_cited", "in_bracket"):
        rows = [key for key, r in mapped.items() if group == "all" or r[group] == "1"]
        print(group, len(rows), sorted(Counter(exact.get(k, "missing") for k in rows).items()))
        if group == "in_closure":
            print("uncompared closure", [hex(a) for a, b in rows if (a, b) not in exact])
    print("fees outside exact inventory", sum(v == "fees" and k not in mapped
                                              for k, v in exact.items()))


if __name__ == "__main__":
    print("RE-004 #3913 node #115", SHA)
    print(sys.version.split()[0], cs.__version__, elftools.__version__,
          subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert digest(f.read()) == SHA
        elf = ELFFile(f)
        section = elf.get_section_by_name(".text")
        base, text = section["sh_addr"], section.data()
        section = elf.get_section_by_name(".eh_frame")
        frame_va, frames = section["sh_addr"], section.data()
    with open("work/index/node-115-fde.tsv") as f:
        index = {int(r["start_va"], 16): tuple(int(r[k], 16) for k in ("end_va", "fde_va", "cie_va"))
                 for r in csv.DictReader(f, delimiter="\t") if r["section"] == ".text"}
    with open("research/catalogue/byte-coverage.json") as f:
        windows = {r["start"]: r for r in json.load(f, object_pairs_hook=_strict_object_pairs_262_2234)["windows"] if r["target"] == "node115"}
    if "--scope" in sys.argv:
        scope()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for start in CASES:
            check(start, Path(tmp))
