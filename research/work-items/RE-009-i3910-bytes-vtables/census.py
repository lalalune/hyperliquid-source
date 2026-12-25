"""Enumerate overlapping five-pointer runs. No .eh_frame filter on the input."""
from collections import Counter
from io import BytesIO
from types import SimpleNamespace
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

WORK = Path("research/work-items")
sys.path.insert(0, str(WORK / "RE-009-i3910-evm-receivers"))
from proof import (
    EMPTY, EVEN, MUT, ODD, SHARED, STATIC, TARGET, cs, detail, flow, methods, require,
    sha, verify_ops, via_rip,
)
from flow import register
import dispatch

STUBS = {
    "false": bytes.fromhex("31c0c3"),
    "shared": bytes.fromhex("488b07488b40104883f8010f94c0c3"),
    "promotable": bytes.fromhex("488b0fb001f6c101750b488b41104883f8010f94c0c3"),
    "mutable": bytes.fromhex("488b07488b40204883f8010f94c0c3"),
}
SLOTS = (0, 8, 16, 24, 32)


def runs(words):
    return {addr: tuple(words[addr + off] for off in SLOTS) for addr in sorted(words)
            if all(addr + off in words for off in SLOTS)}


def universe(b):
    """Keep symbol-based addresses separately. No implicit absolute pointers in this PIE model."""
    require(sha(b.image.data) == TARGET, "input digest")
    elf = ELFFile(BytesIO(b.image.data))
    require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN" and elf.little_endian,
            "ELF architecture")
    text, = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD" and s["p_flags"] & 1]
    lo = text["p_vaddr"]
    hi = lo + text["p_filesz"]
    require(text["p_memsz"] == text["p_filesz"], "file-backed code")
    relro, = [s for s in elf.iter_segments() if s["p_type"] == "PT_GNU_RELRO"]
    writable = elf.get_section_by_name(".data.rel.ro")
    start, stop = writable["sh_addr"], writable["sh_addr"] + writable["sh_size"]
    require(relro["p_vaddr"] <= start < stop <= relro["p_vaddr"] + relro["p_filesz"], "table protection")
    sections = {s.name: s for s in elf.iter_sections() if s["sh_type"] in ("SHT_RELA", "SHT_REL", "SHT_RELR")}
    require(set(sections) == {".rela.dyn", ".rela.plt"}, "relocation section set")
    forms, seen, words = Counter(), set(), {}
    for section in sections.values():
        table = elf.get_section(section["sh_link"])
        for r in section.iter_relocations():
            kind, addr, add = r["r_info_type"], r["r_offset"], r["r_addend"]
            forms[kind] += 1
            require(addr not in seen, "overlapping relocation starts")
            seen.add(addr)
            if kind == 8:
                require(r["r_info_sym"] == 0 and b.rela[addr] == (8, add), "relative relocation")
                if lo <= add < hi:
                    words[addr] = add
            else:
                sym = table.get_symbol(r["r_info_sym"])
                require(sym["st_shndx"] == "SHN_UNDEF", "local symbol-based address")
                if kind in (1, 6, 7):
                    words[addr] = f"{kind}:{sym.name}:{add}"
                else:
                    require(kind == 18 and sym["st_info"]["type"] == "STT_TLS", "unexplained relocation")
    require(forms == {1: 924, 6: 263, 7: 278, 8: 59534, 18: 2}, "relocation counts")
    all_runs = runs(words)
    local = {a: v for a, v in all_runs.items() if all(type(x) is int for x in v)}
    extra = {a: v for a, v in all_runs.items() if a not in local}
    # Compare without ever decoding data held at an external symbol.
    def match(v):
        if type(v[3]) is not int:
            return "symbol"
        return next((name for name, code in STUBS.items() if b.image.body(v[3], len(code)) == code), "-")
    variants = {a: match(v) for a, v in all_runs.items()}
    no_fde = {a: v for a, v in local.items() if any(x not in b.image.fdes for x in v)}
    missing_heads = sorted({x for v in no_fde.values() for x in v if x not in b.image.fdes})
    require((len(local), len(no_fde), len(missing_heads), len(extra)) == (14312, 20, 13, 1180),
            "complete five-pointer runs")
    counts = Counter(variants[a] for a in local)
    mixed = Counter(variants[a] for a in extra)
    require(counts == {"false": 255, "shared": 1, "promotable": 2, "mutable": 1, "-": 14053}
            and mixed == {"symbol": 664, "-": 516}, "fourth method signatures")
    require(all(variants[a] == "-" for a in no_fde), "fourth signature with an unindexed pointer")
    detail_rows = ["start\tclone\tinto_vec\tinto_mut\tis_unique\tdrop\tshape\tindexed\n"]
    for a, v in all_runs.items():
        fields = [hex(a), *(hex(x) if type(x) is int else x for x in v), variants[a],
                  "".join("1" if x in b.image.fdes else "0" for x in v)]
        detail_rows.append("\t".join(fields) + "\n")
    summary = dict(forms=dict(forms), executable=[hex(lo), hex(hi)], data_rel_ro=[hex(start), hex(stop)],
                   local=dict(counts), external=dict(mixed), missing_heads=[hex(x) for x in missing_heads],
                   partially_indexed=[hex(a) for a in no_fde], windows=len(all_runs))
    return local, variants, summary, "".join(detail_rows).encode()


def clone_prefix(code):
    """Reject only a definite mismatch on an unclobbered argument before a transfer."""
    stores = []
    for i in code:
        if i.mnemonic == "ret":
            if not stores:
                return "no returned value", i
            if stores == [(0, 8, 2)]:
                return "only a tag", i
            return None
        if i.mnemonic not in ("push", "mov", "movabs", "movzx", "movsxd", "lea", "or", "sub",
                              "cmp", "xor", "test", "add"):
            return None
        if i.mnemonic != "lea":
            for op in i.operands:
                if op.type != cs.CS_OP_MEM:
                    continue
                base = register(i, op.mem.base)
                if op.mem.index and base in ("rdi", "rsi"):
                    return None
                if base in ("rdi", "rsi") and op.mem.disp + op.size > (32 if base == "rdi" else 8):
                    return "outside " + base, i
                if op.access & cs.CS_AC_WRITE:
                    if base != "rdi" or i.mnemonic != "mov" or i.operands[1].type != cs.CS_OP_IMM:
                        return None
                    stores.append((op.mem.disp, op.size, i.operands[1].imm))
        if {register(i, r) for r in i.regs_access()[1]} & {"rdi", "rsi"}:
            return None
    return None


def copy_sink(b, addr):
    """The remaining clone-like entry uses the result object as an initialized buffer."""
    # Only the fall-through prefix matters. There is another switch later in this FDE.
    code = b.decode(addr)
    g = SimpleNamespace(start=addr, code=code, ins={i.address:i for i in code})
    verify_ops(g, {0xb: "test rdx, rdx", 0xe: "je 0x474c496", 0x14: "mov rbx, rdx",
                   0x17: "mov r14, rsi", 0x1a: "mov r15, rdi", 0x24: "lea r12, [rip + 0x1d48e3d]",
                   0x30: "mov rax, qword ptr [r15]",
                   0x33: "mov rbp, qword ptr [r15 + 0x10]", 0x37: "sub rax, rbp",
                   0x3a: "cmp rbx, rax", 0x3d: "jae 0x474c42c", 0x3f: "mov rdi, qword ptr [r15 + 8]",
                   0x43: "add rdi, rbp", 0x46: "mov rsi, r14", 0x49: "mov rdx, rbx",
                   0x4c: "call r13", 0x52: "mov qword ptr [r15 + 0x10], rbp",
                   0x59: "mov rcx, qword ptr [r15 + 0x20]"})
    inst = g.ins[addr + 0x1d]
    require(inst.mnemonic == "mov" and inst.op_str.startswith("r13, qword ptr [rip") and
            b.rela[via_rip(inst)] == (6, "memcpy"), "copy import")
    require(all(i.mnemonic == "push" for i in g.code[:7]) and g.code[7].address == addr+0xb,
            "untouched incoming words")
    require([i.mnemonic for i in g.code if addr+0x24 <= i.address < addr+0x30] == ["lea", "nop"],
            "no output preparation")
    return dict(import_slot=hex(via_rip(inst)), operations=[detail(i) for i in g.code if i.address <= addr+0x59])


def reject_others(b, local, variants, statics):
    """Require a contradiction with clone or into_mut, independently of atomics."""
    rows, examples = [], {}
    for addr, v in local.items():
        if variants[addr] != "false" or addr in statics:
            continue
        slot = 0
        rejected = clone_prefix(b.decode(v[0]))
        if rejected:
            reason, insn = rejected
        elif b.image.body(v[2], 3).hex() in ("b001c3", "31c0c3"):
            slot, reason, insn = 2, "scalar instead of BytesMut", b.decode(v[2])[-1]
            require(insn.mnemonic == "ret" and insn.address == v[2] + 2, "conversion stub")
        else:
            require((addr, v[0]) == (0x6495398, 0x474c3a0), "unexplained clone")
            reason, insn = "output dependency", next(i for i in b.decode(v[0]) if i.address == v[0] + 0x30)
            examples[hex(addr)] = copy_sink(b, v[0])
        end = insn.address + insn.size
        rows.append([hex(addr), slot, hex(v[slot]), reason, hex(insn.address),
                     b.image.body(v[slot], end - v[slot]).hex()])
    require(len(rows) == 199, "other candidates with false result")
    return dict(rejections=rows, totals=dict(Counter(r[3] for r in rows)), exceptions=examples)
