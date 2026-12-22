"""RE-007 #3916. Follow the two post-transition leverage paths statically."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import struct
import tempfile

from elftools.elf.elffile import ELFFile
from capstone.x86 import X86_OP_IMM

import force
from force import A, P, decode, elf, events, joined, need, reader, uw


def paths(code, native, verbose=False):
    ins = decode(code)
    visited = set()
    fields = []
    # The different allocators keep the tag in ECX and EAX respectively.
    tag, acc, size, delta, result, bound = (
        ("eax", "rcx", "rdx", "rsi", "rdx", "rdi") if native else
        ("ecx", "rdx", "rsi", "rdi", "rax", "rcx"))
    row, cash_err, change_err = (48, 160, 336) if native else (56, 232, 344)
    start = 0x127
    pc = start

    def take(op, args=None):
        nonlocal pc
        need(pc in ins and pc not in visited, ("boundary", hex(pc)))
        visited.add(pc)
        i = ins[pc]
        need(i.mnemonic == op and (args is None or i.op_str == args),
             (hex(pc), op, args, i.mnemonic, i.op_str))
        pc += i.size
        return i

    def branch(op):
        i = take(op)
        need(i.operands[0].type == X86_OP_IMM and i.operands[0].imm in ins, "branch destination")
        return i.operands[0].imm

    def field(op, va):
        i = take(op)
        # Pin both argument registers and distinguish direct PLT32
        # from indirect GOTPCREL calls before resolving any disp32.
        prefix, kind = {
            0x648be00: ("488d3d", 2), 0x64df830: ("ff15", 9),
            events.NTL: ("488d35", 2), events.SLOT: ("ff15", 9),
            joined.OUT: ("e8", 4),
        }[va]
        need(i.bytes[:-4].hex() == prefix, "instruction form")
        offset = pc-4
        need(struct.unpack("<i", i.bytes[-4:])[0] == (va-A-pc if native else 0), "field")
        fields.append((offset, va, kind))
        return i

    def slot(off):
        return f"[rsp + {hex(off)}]"

    take("mov", f"{tag}, dword ptr {slot(row)}")
    take("cmp", f"{tag}, 2")
    success = branch("jne")
    reject = pc
    take("mov", "al, 2")
    ret = branch("jmp")
    need(pc == success, "success arm")
    take("sub", "rbp, r15")
    sub_error = branch("jo")
    need(sub_error == ins[0xba].operands[0].imm, "same error as floor")
    take("add", f"rbp, qword ptr {slot(row+64)}")
    cash_error = branch("jo")
    take("mov", f"{acc}, qword ptr {slot(row+8)}")
    take("mov", f"{size}, qword ptr {slot(row+16)}")
    take("test", "eax, eax" if native else "cl, 1")
    cross = branch("je")
    take("xor", "esi, esi" if native else "edi, edi")
    merge = pc if native else branch("jmp")

    pc = cross
    take("mov", f"{delta}, qword ptr [rbx]")
    if not native:
        take("mov", "al, 2")
    take("test", f"{delta}, {delta}")
    failure = reject if native else ret
    need(branch("js") == failure, "negative mark")
    take("imul", f"{delta}, r14")
    if native:
        need(branch("jno") == merge and branch("jmp") == failure, "product fallthrough")
    else:
        need(branch("jo") == failure and pc == merge, "product overflow")
    pc = merge
    take("add", f"rbp, {delta}")
    change_error = branch("jo")
    take("mov", "rbx, qword ptr [rbx]")
    take("test", "rbx, rbx")
    panic = branch("js")
    take("imul", f"rbx, {size}")
    need(branch("jo") == panic, "both unwrap failures")
    if native:
        take("cmp", "eax, 1")
        verdict = branch("jne")
    else:
        take("mov", "r14d, ecx")
        take("xor", "r14b, 1")
        take("test", "cl, 1")
        verdict = branch("je")
    take("mov", f"{result}, rbx")
    take("add", f"{result}, {acc}")
    overflow = branch("jo")
    take("mov", f"rbx, {result}")
    need(pc == verdict, "no saturation")
    take("cmp", "rbp, -0x64")
    take("setge", "cl")
    take("cmp", "rbx, -0x64")
    take("setge", "dl" if native else "al")
    if native:
        take("xor", "al, 1")
    take("or", "al, dl" if native else "al, r14b")
    take("and", "al, cl")
    need(pc == ret, "verdict return")
    take("add", "rsp, 0x1c8")
    for reg in ("rbx", "r12", "r13", "r14", "r15", "rbp"):
        take("pop", reg)
    take("ret")

    pc = overflow
    take("sar", f"{result}, 0x3f")
    take("movabs", f"{bound}, 0x8000000000000000")
    take("xor", f"{bound}, {result}")
    take("add", f"rbx, {acc}")
    need(field("lea", events.NTL).op_str.startswith("rsi,"), "report site")
    take("cmovo", f"rbx, {bound}")
    take("xor", "edi, edi")
    if native:
        take("mov", "r14d, eax")
    field("call", events.SLOT)
    if native:
        take("mov", "eax, r14d")
    need(branch("jmp") == verdict, "report rejoins verdict")

    pc = panic
    need(field("lea", 0x648be00).op_str.startswith("rdi,"), "unwrap site")
    field("call", 0x64df830)
    cleanup = set()
    for pc, off, err in [(sub_error, row, 196), (cash_error, cash_err, 195),
                         (change_error, change_err, 195)]:
        take("mov", f"word ptr {slot(off)}, {hex(err)}")
        take("lea", f"rdi, {slot(off)}")
        cleanup.add(pc if off == change_err else branch("jmp"))
    need(len(cleanup) == 1, "shared release")
    pc, = cleanup
    field("call", joined.OUT)
    need(branch("jmp") == reject, "drop returns None")

    front = set()
    for a, stop, b, end in force.BLOCKS:
        lo, hi = (b, end) if native else (a, stop)
        front.update(k for k in ins if lo <= k < hi)
    need(front.isdisjoint(visited) and front | visited == ins.keys(), "complete partition")
    need(len(front) == 110 and len(visited) == 71, "instruction counts")
    need(sum(ins[k].size for k in visited) == 288 + native, "suffix coverage")
    if verbose:
        print("target" if native else "object", len(code), elf.sha(code), len(ins), "instructions")
        print("post", len(visited), "instructions", sum(ins[k].size for k in visited), "bytes")
        for a, b in [(start, 0x1d9 if native else 0x1de), (0x256, 0x2c5) if native else (0x255, 0x2be)]:
            print("post bytes", hex(a), code[a:b].hex())
        for label, site in zip(("cross", "merge", "panic", "overflow", "release", "reject", "ret"),
                               (cross, merge, panic, overflow, next(iter(cleanup)), reject, ret), strict=True):
            print(label, hex(site + (A if native else 0)))
        print("error slots", row, cash_err, change_err)
        print("fields", [(hex(off), hex(dest), kind) for off, dest, kind in sorted(fields)])
    return sorted(fields)


def controls(code, native):
    # Independent one-bit edits of each branch's target, the stack slots,
    # signed comparison cutoffs, tag tests, panic and cleanup destinations.
    edits = 0
    for pc, i in decode(code).items():
        if any((b <= pc < end if native else a <= pc < stop)
               for a, stop, b, end in force.BLOCKS):
            continue
        for k in [i.disp_offset, i.imm_offset]:
            if not k:
                continue
            bad = bytearray(code)
            bad[pc+k] ^= 1
            try:
                paths(bad, native)
            except ValueError:
                edits += 1
            else:
                raise ValueError(("accepted operand", pc, k))
    need(edits == (44 if native else 46), "operand controls")
    print("operand edits rejected", edits)


def tags():
    # Guard and verdict projections from the two validated dispatches.
    # Values outside the Rust niche are diagnostic only.
    def effects(tag, typed):
        if tag == 2:
            return ("reject",)
        cross, isolated = ((not tag & 1, bool(tag & 1)) if typed else
                           (tag == 0, tag == 1))
        return cross, isolated, tuple((rest & ((tag ^ 1) | other))
                                     for rest in (0, 1) for other in (0, 1))

    for tag in [0, 1, 2, 3, 256, 257, 258, 0xffffffff]:
        a, b = effects(tag, True), effects(tag, False)
        need((a == b) == (tag <= 2), "dispatch domain")
        print("tag", tag, a, b)
    for tag in range(256):
        native = effects(tag, False)
        results = "".join("2" if tag == 2 else str(native[-1][2*(rest >= -100)+(other >= -100)])
                          for rest in range(-101, -98) for other in range(-101, -98))
        need(MATRIX[tag] == f"{tag}\t{results}", "boundary matrix")
    print("2304 threshold controls")


MATRIX = (P.parent/"risk-position-family-115/margin-tag-3916/matrix.tsv").read_text().splitlines()


def verify(t, node, dyn, root, args):
    # Reuse the exact same archive for the prefix, suffix and drops.
    log = StringIO()
    with redirect_stdout(log):
        row = force.check(root, args, t, node, dyn)
    need(log.getvalue() in (P/"force.log").read_text(), "front replay")
    rows, _ = reader.bind_archive(root/"libside.a")
    _, code, refs, _, data = rows[A]
    need(rows[A][:4] == row, "same object")
    raw = t.read(A, t.fde_extent(A))
    obj = ELFFile(BytesIO(data))
    src = paths(code, False, True)
    dst = paths(raw, True, True)
    for r, (off, va, kind), (_, dest, k) in zip(refs[13:18], src, dst, strict=True):
        need((va, kind) == (dest, k), "referent")
        need((r["offset"], r["width"], r["kind"], r["addend"]) ==
             (off, 4, kind, -4), "suffix RELA")
    need("option13unwrap_failed" in refs[14]["symbol"] and
         refs[15]["symbol"] == ".text."+rows[joined.OUT][0], "unwrap/drop")
    need(refs[16]["symbol"] == refs[11]["symbol"] and
         refs[17]["symbol"] == refs[12]["symbol"], "both reports")
    loc = obj.get_section_by_name(refs[13]["symbol"])
    r, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
    sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    n, line, col = struct.unpack_from("<QII", loc.data(), 8)
    off = sym["st_value"]+r["r_addend"]
    path = obj.get_section(sym["st_shndx"]).data()[off:off+n]
    need((r["r_offset"], r["r_info_type"]) == (0, 1) and path.endswith(b"/side.rs"), "ABS64")
    need((line, col) == (155, 49) and len(loc.data()) == 24, "object panic site")
    site = 0x648be00
    name = b"l1/src/clearinghouse/position.rs"
    need(elf.rodata(t, site, 24) == struct.pack("<QQII", 0, len(name), 204, 57)
         and elf.rodata(t, dyn[site], len(name)) == name, "panic Location")
    print("position unwrap", "side.rs", line, col, name.decode(), 204, 57)
    log = StringIO()
    with redirect_stdout(log):
        joined.compare(t, node, data, {v: rows[v][:3] for v in (joined.OUT, joined.IO, joined.INNER)})
    print("drop checks", elf.sha(log.getvalue().encode()))
    controls(code, False)
    controls(raw, True)


def main():
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    args = events.deps()
    tags()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        a, b = StringIO(), StringIO()
        for name, log in [("one", a), ("two", b)]:
            with redirect_stdout(log):
                verify(t, node, dyn, Path(tmp)/name, args)
        need(a.getvalue() == b.getvalue(), "two builds")
        print(a.getvalue(), end="")
    print("two builds agree, 26 caller fields, unequal extents")


if __name__ == "__main__":
    main()
