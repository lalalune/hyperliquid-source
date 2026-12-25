"""Static path constraints for the two persisted-code DEFAULT reads."""
import csv
import json
import struct

from compiler import (BASE, CALLBACK, CELL, CELL_NAME, CELL_RAW, CLEAN, DEC, HASH, INIT, INNER,
                      ONCE, OUTER, SET, STATIC, f, require, sha, via_rip)
from bindings import direct, verify_ops  # noqa: E402
from methods import reachable_except  # noqa: E402

PLACED = BASE / "RE-009-i3910-journal-placement"
MORE = BASE / "RE-009-i3910-journal-more"
PRIOR = BASE / "RE-009-i3910-evm-receivers"
INTEGRATION = BASE / "RE-009-i3910-storage-integration"
JEM = BASE / "RE-002-node115-jemalloc-source-link"
GOT = 0x64E6C78
KECCAK_EMPTY = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


def guards(g, must):
    """Prove every path to the specified instruction traverses a required edge."""
    a = g.start
    out = {}
    for (src, dst), nodes in must.items():
        require(a+dst in g.succ[a+src], "guard edge")
        left = reachable_except(g, {(a+src, a+dst)})
        require(all(a+x in g.live and a+x not in left for x in nodes), "guard bypass")
        out[f"{src:#x}->{dst:#x}"] = list(map(hex, nodes))
    return out


def origins(g, uses):
    for (off, reg), wanted in uses.items():
        actual = g.definitions(g.start+off, reg)[0]
        require(actual == [(g.start+p if p else 0, r) for p, r in wanted], f"{off:#x} {reg}")


def unwind(g, edges):
    require({(a-g.start, b-g.start) for a, b in g.exceptional} == set(edges), "landing pads")
    return [[hex(a), hex(b)] for a, b in edges]


def rows(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def prior(b):
    proof = json.loads((PLACED / "comparison.json").read_text())
    row, = [r for r in proof["records"] if r["start"] == hex(DEC)]
    p, n = row["offset"], row["length"]
    raw = b.image.body(DEC, n)
    require(proof["artifact_sha256"] == f.u.SHA256 and n == 834 and
            (PLACED / "placed.bin").read_bytes()[p:p+n] == raw and
            row["target_sha256"] == sha(raw), "placed decoder")
    src, = [r for r in json.loads((MORE / "records.json").read_text()) if r["bytes"] == n]
    fields = [r for r in src["fields"] if r["class"] == "cell"]
    require([r["offset"] for r in fields] == [0x81, 0x2CD] and
            all((r["compiled"]["cell"], r["to"], r["delta"], r["kind"]) ==
                (CELL_NAME, hex(CELL), 0, 9) for r in fields), "two compiler fields")
    image = json.loads((MORE / "default.json").read_text())
    require(image == dict(name=CELL_NAME, raw=CELL_RAW.hex(), start=hex(CELL)), "initial image")
    users = [r for r in rows(INTEGRATION / "cells.tsv") if r["object"] == hex(CELL)]
    require(len(users) == 2, "all Storage users")
    for r, compiler in zip(users, fields, strict=True):
        field = int(r["field"], 16)
        require((r["start"], r["compiler_symbol"], r["offset"], field) ==
                (hex(DEC), CELL_NAME, "0", compiler["offset"]), "integration identity")
        ins = next(i for i in b.decode(DEC) if i.address == int(r["pc"], 16))
        require(ins.mnemonic == r["instruction"] == "mov" and ins.address+ins.disp_offset == DEC+field
                and via_rip(ins) == GOT and b.rela[GOT] == (8, CELL), "GOT operand")
        original, = [q for q in row["fields"] if q["offset"] == field]
        require((original["referent"], original["destination"], original["linked_bytes"]) ==
                (hex(CELL), hex(GOT), ins.bytes.hex()), "prior placement")
    bounds = [r for r in rows(PRIOR / "bounds.tsv") if r["start"] == hex(DEC) and r["kind"] == "fixed"]
    require([(int(r["pc"], 16)-DEC, r["targets"]) for r in bounds] ==
            [(0xBC, "0x161bce0"), (0x30B, "0x161bce0")], "inherited empty decoder bound")
    require(b.rela[0x6403FC0+32] == (8, 0x161BCE0) and
            b.image.body(0x161BCE0, 1) == b"\xc3", "empty input Bytes drop")
    return dict(uses=users, got=hex(GOT), image=image, decoder_sha256=sha(raw), inherited=bounds)


def decoder(b):
    g = f.Flow(b, DEC)
    direct(g, 0x18, 0x31A0A10)
    direct(g, 0x2D1, INIT)
    direct(g, 0x310, 0x1680CAB)
    direct(g, 0x337, 0x63F0A50)
    verify_ops(g, {
        0xD: "mov rbx, rdi", 0x10: "mov rdi, rsp", 0x13: "mov edx, 1",
        0x27: "mov r14, qword ptr [rsp + 0x18]", 0x31: "cmp dword ptr [rsp], 1",
        0x35: "jne 0x391656b", 0x4B: "cmp r14, 2", 0x4F: "jae 0x39165e7",
        0x71: "test r14, r14", 0x74: "jne 0x39165f2", 0x76: "lea r14, [rsp + 0x98]",
        0x85: "mov eax, dword ptr [r15 + 8]", 0x89: "test eax, eax", 0x8B: "jne 0x39167ea",
        0x91: "mov rax, qword ptr [r15]", 0x94: "lock inc qword ptr [rax]", 0x98: "jle 0x391680b",
        0x9E: "mov r15, rax", 0xBF: "mov rax, r15", 0xC2: "jmp 0x39167aa",
        0x28A: "mov qword ptr [rbx + 8], rax", 0x28E: "mov byte ptr [rbx], 9",
        0x291: "mov rax, rbx", 0x2D6: "jmp 0x39165b1", 0x2ED: "mov rbx, rax",
        0x30E: "jmp 0x3916854", 0x334: "mov rdi, rbx"})
    require(g.ins[DEC+0x2EB].mnemonic == "ud2" and g.ins[DEC+0x2CA].op_str.startswith("rdi, "),
            "increment trap and cold argument")
    origins(g, {(0x91, "r15"): [(0x7E, "r15")], (0x94, "rax"): [(0x91, "rax")],
                (0xBF, "r15"): [(0x91, "rax")], (0x2D1, "rdi"): [(0x2CA, "rdi")],
                (0xBC, "r14"): [(0x76, "r14")], (0x30B, "r14"): [(0x76, "r14")]})
    require(g.pred[DEC+0x91] == {DEC+0x8B, DEC+0x2D6}, "exact join")
    for off, call in ((0xA1, 0xBC), (0x2F0, 0x30B)):
        verify_ops(g, {off: "mov rax, qword ptr [rsp + 0x80]", off+8: "mov rsi, qword ptr [rsp + 0x88]",
                       off+16: "mov rdx, qword ptr [rsp + 0x90]", off+24: "mov rdi, r14",
                       call: "call qword ptr [rax + 0x20]"})
        for k in (0, 8, 16, 24):
            require(g.spills(DEC+off+k, 0x80+k)[0] == [DEC+0x51+k], "same input spill")
    cut = guards(g, {(0x35, 0x4B): [0x7E], (0x4F, 0x51): [0x7E],
                     (0x74, 0x76): [0x7E, 0x2CA, 0x91, 0xBC, 0x30B],
                     (0x8B, 0x2CA): [0x2D1, 0x30B], (0x2D1, 0x2ED): [0x30B],
                     (0x98, 0x9E): [0xBC, 0xBF]})
    return dict(guards=cut, landing=unwind(g, [(0x18B, 0x329), (0x2D1, 0x2ED), (0x2E5, 0x316),
                                              (0x30B, 0x310), (0x31C, 0x323), (0x32F, 0x33C)]))


def adapter(b, a):
    g = f.Flow(b, a)
    common = {3: "test eax, eax", 5: f"jne {a+8:#x}", 8: "sub rsp, 0x28"}
    if a == INIT:
        table, off, call = OUTER, 0x29, 0x3A
        check = {0: "mov eax, dword ptr [rdi + 8]", 0xC: "lea rax, [rsp + 0x18]",
                 0x11: "mov qword ptr [rax], rdi", 0x14: "add rdi, 8",
                 0x18: "lea rcx, [rsp + 0xf]", 0x1D: "mov qword ptr [rax + 8], rcx",
                 0x21: "lea rdx, [rsp + 0x10]", 0x26: "mov qword ptr [rdx], rax"}
    else:
        table, off, call = HASH, 0x2D, 0x3E
        check = {0: "mov eax, dword ptr [rdi + 0x20]", 0xC: "lea rax, [rsp + 0x10]",
                 0x11: "mov qword ptr [rax], rsi", 0x14: "mov qword ptr [rax + 8], rdi",
                 0x18: "add rdi, 0x20", 0x1C: "lea rcx, [rsp + 7]",
                 0x21: "mov qword ptr [rax + 0x10], rcx",
                 0x25: "lea rdx, [rsp + 8]", 0x2A: "mov qword ptr [rdx], rax"}
    verify_ops(g, {**common, **check, call-3: "push 1", call-1: "pop rsi", call+6: "add rsp, 0x28"})
    require(via_rip(g.ins[a+off]) == table and g.ins[a+off].op_str.startswith("rcx, ") and
            g.ins[a+7].mnemonic == "ret" and not g.exceptional, "forced Once adapter")
    direct(g, call, ONCE)
    return dict(adapter=hex(a), table=hex(table), guards=guards(g, {(5, 8): [off, call]}))


def once(b):
    g = f.Flow(b, ONCE)
    verify_ops(g, {
        0x11: "mov qword ptr [rbp - 0x50], rcx", 0x15: "mov qword ptr [rbp - 0x48], rdx",
        0x19: "mov rbx, rdi", 0x1C: "mov eax, dword ptr [rdi]", 0x22: "test esi, esi",
        0x24: "je 0x5c87e79", 0x38: "jmp 0x5c87d9d",
        0x40: "or edx, 1", 0x43: "lock cmpxchg dword ptr [rbx], edx", 0x47: "je 0x5c87e28",
        0x4D: "mov ecx, eax", 0x4F: "and ecx, 3", 0x52: "mov edx, eax", 0x54: "and edx, 4",
        0x57: "lea esi, [rcx - 2]", 0x5A: "cmp esi, 2", 0x5D: "jb 0x5c87d90",
        0x5F: "cmp ecx, 1", 0x62: "jne 0x5c87e6a", 0x68: "mov r12d, eax",
        0x6B: "test edx, edx", 0x6D: "jne 0x5c87dcf", 0x6F: "or r12d, 4",
        0x73: "mov eax, 1", 0x78: "lock cmpxchg dword ptr [rbx], r12d",
        0x7D: "jne 0x5c87d9d", 0x7F: "mov qword ptr [rbp - 0x40], 0",
        0x90: "mov eax, dword ptr [rbx]", 0x92: "cmp eax, r12d", 0x95: "jne 0x5c87e21",
        0xA5: "mov dword ptr [rsp], 0xffffffff", 0xAC: "mov edi, 0xca", 0xB1: "mov rsi, rbx",
        0xB4: "mov edx, 0x89", 0xB9: "mov ecx, r12d", 0xBC: "xor r9d, r9d",
        0xC1: "call r14", 0xC9: "call r15", 0xCC: "cmp dword ptr [rax], 4", 0xCF: "je 0x5c87de0",
        0xD1: "mov eax, dword ptr [rbx]", 0xD3: "jmp 0x5c87d9d", 0xD8: "cmp ecx, 2",
        0xDB: "sete dl", 0xDE: "mov dword ptr [rbp - 0x40], 0", 0xE5: "mov byte ptr [rbp - 0x3c], dl",
        0xE8: "lea rsi, [rbp - 0x40]", 0xEC: "mov rdi, qword ptr [rbp - 0x48]",
        0xF0: "mov rax, qword ptr [rbp - 0x50]", 0xF4: "call qword ptr [rax + 0x20]",
        0xF7: "mov eax, dword ptr [rbp - 0x40]", 0xFA: "xchg dword ptr [rbx], eax",
        0xFC: "test al, 4", 0xFE: "je 0x5c87e6a", 0x1EF: "mov eax, 2",
        0x1F4: "xchg dword ptr [rbx], eax", 0x1F6: "test al, 4", 0x1F8: "je 0x5c87f64"})
    for base in (0x100, 0x1FA):
        verify_ops(g, {base: "mov edi, 0xca", base+5: "mov rsi, rbx",
                       base+8: "mov edx, 0x81", base+13: "mov ecx, 0x7fffffff"})
        direct(g, base+20, "syscall")
    direct(g, 0x217, 0x63F0A50)
    origins(g, {(0xF4, "rax"): [(0xF0, "rax")], (0xF4, "rdi"): [(0xEC, "rdi")],
                (0xF4, "rsi"): [(0xE8, "rsi")], (0xFA, "rbx"): [(0, "rdi")]})
    for off, name in ((0x2A, "syscall"), (0x31, "__errno_location")):
        require(b.rela[via_rip(g.ins[ONCE+off])] == (6, name), "wait import")
    live = reachable_except(g, {(ONCE+0x24, ONCE+0x129)})
    require(not any(0x129 <= x-ONCE < 0x1EC for x in live) and
            {x-ONCE for x in live if g.ins[x].mnemonic == "ret"} == {0x128}, "force excludes panic arm")
    require(all("rsi" not in {f.register(i, r) for r in i.regs_access()[0]}
                for a in (CALLBACK, SET) for i in b.decode(a)
                if i.address-a < (0x20 if a == CALLBACK else 0x30)), "OnceState not consumed")
    return dict(force_instructions=len(live), landing=unwind(g, [(0xF4, 0x1EC)]),
                guards=guards(g, {(0xF4, 0xF7): [0xFA], (0xF4, 0x1EC): [0x1F4, 0x217]}))


def transfers(g, first, stop, source, target):
    """Only a straight block of 16-byte compiler copies. No memory contents are read."""
    lane, pairs = {}, []
    for i in g.code[g.ix[g.start+first]:g.ix[g.start+stop]]:
        require(i.mnemonic in ("movups", "movaps"), "pure SIMD copy")
        dst, src = i.operands
        require(dst.size == src.size == 16, "lane width")
        if dst.type == f.REG:
            require(src.type == f.MEM and not src.mem.index and
                    f.register(i, src.mem.base) == source, "copy source")
            lane[dst.reg] = src.mem.disp
        else:
            require(src.type == f.REG and dst.type == f.MEM and not dst.mem.index
                    and f.register(i, dst.mem.base) == target, "copy destination")
            pairs.append((lane.pop(src.reg), dst.mem.disp))
    require(not lane, "unconsumed copy")
    return sorted(pairs)


def packed(b):
    g, setter = f.Flow(b, CALLBACK), f.Flow(b, SET)
    verify_ops(g, {
        0xA: "mov rax, qword ptr [rdi]", 0xD: "mov rbx, qword ptr [rax]",
        0x10: "mov qword ptr [rax], 0", 0x17: "test rbx, rbx", 0x1A: "je 0x43501bf",
        0x27: "mov qword ptr [rsp + 8], rax", 0x33: "mov qword ptr [rsp + 0x10], rax",
        0x38: "mov qword ptr [rsp + 0x18], 1", 0x41: "mov qword ptr [rsp + 0x20], 0",
        0x4A: "xorps xmm0, xmm0", 0x4D: "movaps xmmword ptr [rsp + 0xd0], xmm0",
        0x55: "mov dword ptr [rsp + 0xcc], 3", 0x67: "movups xmmword ptr [rsp + 0x39], xmm0",
        0x73: "movups xmmword ptr [rsp + 0x29], xmm0", 0x78: "mov byte ptr [rsp + 0x28], 1",
        0x7D: "mov eax, dword ptr [rsp + 0xcc]", 0x84: "test eax, eax", 0x86: "jne 0x43501cc",
        0x8C: "mov eax, dword ptr [rsp + 0xcc]", 0x93: "mov dword ptr [rsp + 0xa0], eax",
        0xDB: "mov qword ptr [rsp + 0x28], 1", 0xE4: "mov qword ptr [rsp + 0x30], 1",
        0xED: "mov qword ptr [rsp + 0x38], 0", 0xF6: "mov qword ptr [rsp + 0x40], 1",
        0xFF: "mov qword ptr [rsp + 0x78], 0", 0x108: "mov byte ptr [rsp + 0xa4], 0",
        0x110: "mov edi, 0x80", 0x11B: "test rax, rax", 0x11E: "je 0x43501e8",
        0x171: "mov qword ptr [rbx], rax", 0x18C: "lea r14, [rsp + 0x20]",
        0x191: "lea rdi, [rsp + 0xac]", 0x199: "lea rsi, [rsp + 0x28]", 0x1A3: "jmp 0x43500cc"})
    require([via_rip(g.ins[CALLBACK+k]) for k in (0x20, 0x2C, 0x60, 0x6C)] ==
            [STATIC, 0x4376FD, 0x4585B0, 0x4585A0], "static words")
    require(b.read(".rodata", 0x4376FD, 1) == b"\x00" and
            b.read(".rodata", 0x4585A0, 32) == KECCAK_EMPTY, "STOP and empty hash")
    verify_ops(setter, {
        1: "mov rdx, qword ptr [rdi]", 4: "mov rcx, qword ptr [rdx]", 7: "mov rax, qword ptr [rdx + 8]",
        0xB: "mov qword ptr [rdx], 0", 0x12: "test rcx, rcx", 0x15: "je 0x4350020",
        0x17: "test byte ptr [rcx], 1", 0x1A: "mov byte ptr [rcx], 0", 0x1D: "je 0x435002d"})
    direct(setter, 0x37, 0x1680C10)
    direct(setter, 0x44, 0x1680C10)
    origins(g, {(0x171, "rax"): [(0x115, "rax")], (0x171, "rbx"): [(0xD, "rbx")]})
    for h in (g, setter):
        require(all((0, "rsi") not in h.definitions(i.address, "rsi")[0] for i in h.code
                    if i.address in h.live and "rsi" in {f.register(i, r) for r in i.regs_access()[0]}),
                "callbacks never consult the incoming poison flag")
    # A fresh hash cell at +0xac has state 3 at +0xcc. Its payload starts at +0xac.
    hcopy = transfers(setter, 0x1F, 0x2E, "rcx", "rax")
    stack = transfers(g, 0x9A, 0xDB, "rsp", "rsp")
    heap = transfers(g, 0x124, 0x171, "rsp", "rax")
    require(hcopy == [(1, 0), (17, 16)] and stack == [(8, 0x58), (0x18, 0x68), (0xAC, 0x80),
            (0xBC, 0x90), (0xD0, 0x48)] and heap == [(0x28+n, n) for n in range(0, 128, 16)],
            "all Arc fields including two hash halves")
    # At this point only the trailing alignment bytes are unknown.
    words = [1, 1, 0, 1, 0, 0, STATIC, 0x4376FD, 1, 0, 0]
    known = struct.pack("<11Q", *words) + KECCAK_EMPTY + bytes(5)
    require(len(known) == 0x7D, "payload extent")
    return dict(outer=guards(g, {(0x1A, 0x20): [0x19E, 0x115, 0x171], (0x11E, 0x124): [0x171],
                                  (0x171, 0x174): [0x17E]}),
                nested=guards(setter, {(0x15, 0x17): [0x2B], (0x1D, 0x1F): [0x2B],
                                       (0x2B, 0x2E): [0x2F]}),
                hash_copy=hcopy, stack_copy=stack, heap_copy=heap, words=words,
                known_link_time_prefix=known.hex(), unclaimed_padding=[0x7D, 0x80])


def cleanup(b):
    g, drop = f.Flow(b, CALLBACK), f.Flow(b, CLEAN)
    verify_ops(g, {
        0x1A8: "mov edi, 8", 0x1AD: "mov esi, 0x80", 0x1BD: "mov eax, dword ptr [rsp + 0xcc]",
        0x1C4: "lea ecx, [rax - 2]", 0x1C7: "cmp ecx, 2", 0x1CA: "jb 0x4350210",
        0x1CC: "test eax, eax", 0x1CE: "jne 0x4350227", 0x1D0: "mov rax, qword ptr [rsp + 8]",
        0x1D5: "mov rsi, qword ptr [rsp + 0x10]", 0x1DA: "mov rdx, qword ptr [rsp + 0x18]",
        0x1DF: "mov rdi, r14", 0x1E2: "call qword ptr [rax + 0x20]", 0x1E5: "jmp 0x4350255",
        0x20B: "lea rdi, [rsp + 0x28]", 0x215: "mov rdi, rbx"})
    for off, dest in [(0x115, 0x6355830), (0x186, 0x1680C10), (0x19E, INNER), (0x1B2, 0x141E251),
                      (0x1FA, 0x1680E80), (0x202, 0x1680CAB), (0x210, CLEAN),
                      (0x218, 0x63F0A50), (0x21D, 0x1680CAB)]:
        direct(g, off, dest)
    verify_ops(drop, {
        4: "mov rbx, rdi", 7: "mov rax, qword ptr [rdi + 0x30]", 0xB: "mov rsi, qword ptr [rdi + 0x38]",
        0xF: "add rdi, 0x48", 0x13: "mov rdx, qword ptr [rbx + 0x40]",
        0x17: "call qword ptr [rax + 0x20]", 0x1A: "mov rsi, qword ptr [rbx + 0x10]",
        0x1E: "test rsi, rsi", 0x21: "jle 0x4357bbf", 0x2F: "mov eax, dword ptr [rbx + 0x78]",
        0x3A: "test eax, eax", 0x3C: "jne 0x4357bd6"})
    require(b.rela[STATIC+32] == (8, 0x43BDFC0) and b.image.body(0x43BDFC0, 1) == b"\xc3",
            "constructed STOP Bytes drop")
    linked = json.loads((JEM / "linked-comparison.json").read_text())
    require(linked["target_sha256"] == f.u.SHA256, "jemalloc target")
    alloc, = [r for r in linked["records"] if r["start"] == 0x6355830]
    require(alloc["builds"][0]["symbol"] == "_rjem_malloc" and
            alloc["sha256"] == sha(b.image.body(alloc["start"], alloc["end"]-alloc["start"])),
            "actual allocator")
    route = [(0x141E251, 13, 0x5C827A0), (0x5C827A0, 13, 0x5C9AF00),
             (0x5C9AF00, 0x14, 0x5C78370), (0x5C78370, 4, 0x5C81140)]
    for pc, off, dest in route:
        direct(f.Flow(b, pc), off, dest)
    hook = f.Flow(b, 0x5C81140)
    verify_ops(hook, {7: "mov rcx, qword ptr [rax]", 0xA: "test rcx, rcx", 0xD: "jne 0x5c81156",
                      0x24: "call rcx"})
    require([b.rela[via_rip(hook.ins[hook.start+o])] for o in (0, 15)] ==
            [(8, 0x64FFFB8), (8, 0x5C9AD9A)], "hook and fallback")
    direct(hook, 0x26, 0x5C9B050)
    return dict(allocator=alloc["builds"][0]["symbol"], allocator_sha256=alloc["sha256"],
                oom_route=[[hex(n) for n in row] for row in route], open_hook=hex(0x64FFFB8),
                outer=unwind(g, [(0x19E, 0x1BA), (0x1B2, 0x208), (0x1E2, 0x202),
                                 (0x1FA, 0x202), (0x210, 0x21D)]),
                partial=unwind(drop, [(0x17, 0x5F), (0xA1, 0xA9)]),
                cuts=guards(g, {(0x19E, 0x1BA): [0x1E2], (0x1B2, 0x208): [0x210]}))
