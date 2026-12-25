"""Link two small Rust enum tables at independent #115 basic-block placements.

Only full, unmodified PC32 data sections are compared. The linker script places
each arm by its effects, before reading any matching node data words. It does
not try to reproduce the code of the surrounding functions.
"""
from itertools import permutations
from pathlib import Path
import struct
import subprocess
import tempfile

import iced_x86 as x86
from iced_x86 import Mnemonic as M, OpKind as K

import objects
from byte_progress import digest, require
from elf_index import sections

FUNCTIONS = (0x23ebea0, 0x23f0a80, 0x5901dd0, 0x5905cf0, 0x5909b30, 0x590da50)


def first(seq, op, limit):
    return next(i for i, t in enumerate(seq[:limit]) if t.mnemonic == op)


def dispatch(seq):
    lea, load, add = seq[:3]
    reg = load.op0_register
    require(lea.mnemonic == M.LEA and lea.is_ip_rel_memory_operand
            and load.mnemonic == M.MOVSXD and load.memory_base == lea.op0_register
            and load.memory_index_scale == 4 and load.memory_displacement == 0
            and x86.MemorySizeExt.size(load.memory_size) == 4
            and add.mnemonic == M.ADD and add.op0_register == reg
            and add.op1_register == load.memory_base, "indexed signed table")
    j = first(seq, M.JMP, 12)
    require(seq[j].op0_kind == K.REGISTER and seq[j].op0_register == reg
            and all(t.mnemonic == M.MOV and t.op0_register != reg for t in seq[3:j]),
            "indexed indirect branch")
    return j + 1


def tif_arms(seq):
    # The immediate path sets a one-byte flag and rejects when !crosses.
    one = seq[0]
    require(one.mnemonic == M.MOV and one.op1_kind == K.IMMEDIATE8
            and one.immediate8 == 1, "immediate flag")
    nz = first(seq, M.JNE, 5)
    entry = first(seq, M.JMP, 9) + 1
    condition = seq[nz-1]
    require(condition.mnemonic in (M.CMP, M.TEST) and entry > nz
            and any(t.mnemonic == M.LEA and t.memory_displacement == 8
                    for t in seq[nz+1:entry])
            and seq[entry-1].op0_kind == K.NEAR_BRANCH64, "immediate rejection")
    # Same condition, opposite sense. The crossing post-only path gets
    # the BBO words and uses the +6 rejection. The other path joins GTC.
    require(str(seq[entry]) == str(condition) and seq[entry+1].mnemonic == M.JE,
            "post-only predicate")
    j = entry + first(seq[entry:], M.JMP, 23)
    body = seq[entry+2:j]
    require(seq[entry+1].near_branch_target == seq[j].next_ip
            and sum(t.mnemonic == M.CALL for t in body) == 2
            and any(t.mnemonic == M.LEA and t.memory_displacement == 6 for t in body),
            "post-only branch")
    zero = seq[j+1]
    require(((zero.mnemonic == M.MOV and zero.op1_kind == K.IMMEDIATE32
              and zero.immediate32 == 0 and zero.op0_kind == K.MEMORY)
             or (zero.mnemonic == M.XOR and zero.op0_register == zero.op1_register))
            and zero.next_ip == seq[nz].near_branch_target, "GTC continuation")
    return dict(immediate=one.ip, post_only=seq[entry].ip, gtc=zero.ip), zero.next_ip


def maker_arms(seq):
    starts = {}
    cursor = 0
    for label, tag, offset in [("status", 2, 28), ("reduce", 10, 32), ("self_trade", 9, 32)]:
        starts[label] = seq[cursor].ip
        i = next(i for i in range(cursor, cursor+35)
                 if seq[i].mnemonic == M.MOV and seq[i].op0_kind == K.MEMORY
                 and seq[i].op1_kind == K.IMMEDIATE8)
        store = seq[i]
        copied = {t.memory_displacement for t in seq[cursor:i] if t.op1_kind == K.MEMORY}
        require(store.memory_displacement == offset and store.immediate8 == tag
                and store.memory_index_scale == (1 if tag == 2 else 8)
                and copied.issuperset({0xf0, 0xf8, 0x108}), f"{label} tag and owner copy")
        if tag == 2:
            inc, save, jump_status = seq[i+1:i+4]
            require(inc.mnemonic == M.INC and save.mnemonic == M.MOV
                    and save.op1_register == inc.op0_register
                    and jump_status.mnemonic == M.JMP, "status length")
            cursor = i+4
        elif tag == 10:
            jump_cancel = seq[i+1]
            require(jump_cancel.mnemonic == M.JMP, "cancellation branch")
            cursor = i+2
        else:
            inc, save = seq[i+1:i+3]
            require(inc.mnemonic == M.INC and save.mnemonic == M.MOV
                    and save.op1_register == inc.op0_register
                    and inc.ip == jump_cancel.near_branch_target
                    and save.next_ip == jump_status.near_branch_target,
                    "shared cancellation length")
            cursor = i+3
    j = cursor + first(seq[cursor:], M.INC, 38)
    push, inc, save = seq[j-1:j+2]
    require(push.mnemonic == M.MOV and push.op0_kind == K.MEMORY
            and push.memory_index_scale == 8 and push.memory_index == inc.op0_register
            and save.mnemonic == M.MOV and save.memory_displacement == 16
            and save.op1_register == inc.op0_register
            and any(t.mnemonic == M.CMP for t in seq[j+2:j+5]), "owner list append")
    # Skip enters at the comparison of remaining quantities, including a
    # reload of its direct operand if present. A restore of the pushed id
    # register on the vector path is not part of this comparison.
    compare = j+2+first(seq[j+2:], M.CMP, 3)
    entry = compare
    if compare > j+2:
        reload = seq[compare-1]
        require(reload.mnemonic == M.MOV and reload.op1_kind == K.MEMORY
                and reload.op0_register == seq[compare].op0_register,
                "comparison input")
        entry -= 1
    for restore in seq[j+2:entry]:
        require(restore.mnemonic == M.MOV and restore.op0_register == push.op1_register
                and restore.memory_base == x86.Register.RSP, "restored id register")
    starts["skip"] = seq[entry].ip
    return starts, seq[compare].next_ip


def placements(groups, direct):
    # Only code and the LEA destinations enter here. In particular placement
    # is not obtained by unpacking displacements from any #115 jump table.
    code = {f: list(insns.values()) for rows in groups.values() for f, _, insns, _, _ in rows}
    for f in FUNCTIONS:
        seq = code[f]
        by_ip = {t.ip: j for j, t in enumerate(seq)}
        references = {}
        for a, uses in direct.items():
            for g, ins, _, _ in uses:
                if g != f or ins.mnemonic != M.LEA:
                    continue
                j = by_ip[ins.ip]
                if j+1 < len(seq) and seq[j+1].mnemonic == M.MOVSXD:
                    k = j+dispatch(seq[j:j+12])
                    references.setdefault(a, []).append((ins.ip, k))
        a, b = sorted(references)
        require(b == a+20 and len(references[a]) == 1 and len(references[b]) == 2,
                f"{f:#x} table uses")
        for base, symbol, analyze in [(a, "route_tif", tif_arms), (b, "route_maker", maker_arms)]:
            uses = sorted(references[base])
            _, start = uses[-1]
            roles, end = analyze(seq[start:start+128])
            require(set(roles.values()).issubset(by_ip) and end in by_ip, "arm outside FDE")
            yield f, symbol, base, roles, [(ip, seq[k].ip) for ip, k in uses], end


def source_role(obj, idx, symbol):
    # Match role names to the actual optimized Rust blocks, without relying on
    # block numbering or on the order of either table.
    seq = list(x86.Decoder(64, obj.body(idx)))
    links = [obj.syms[s][3] for _, typ, s, add in obj.rela(idx)
             if typ == 4 and add == -4]
    if symbol == "route_tif":
        if links:
            dest, = links
            name = obj.secs[dest][0]
            role, = [key for key in ("immediate", "post_only") if key in name]
            return role
        require(seq[0].mnemonic == M.MOV and seq[0].op0_kind == K.MEMORY
                and seq[0].op1_kind == K.IMMEDIATE16 and seq[0].immediate16 == 0,
                "GTC immediate zero")
        return "gtc"
    if not links:
        require(seq[-1].mnemonic == M.RET and all(t.mnemonic == M.POP for t in seq[:-1]),
                "skip returns")
        return "skip"
    require(seq[-1].mnemonic == M.JMP and len(links) == 2, "vector push branch")
    tag, = [(t.memory_displacement, t.immediate8) for t in x86.Decoder(64, obj.body(links[-1]))
            if t.mnemonic == M.MOV and t.op0_kind == K.MEMORY and t.op1_kind == K.IMMEDIATE8]
    return {(28, 2): "status", (32, 10): "reduce", (32, 9): "self_trade"}[tag]


def linked(file, obj, symbol, base, roles):
    name = ".rodata." + symbol
    table, = [i for i, sec in enumerate(obj.secs) if sec[0] == name]
    n = {"route_tif": 5, "route_maker": 4}[symbol]
    require(obj.body(table) == bytes(n*4) and obj.secs[table][2] == objects.ALLOC
            and len(obj.rela(table)) == n, "raw rustc jump table")
    arm_sections, cells = {}, []
    for i, (off, typ, sym, add) in enumerate(obj.rela(table)):
        _, target_type, _, idx, value, _ = obj.syms[sym]
        section = obj.secs[idx][0]
        require(off == add == i*4 and typ == 2 and target_type == 3 and value == 0
                and section.startswith(".text." + symbol + "."), "arm section relocation")
        role = source_role(obj, idx, symbol)
        require(arm_sections.setdefault(role, section) == section, "ambiguous source arm")
        cells.append(dict(field=off, addend=add, section=section, role=role,
                          destination=hex(roles[role])))
    require(arm_sections.keys() == roles.keys(), "missing arm")
    lines = ["SECTIONS {", f".cases {base:#x} : {{ *({name}) }}"]
    for role, address in sorted(roles.items(), key=lambda p: p[1]):
        lines.append(f".arm_{role} {address:#x} : {{ *({arm_sections[role]}) }}")
    # No executable is run. Standard allocation and panic helpers referenced by
    # unused code aren't linked. No data cell references those symbols.
    lines += [".text ALIGN(4096) : { *(.text*) }", ".rodata : { *(.rodata*) }",
              ".got ALIGN(4096) : { *(.got*) }",
              "/DISCARD/ : { *(.eh_frame*) *(.gcc_except_table*) }", "}"]
    with tempfile.TemporaryDirectory(dir=file.parent) as tmp:
        temp = Path(tmp)
        (temp/"layout.ld").write_text("\n".join(lines)+"\n")
        subprocess.run(["ld", "--unresolved-symbols=ignore-all", "-T", "layout.ld",
                        "-o", "model", file.resolve()], cwd=temp, check=True)
        elf = (temp/"model").read_bytes()
        sec = {r["name"]: r for r in sections(elf)}
    cases = sec[".cases"]
    require(cases["size"] == 4*n and cases["address"] == base
            and all(sec[".arm_"+key]["address"] == addr for key, addr in roles.items()),
            "linker addresses")
    body = elf[cases["offset"]:cases["offset"]+4*n]

    def relocate(layout):
        return b"".join(struct.pack("<i", layout[c["role"]] + c["addend"] - (base+c["field"]))
                        for c in cells)
    require(body == relocate(roles), "independent S+A-P reconstruction")
    rejected = 0
    for ordering in permutations(roles.values()):
        other = dict(zip(roles, ordering))
        if other != roles:
            require(relocate(other) != body, "role interchange escaped")
            rejected += 1
    return body, cells, rejected


def tables(out, node, groups, direct):
    rows = {}
    file = out/"dispatch.o"
    obj, = objects.load([file])
    for f, symbol, base, roles, uses, end in placements(groups, direct):
        body, cells, rejected = linked(file, obj, symbol, base, roles)
        require(node.section(base) == node.section(base+len(body)-1) == ".rodata"
                and node.read(base, len(body)) == body, f"linked dispatch {base:#x}")
        sites = [dict(consumer=hex(f), ip=hex(ip), branch_end=hex(stop),
                      raw=node.read(ip, stop-ip).hex()) for ip, stop in uses]
        start = uses[-1][1]
        details = dict(method="arm-placement", kind="dispatch", symbol=symbol,
                       object=file.name, section=".rodata."+symbol,
                       arm_span=[hex(start), hex(end)],
                       arm_span_sha256=digest(node.read(start, end-start)), sites=sites,
                       cells=cells, rejected_permutations=rejected)
        rows[base, len(body)] = ((False, 0), body, details)
    require(len(rows) == len(FUNCTIONS)*2, "dispatch coverage")
    return rows
