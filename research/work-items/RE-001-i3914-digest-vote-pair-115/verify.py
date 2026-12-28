"""Offline RE-001 #3914 tracker comparison for both Linux node #115 copies."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

TWINS = (0x28AEAC0, 0x28B2F10)
VARIABLE = {
    0x1055: (0x2DB8200, 0x2DB1860), 0x1062: (0x24217D0, 0x2421C00),
    0x117F: (0x2DBC990, 0x2DB3C90), 0x118C: (0x2424880, 0x2423760),
    0x16CD: (0x2366E20, 0x2376960),
}
COMMON = {0x718: 0x23874C0, 0x965: 0x238D1B0, 0xB45: 0x238D1B0,
          0xD35: 0x238D1B0, 0xED5: 0x238D1B0, 0x11B5: 0x28A9DB0,
          0x11FE: 0x2DC0820, 0x124D: 0x2DC0DF0, 0x1276: 0x28A9DB0}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def decode(body):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = {i.address: i for i in decoder.disasm(body, 0)}
    require(sum(i.size for i in code.values()) == len(body), "decode")
    return code


def twins(bodies):
    a, b = map(decode, bodies)
    require(len(a) == len(b) == 1276 and a.keys() == b.keys(), "twin boundaries")
    edges, relative = {}, []
    for pc, i in a.items():
        j = b[pc]
        if i.bytes == j.bytes:
            continue
        direct = i.bytes[0] == 0xe8
        require((direct or any(o.type == capstone.x86.X86_OP_MEM and
                               o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands))
                and i.bytes[:-4] == j.bytes[:-4], "twin instruction")
        dest = tuple(base + pc + op.size + int.from_bytes(op.bytes[-4:], "little", signed=True)
                     for base, op in zip(TWINS, (i, j), strict=True))
        if dest[0] != dest[1]:
            require(direct and VARIABLE.get(pc) == dest, "private destinations")
            edges[pc] = dest
        else:
            relative.append([pc, dest[0]])
            if pc in COMMON:
                require(direct and dest[0] == COMMON[pc], "common destination")
    require(edges == VARIABLE and COMMON.keys() <= {r[0] for r in relative}, "twin calls")
    return dict(shared=relative, distinct=[[pc, *ds] for pc, ds in edges.items()])


def sequence(code, pc, expected):
    for text in expected:
        require(pc in code, "missing instruction")
        i = code[pc]
        require(i.mnemonic + " " + i.op_str == text, f"operand at {pc:#x}")
        pc += i.size
    return pc


def signer(code, compiled):
    """Compare exact operands on both staging paths, using each frame's own slots."""
    shift = 16 if compiled else 0
    addr, key = 0x200 + shift, 0x240 + shift
    part, rest, slot = 0x110 + shift, (0x1c0 if compiled else 0x1a8), 0x2f0 + shift
    require(sequence(code, 0x40, ["movzx edx, byte ptr [r8]", "movzx ecx, byte ptr [r8 + 0x21]"]) == 0x49,
            "pair tags")
    sequence(code, 0x55, [
        "mov al, 2", "mov r13b, 2", "cmp dl, 1", "jne 0x7c",
        "movups xmm0, xmmword ptr [r8 + 1]", "movups xmm1, xmmword ptr [r8 + 0x11]",
        "movaps xmmword ptr [rsp + 0xb0], xmm1", "movaps xmmword ptr [rsp + 0xa0], xmm0",
        "xor r13d, r13d", "movaps xmm0, xmmword ptr [rsp + 0xa0]",
        "movaps xmm1, xmmword ptr [rsp + 0xb0]", "movaps xmmword ptr [rsp + 0x50], xmm1",
        "movaps xmmword ptr [rsp + 0x40], xmm0", "cmp cl, 1", "jne 0xb8", "add r8, 0x22",
        "mov eax, dword ptr [r8 + 0x10]", "mov dword ptr [rsp + 0xb0], eax",
        "movups xmm0, xmmword ptr [r8]", "movaps xmmword ptr [rsp + 0xa0], xmm0", "mov al, 1",
        "movaps xmm0, xmmword ptr [rsp + 0x40]", "movdqa xmm1, xmmword ptr [rsp + 0x50]",
        f"movdqa xmmword ptr [rsp + {key+16:#x}], xmm1", f"movaps xmmword ptr [rsp + {key:#x}], xmm0",
        "mov ecx, dword ptr [rsp + 0xb0]", f"mov dword ptr [rsp + {addr+16:#x}], ecx",
        "movdqa xmm0, xmmword ptr [rsp + 0xa0]", f"movdqa xmmword ptr [rsp + {addr:#x}], xmm0",
    ])
    saved, active = (0x17, 0xf) if compiled else (0xf, 0xe)
    sequence(code, 0xf4, [f"mov byte ptr [rsp + {saved:#x}], al"])
    sequence(code, 0x128, ["jmp 0x16a"])
    sequence(code, 0x17a, [
        f"movzx eax, byte ptr [rsp + {saved:#x}]", f"lea rcx, [rsp + {active:#x}]",
        "cmp al, 3", "je 0x1b1", f"mov byte ptr [rsp + {active:#x}], al"])
    sequence(code, 0x1ac, [
        f"lea rcx, [rsp + {saved:#x}]", "mov byte ptr [rcx], 2",
        f"movzx ecx, byte ptr [rsp + {active:#x}]", "mov al, 3", "cmp cl, 2", f"je {0x15a8-shift:#x}"])
    sequence(code, 0x4ac, [f"mov byte ptr [rsp + {active:#x}], r13b"])
    sequence(code, 0x234, ["mov byte ptr [rsp + 0x27], dl", "cmp dl, 1"])
    sequence(code, 0x16a, ["cmp r13b, 3", "je 0x17a", "cmp r13b, 2", "jne 0x4ac"])
    sequence(code, 0x18c, [
        f"movdqa xmm0, xmmword ptr [rsp + {addr:#x}]", f"movdqa xmmword ptr [rsp + {part:#x}], xmm0",
        f"mov eax, dword ptr [rsp + {addr+16:#x}]", f"mov dword ptr [rsp + {part+16:#x}], eax"])
    sequence(code, 0x4b1, [
        f"movdqa xmm0, xmmword ptr [rsp + {key:#x}]", f"movdqa xmmword ptr [rsp + {part:#x}], xmm0",
        f"mov eax, dword ptr [rsp + {key+16:#x}]", f"mov dword ptr [rsp + {part+16:#x}], eax",
        f"lea rcx, [rsp + {key+20:#x}]", "mov rax, qword ptr [rcx]",
        f"mov qword ptr [rsp + {rest:#x}], rax", "mov eax, dword ptr [rcx + 8]",
        f"mov dword ptr [rsp + {rest+8:#x}], eax", "mov al, 2", "mov ecx, r13d", "jmp 0x1c4"])
    sequence(code, 0x1c4, [
        "mov edx, ecx", "mov r13d, eax", f"mov byte ptr [rsp + {slot-1:#x}], cl",
        f"mov eax, dword ptr [rsp + {part+16:#x}]", f"lea rcx, [rsp + {slot:#x}]",
        "mov dword ptr [rcx + 0x10], eax", f"movaps xmm0, xmmword ptr [rsp + {part:#x}]",
        "movups xmmword ptr [rcx], xmm0", f"mov eax, dword ptr [rsp + {rest+8:#x}]",
        "mov dword ptr [rcx + 0x1c], eax", f"mov rax, qword ptr [rsp + {rest:#x}]",
        "mov qword ptr [rcx + 0x14], rax"])
    sequence(code, 0x11bc-shift, [
        "cmp byte ptr [rsp + 0x27], 1", f"lea rcx, [rsp + {slot:#x}]", f"jne {0x1217-shift:#x}",
        "mov eax, dword ptr [rcx + 0x10]", f"mov dword ptr [rsp + {0x2b0+shift:#x}], eax",
        "movdqu xmm0, xmmword ptr [rcx]", f"movdqa xmmword ptr [rsp + {0x2a0+shift:#x}], xmm0",
        "lea rsi, [r14 + 0x20]"])
    sequence(code, 0x1208-shift, [
        "cmp byte ptr [rsp + 0x27], 1", f"lea rcx, [rsp + {slot:#x}]", f"je {0x11cb-shift:#x}"])
    sequence(code, 0x1217-shift, [
        "movdqu xmm0, xmmword ptr [rcx]", "movdqu xmm1, xmmword ptr [rcx + 0x10]",
        f"movdqa xmmword ptr [rsp + {0x380+shift:#x}], xmm1",
        f"movdqa xmmword ptr [rsp + {0x370+shift:#x}], xmm0"])
    return dict(key=key, address=addr, first_twenty=part, last_twelve=rest, payload=slot)


def signature(body):
    code = decode(body)
    return dict(size=len(body), sha256=sha256(body).hexdigest(), instructions=len(code),
                calls=sum(i.mnemonic == "call" for i in code.values()))


def check_calls(code, fields):
    refs = {}
    end = 0
    for off, kind, add, sym in fields:
        require(off >= end and kind in (2, 4, 9) and add == -4, "relocation format")
        refs[off] = (kind, sym)
        end = off + 4
    used = []
    for pc, inst in code.items():
        if inst.mnemonic != "call":
            continue
        at = pc + inst.size - 4
        require(at in refs and inst.bytes[-4:] == bytes(4), "call reference")
        kind, sym = refs[at]
        require((kind, inst.bytes[:-4]) in ((4, b"\xe8"), (9, b"\xff\x15")), "call opcode")
        used.append((pc, sym))
    require(len(used) == 44, "call count")
    trees = [(pc, sym) for pc, sym in used if "5btree3map" in sym and "4next" in sym]
    require(len(trees) == 5 and "6Record" in trees[0][1] and "5Votes" in trees[1][1]
            and len({sym for _, sym in trees[1:]}) == 1, "iterator calls")
    for pc, tokens in [(0x1045, ("6Record", "5entry")), (0x1052, ("6Record", "10or_default")),
                       (0x116f, ("5Votes", "5entry")), (0x117c, ("5Votes", "10or_default")),
                       (0x11a5, ("6quorum",)), (0x1266, ("6quorum",)),
                       (0x11ee, ("7Address", "9SignatureE6insert")),
                       (0x123d, ("6Digest", "9SignatureE6insert")), (0x16bd, ("9from_iter",))]:
        symbol = dict(used).get(pc, "")
        require(all(token in symbol for token in tokens), f"call role at {pc:#x}")
    require(dict(used)[0x11a5] == dict(used)[0x1266], "support calls")
    return [pc for pc, _ in trees]


def report(target, body, fields, controls):
    compiled = decode(body)
    require(len(body) == 6103 and len(compiled) == 1279, "recheck compiled body")
    trees = check_calls(compiled, fields)
    bodies = []
    info = []
    for va in TWINS:
        require(target.fdes[va]["end"] == va + 6121, "target FDE")
        raw = target.body(va, 6121)
        bodies.append(raw)
        code = decode(raw)
        spans = []
        for start, end, shift in ((0, 0x6fc, 0), (0x1030, 0x178a, 16)):
            def shape(table, delta):
                return [(pc + delta, i.mnemonic, i.size) for pc, i in table.items() if start <= pc + delta < end]
            left = shape(code, 0)
            require(left == shape(compiled, shift) and len(left) == 361, "instruction boundaries")
            spans.append(dict(start=start, end=end, compiler_start=start-shift, count=len(left)))
        sequence(code, 0x1030, ["cmp r14, 0x897", "ja 0x160"])
        sequence(code, 0x15bb, ["cmp rdx, 0x899", "setb dl"])
        sequence(code, 0x16b4, ["mov qword ptr [rsp + 0xe8], 0xa"])
        info.append(dict(start=va, end=va+6121, **signature(raw), slots=signer(code, False), shapes=spans))
    sequence(compiled, 0x1020, ["cmp rbx, 0x897", "ja 0x160"])
    sequence(compiled, 0x15ab, ["cmp rdx, 0x899", "setb dl"])
    sequence(compiled, 0x16a4, ["mov qword ptr [rsp + 0xe8], 0xa"])
    differences = sum(x != y for x, y in zip(*bodies, strict=True))
    require(differences == 116, "twin difference count")
    return dict(target_sha256=uc.SHA256, targets=info, differences=differences, references=twins(bodies),
                compiler=dict(**signature(body), slots=signer(compiled, True), tree_calls=trees, fields=fields),
                controls=controls, comparison_mode="extent-mismatch")


# (node callee, node call offsets, compiler call offsets)
SEARCHES = (
    (0x24C9200, (0x458,), (0x458,)),
    (0x24C6B60, (0x5D8, 0x114D), (0x5D8, 0x113D)),
    (0x24C98A0, (0xA7A, 0xE0A), (0xA5A, 0xDEA)),
    (0x24CBCB0, (0xC36, 0xF96), (0xC46, 0xF86)),
)


def import_slot(target):
    from elftools.elf.elffile import ELFFile
    import io

    obj = ELFFile(io.BytesIO(target.data))
    rel = obj.get_section_by_name(".rela.dyn")
    syms = obj.get_section(rel["sh_link"])
    slot, = [r["r_offset"] for r in rel.iter_relocations() if r["r_info_type"] == 6
             and r["r_addend"] == 0 and syms.get_symbol(r["r_info_sym"]).name == "memcmp"]
    return slot


def place_search(start, definition, slot):
    body = bytes.fromhex(definition["body"])
    code = decode(body)
    fields = definition["fields"]
    calls = [pc + 2 for pc, i in code.items() if i.mnemonic == "call"]
    require([f[0] for f in fields] == calls and len(calls) == (0 if start == 0x24C9200 else 5),
            "search coverage")
    placed = bytearray(body)
    for off, kind, add, sym in fields:
        require((kind, add, sym) == (9, -4, "memcmp") and code[off-2].bytes == b"\xff\x15" + bytes(4),
                "search relocation")
        placed[off:off+4] = (slot + add - start - off).to_bytes(4, "little", signed=True)
    return bytes(placed)


def searches(target, body, fields, definitions):
    slot = import_slot(target)
    refs = {off: (kind, add, sym) for off, kind, add, sym in fields}
    calls = decode(body)
    seen = set()
    blob, results = bytearray(), []
    for start, native, compiled in SEARCHES:
        names = set()
        for site, pc in zip(native, compiled, strict=True):
            for base in TWINS:
                call = target.body(base + site, 5)
                require(call[0] == 0xe8 and base + site + 5 + int.from_bytes(call[1:], "little", signed=True)
                        == start, "node search")
            kind, add, symbol = refs[pc+1]
            require(calls[pc].bytes == b"\xe8" + bytes(4) and (kind, add) == (4, -4)
                    and "16binary_search_by" in symbol, "compiler search")
            names.add(symbol)
        name, = names
        require(name not in seen and name in definitions, "search definition")
        seen.add(name)
        definition = definitions[name]
        placed = place_search(start, definition, slot)
        require(target.fdes[start]["end"] == start + len(placed)
                and target.body(start, len(placed)) == placed, "placed search")
        raw = bytes.fromhex(definition["body"])
        results.append(dict(start=start, node_calls=native, compiler_calls=compiled, symbol=name,
                            source_offset=len(blob), size=len(placed), unlinked_sha256=sha256(raw).hexdigest(),
                            placed_sha256=sha256(placed).hexdigest(), equal_before=sum(a == b for a, b in zip(raw, placed))))
        blob.extend(placed)
    require(seen == definitions.keys(), "unreferenced search")
    return dict(slot=slot, records=results, definitions=definitions), bytes(blob)


# Compiler call field, target call PC relative to the tracker, prior packet, prior row.
CLONES = {
    0x245DEB0: (0x12c3, 0x12d2, "thinlto-constant-references", 438),
    0x2467470: (0x1380, 0x138f, "thinlto-constant-references", 441),
    0x24EA0D0: (0x12d8, 0x12e7, "sysroot-imports-link", 323),
    0x24F49F0: (0x1396, 0x13a5, "sysroot-peer-relocations", 316),
}


def clone_plan(definitions, names, peer):
    # Plan without inspecting any of the three measured target bodies.
    plan = {}
    for start in (0x245DEB0, 0x2467470):
        symbol = names[start]
        require("13clone_subtree" in symbol, "tree clone")
        fields = definitions[symbol]["fields"]
        plan[start] = {off: start for off, kind, add, ref in fields
                       if (kind, add, ref) == (4, -4, symbol)}
        require(len(plan[start]) == 2, "recursive call count")
    reserve = []
    for start in (0x24EA0D0, 0x24F49F0):
        name = names[start]
        require("9vec_deque" in name and "5clone" in name, "deque clone")
        field, = [r for r in definitions[name]["fields"] if "21do_reserve_and_handle" in r[3]]
        require(field[1:3] == [4, -4], "reserve call relocation")
        reserve.append(field)
    first, second = reserve
    require(first[3] == second[3], "distinct reserve symbols")
    pos = second[0]
    require(peer[pos-1] == 0xe8, "peer call")
    dest = 0x24F49F0 + pos + 4 + int.from_bytes(peer[pos:pos+4], "little", signed=True)
    plan[0x24EA0D0] = {first[0]: dest}
    return plan


def place_clones(target, body, fields, definitions):
    names, inputs = {}, {}
    for start, (field, pc, packet, index) in CLONES.items():
        name, = [n.removeprefix(".text.") for off, kind, add, n in fields if (off, kind, add) == (field, 4, -4)]
        require(body[field-1:field+4] == b"\xe8" + bytes(4) and name in definitions, "compiler clone call")
        for base in TWINS:
            ins = target.body(base+pc, 5)
            require(ins[0] == 0xe8 and base+pc+5+int.from_bytes(ins[1:], "little", signed=True) == start,
                    "node clone call")
        names[start] = name
        root = HERE.parent / ("RE-002-node115-" + packet)
        peer = start == 0x24F49F0
        manifest = "comparison.json" if peer else "linked-comparison.json"
        prior = json.loads((root / manifest).read_bytes())["records"][index]
        require(prior["start"] == start and target.fdes[start]["end"] == prior["end"], "prior bounds")
        off = prior["source_offset"]
        length = prior["end"]-start
        data = (root / ("placed.bin" if peer else "linked-code.bin")).read_bytes()[off:off+length]
        require(len(data) == length and sha256(data).hexdigest() == prior["source_body_sha256"], "prior body")
        raw = bytes.fromhex(definitions[name]["body"])
        refs = definitions[name]["fields"]
        mask = {n for at, _, _, _ in refs for n in range(at, at+4)}
        require(len(raw) == length and len(mask) == 4*len(refs) and max(mask) < length
                and all(raw[i] == 0 if i in mask else raw[i] == data[i] for i in range(length)), "compiler clone")
        inputs[start] = prior, data
    require(set(names.values()) == definitions.keys() and len(definitions) == 4, "clone definitions")
    peer = inputs[0x24F49F0][1]
    require(peer == target.body(0x24F49F0, len(peer)), "reserve peer")
    plan = clone_plan(definitions, names, peer)
    blob, records = bytearray(), []
    for start, placements in plan.items():
        prior, data = inputs[start]
        placed = bytearray(data)
        remaining = {r["offset"]: r for r in prior["relocations"]}
        for at, dest in placements.items():
            ref = remaining.pop(at)
            require(ref["kind"] == 4 and ref["addend"] == -4 and placed[at-1:at+4] == b"\xe8" + bytes(4),
                    "prior call relocation")
            placed[at:at+4] = (dest - start - at - 4).to_bytes(4, "little", signed=True)
        node = target.body(start, len(placed))
        unresolved = {n for pos in remaining for n in range(pos, pos+4)}
        require(all(a == b or i in unresolved for i, (a, b) in enumerate(zip(placed, node, strict=True))),
                "clone destination")
        records.append(dict(start=start, end=prior["end"], symbol=names[start], source_offset=len(blob),
                            source_body_sha256=sha256(placed).hexdigest(), prior_sha256=sha256(data).hexdigest(),
                            target_body_sha256=sha256(node).hexdigest(), placed=sorted(placements.items()),
                            before=sum(a == b for a, b in zip(data, node)), after=sum(a == b for a, b in zip(placed, node)),
                            relocations=list(remaining.values())))
        blob.extend(placed)
    return dict(records=records, definitions=definitions, peer=names[0x24F49F0]), bytes(blob)


def finish_history(raw, fields, wave, remaining, witness):
    source, dest = VARIABLE[0x16CD]
    require(len(raw) == len(wave) == len(witness) == 834, "history extent")
    require([r["offset"] for r in fields] == [101, 295, 304, 564, 712, 792, 822, 830]
            and remaining == [fields[i] for i in (0, 2, 3, 4)], "history fields")
    before, after = bytearray(raw), bytearray(raw)
    for field in fields:
        off = field["offset"]
        require(field["width"] == 4 and field["addend"] == -4 and field["kind"] in (4, 9)
                and raw[off:off+4] == bytes(4), "history relocation")
        target = source + off + 4 + int.from_bytes(witness[off:off+4], "little", signed=True)
        disp = (target - (dest + off + 4)).to_bytes(4, "little", signed=True)
        after[off:off+4] = disp
        if field not in remaining:
            before[off:off+4] = disp
    require(before == wave, "history prior placement")
    return bytes(after)


def history(target):
    source, dest = VARIABLE[0x16CD]
    old = HERE.parent / "RE-009-node115-abci-history-heights"
    prior = HERE.parent / "RE-009-i3923-abci-relocations-wave3"
    model = json.loads((old / "census.json").read_bytes())["models"][0]
    record = json.loads((prior / "comparison.json").read_bytes())["records"][61]
    require(record["start"] == dest and record["source_length"] == model["length"] == 834
            and model["offset"] == 0, "history inputs")
    raw = (old / "bodies.bin").read_bytes()[:834]
    at = record["source_offset"]
    wave = (prior / "placed.bin").read_bytes()[at:at+834]
    require(sha256(raw).hexdigest() == model["sha256"]
            and sha256(wave).hexdigest() == record["source_body_sha256"], "history evidence")
    for va in (source, dest):
        require(target.fdes[va]["end"] == va + 834, "history FDE")
    witness = target.body(source, 834)
    placed = finish_history(raw, model["relocations"], wave, record["relocations"], witness)
    require(placed == target.body(dest, 834), "history target")
    return placed


def compare_traversal(target, raw, fields, frame):
    require(len(raw) == 6121 and frame["range"] == len(raw), "traversal extent")
    code = decode(raw)
    require(len(code) == 1276, "traversal decode")
    require(sorted((kind, add) for _, kind, add, _ in fields) ==
            [(2, -4)] * 4 + [(4, -4)] * 29 + [(9, -4)] * 15, "traversal field types")
    offsets = set()
    ends = {i.address + i.size: i for i in code.values()}
    for off, kind, _, symbol in fields:
        ins = ends.get(off + 4)
        require(ins and symbol and raw[off:off+4] == bytes(4), "traversal placeholder")
        if kind == 4:
            require(ins.bytes[0] == 0xe8 and ins.size == 5, "traversal direct call")
        else:
            require(ins.disp_offset + ins.address == off and ins.disp_size == 4 and
                    any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                        for o in ins.operands), "traversal RIP field")
        offsets.update(range(off, off+4))
    require(len(offsets) == 192, "traversal overlap")
    copies, records = bytearray(), []
    for va in TWINS:
        native = target.body(va, len(raw))
        linked = target.frame(va)
        require((0x16c0, 0x12, 0x178a, 0) in linked["sites"] and
                (0x174e, 13, 0x17c3, 0) in linked["sites"], "separate cleanup")
        for key in (*uc.FIELDS, "sites"):
            v = linked[key]
            actual = v.hex() if isinstance(v, bytes) else json.loads(json.dumps(v))
            require(frame[key] == actual, "frame " + key)
        placed = bytearray(raw)
        destinations = []
        for off, _, _, _ in fields:
            pc = va + off + 4
            dest = pc + int.from_bytes(native[off:off+4], "little", signed=True)
            destinations.append(dest)
            placed[off:off+4] = (dest - pc).to_bytes(4, "little", signed=True)
        diff = [i for i, (a, b) in enumerate(zip(placed, native, strict=True)) if a != b]
        require(not diff, "traversal difference")
        records.append(dict(start=va, source_offset=len(copies), destinations=destinations,
                            differences=diff, placed_sha256=sha256(placed).hexdigest()))
        copies.extend(placed)
    return dict(sha256=sha256(raw).hexdigest(), fields=fields, unwind=frame, records=records), bytes(copies)


def check_control(traversal, control):
    require(len(control) == len(traversal) == 6121, "control extent")
    diff = [i for i, (a, b) in enumerate(zip(control, traversal, strict=True)) if a != b]
    require(diff == [0x238, 0x239, 0x246], "digest-first branch")
    for raw, op, branch in ((traversal, "cmp", "jne"), (control, "test", "je")):
        code = decode(raw)
        sequence(code, 0x238, [op + " dl, 1"])
        sequence(code, 0x245, [branch + " 0x340"])


EXPECTED_CANDIDATE_JSON_EXACT = {'schema_version': 1, 'windows': [{'boundary_basis': 'Complete indexed #115 FDE vs placed a537b870 STT_FUNC of the modified sibling harness', 'component': 'l1-shared', 'end': 42664617, 'evidence': 'research/work-items/RE-001-i3914-digest-vote-pair-115/traversal.json', 'id': 'node115-i3914-digest-vote-28aeac0', 'label': 'Digest vote insertion (0x28aeac0)', 'source': {'body_sha256': '09203c426cc7ba453053bd3c3bc23121312872751d74c3f0a63ac385a3b9cf3b', 'encoding': 'binary', 'length': 6121, 'offset': 0, 'path': 'research/work-items/RE-001-i3914-digest-vote-pair-115/linked.bin'}, 'source_kind': 'Rust 1.95.0 generic vote tracker, 48 measured #115 relocation placements, exact after placement', 'start': 42658496, 'target': 'node115', 'target_body_sha256': '09203c426cc7ba453053bd3c3bc23121312872751d74c3f0a63ac385a3b9cf3b'}, {'boundary_basis': 'Complete indexed #115 FDE vs placed a537b870 STT_FUNC of the modified sibling harness', 'component': 'l1-shared', 'end': 42682105, 'evidence': 'research/work-items/RE-001-i3914-digest-vote-pair-115/traversal.json', 'id': 'node115-i3914-digest-vote-28b2f10', 'label': 'Digest vote insertion (0x28b2f10)', 'source': {'body_sha256': 'a535f9c0ab2676da98f8e1a58815ac0b799fe6926143ed155e164d75687e6ed7', 'encoding': 'binary', 'length': 6121, 'offset': 6121, 'path': 'research/work-items/RE-001-i3914-digest-vote-pair-115/linked.bin'}, 'source_kind': 'Rust 1.95.0 generic vote tracker, 48 measured #115 relocation placements, exact after placement', 'start': 42675984, 'target': 'node115', 'target_body_sha256': 'a535f9c0ab2676da98f8e1a58815ac0b799fe6926143ed155e164d75687e6ed7'}]}

def candidate_json_exact_mismatch(value):
    return None if value == EXPECTED_CANDIDATE_JSON_EXACT else 'candidate.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if candidate_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'candidate.json'))):
        raise AssertionError('candidate.json exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    if args.rebuild:
        import build
        (body, fields, definitions, clones), (base, _), (array, _), refined, control = build.rebuild()
        traversal, refs, frame = refined
        frame = json.loads(json.dumps(frame))
        controls = dict(unrestricted=signature(base), array=signature(array))
        try:
            signer(decode(array), True)
        except ValueError:
            pass
        else:
            raise ValueError("array matched signer staging")
    else:
        body = (HERE / "insert.bin").read_bytes()
        definitions = json.loads((HERE / "searches.json").read_bytes())["definitions"]
        clones = json.loads((HERE / "clones.json").read_bytes())["definitions"]
        saved = json.loads((HERE / "records.json").read_bytes())
        fields, controls = saved["compiler"]["fields"], saved["controls"]
        control = (HERE / "digest-first.bin").read_bytes()
        traversal = (HERE / "traversal.bin").read_bytes()
        details = json.loads((HERE / "traversal.json").read_bytes())
        refs, frame = details["fields"], details["unwind"]
    target = uc.load_target()
    data = report(target, body, fields, controls)
    helpers, placed = searches(target, body, fields, definitions)
    files = {"insert.bin": body, "records.json": (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()}
    files["searches.json"] = (json.dumps(helpers, indent=2, sort_keys=True) + "\n").encode()
    files["placed.bin"] = placed
    clone_info, clone_data = place_clones(target, body, fields, clones)
    files["clones.json"] = (json.dumps(clone_info, indent=2, sort_keys=True) + "\n").encode()
    files["clones.bin"] = clone_data
    files["history.bin"] = history(target)
    check_control(traversal, control)
    files["digest-first.bin"] = control
    comparison, linked = compare_traversal(target, traversal, refs, frame)
    files["traversal.bin"] = traversal
    files["traversal.json"] = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode()
    files["linked.bin"] = linked
    if args.stdout:
        require(args.rebuild, "rebuild required")
        print(json.dumps({k: b.hex() for k, b in files.items()}))
        return
    for name, raw in files.items():
        require(raw == (HERE / name).read_bytes(), "changed " + name)
    print("two 6121-byte targets, 6121-byte compiler body, 48 placed fields, matching unwind, both exact after placement")


if __name__ == "__main__":
    main()
