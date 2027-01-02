"""RE-001 #3929. Check the split removal cleanups in one linked probe. MIT."""
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM

import compare_removal as r
from compare_removal import v, REMOVE, TREE, CONVERT, DROP

HERE = Path(__file__).resolve().parent
ORDER = (REMOVE, TREE, CONVERT, DROP, v.TREE, r.SECOND, r.TAIL, v.SECOND, v.TAIL,
         r.TAKE, r.LEAF, r.ALT, r.ALT_SECOND, r.ALT_TAIL, r.SEARCH, r.SHIFT,
         r.LEFT, r.RIGHT, v.owners.TREE, r.INTO, r.GUARD, r.RESERVE, r.ITER, v.ITER,
         v.VEC2, v.VECTOR, v.THIRD, v.LAST, v.CLOSE, v.STOP, 0x5963650)
LOCAL = {r.SECOND: DROP, r.TAIL: DROP, v.SECOND: v.TREE, v.TAIL: v.TREE,
         r.ALT_SECOND: r.ALT, r.ALT_TAIL: r.ALT}


def external_direct(body, pc):
    dis = Cs(CS_ARCH_X86, CS_MODE_64)
    dis.detail = True
    end = pc + len(body)
    cursor, out = pc, []
    for ins in dis.disasm(body, pc):
        if not (cursor == ins.address):
            raise AssertionError()
        cursor += ins.size
        if not (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)):
            continue
        operand = ins.operands[0]
        if operand.type == X86_OP_IMM and not pc <= operand.imm < end:
            out.append((ins.address + ins.imm_offset - pc, operand.imm))
    if not (cursor == end):
        raise AssertionError()
    return out


def replay(root):
    if not (__debug__):
        raise AssertionError()
    img = v.Image(v.TARGET.read_bytes())
    if not (v.sha(img.data) == v.SHA):
        raise AssertionError()
    print("node 115", v.SHA)
    ends = dict(v.load_fdes(img.data))
    frames = {f["start"]: dict(f, end=ends[f["start"]])
              for f in v.eh_frame_records(img.data)[1] if f["start"] in ORDER}
    r.slots.update({0x64df580: 0x635a790, 0x64df588: 0x635a7a0, 0x64df590: 0x63577f0})
    r.tokens.update({0x64df580: "_rjem_rallocx", 0x64df588: "_rjem_realloc", 0x64df590: "_rjem_mallocx"})
    r.links[0x5963650] = [0x64df580, 0x64df588, 0x64df590, v.MALLOC]
    r.tokens.update({v.VECTOR: "u64$C$map..Value", v.THIRD: "map..Counted", v.LAST: "map..Tail",
                     v.ADD: v.TOKENS[v.ADD], v.ERROR: v.TOKENS[v.ERROR]})
    r.slots.update({d: v.SLOTS[d] for d in (v.ADD, v.ERROR)})
    if not (all(img.relative[d] == p and p in ends for d, p in r.slots.items())):
        raise AssertionError()
    r.locations[v.BLOCK] = (361, 36)
    r.tokens.update({v.SECOND: "map..Counted", v.TAIL: "map..Tail"})
    r.literals.update({0x913496: 40, 0x9134e5: 51, 0x913518: 39, 0x91353f: 50, 0x913571: 40})
    r.locations.update({0x649a5e8: (1585, 22), 0x649a5b8: (1537, 13), 0x649a5d0: (1538, 13),
                        0x649a630: (1649, 22), 0x649a600: (1600, 13), 0x649a618: (1601, 13),
                        v.P: (600, 48), v.Q: (198, 39)})
    finish = [r.ITER, v.TREE, r.ITER]
    r.tokens[0x5963650] = "finish_grow"
    r.links.update({
        r.LEFT: [r.MOVE, r.MOVE, r.COPY, r.MOVE, r.COPY, 0x913496, 0x649a5e8, r.PANIC,
                 0x9134e5, 0x649a5b8, r.PANIC, 0x913518, 0x649a5d0, r.PANIC, 0x913439, 0x649a540, r.PANIC],
        r.RIGHT: [r.COPY, r.MOVE, r.COPY, r.MOVE, 0x913496, 0x649a630, r.PANIC,
                  0x91353f, 0x649a600, r.PANIC, 0x913571, 0x649a618, r.PANIC],
        r.GUARD: finish, v.owners.TREE: finish + [r.GUARD, r.U, r.C],
        r.INTO: finish + [r.GUARD, r.U, r.C],
        r.RESERVE: [r.HANDLE, 0x5963650, r.HANDLE], r.ITER: v.LINKS[v.ITER],
    })
    for a in (v.TREE, v.SECOND, v.TAIL, v.ITER, v.VEC2, v.VECTOR, v.THIRD, v.LAST, v.CLOSE, v.STOP):
        r.links[a] = v.LINKS[a]
    items = r.objects(root)
    names, rows, owners = {}, {}, {}
    names[REMOVE], = [n for n in items if "L1Map" in n and "6remove17" in n]

    elf = v.load(root / "libmap.so")
    if not (elf.header["e_type"] == "ET_DYN"):
        raise AssertionError()
    text = elf.get_section_by_name(".text")
    base = text["sh_addr"]
    code = text.data()
    funcs = {}
    for s in elf.get_section_by_name(".symtab").iter_symbols():
        if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
            funcs.setdefault(s["st_value"], {})[s.name] = s["st_size"]
    placed = {REMOVE: next(p for p, syms in funcs.items() if names[REMOVE] in syms)}
    print("start bytes raw fixed fields hits bound LSDA same_fixed_FDE")
    for a in ORDER:
        # Resolve repeated local names by their actual referring object.
        obj, sym, sec = items[names[a]]
        if a in LOCAL:
            obj = owners[LOCAL[a]]
            sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
                    if s.name == names[a] and s["st_shndx"] != "SHN_UNDEF"]
            sec = obj.get_section(sym["st_shndx"])
        owners[a] = obj
        if not (sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0):
            raise AssertionError()
        if not (sym["st_size"] == sec.data_size):
            raise AssertionError()
        if sec.name != ".text." + names[a]:
            if not ((a == r.SEARCH and "16binary_search_by" in sec.name) or
                    (a in (r.RESERVE, 0x5963650) and sec.name == ".text.unlikely." + names[a])):
                raise AssertionError()
        row = r.compare(img, ends, frames, items, obj, sec, a, names)
        u = row["unwind"]
        if not u["same_fixed"]:
            if not (a in (r.LEAF, CONVERT, r.INTO)):
                raise AssertionError()
            if not (bytes.fromhex(u["source_hex"])[21:] == bytes.fromhex(u["target_hex"])[21:] + bytes(4)):
                raise AssertionError()

        pc = placed[a]
        if not (funcs[pc][names[a]] == sec.data_size):
            raise AssertionError()
        if len(funcs[pc]) > 1:
            if not (a == r.SEARCH and len(funcs[pc]) == 4):
                raise AssertionError()
            for alias, size in funcs[pc].items():
                ob, alias_sym, alias_sec = items[alias]
                if not (ob is obj and alias_sec.name == sec.name and alias_sym["st_value"] == 0):
                    raise AssertionError()
                if not (alias_sym["st_size"] == size == sec.data_size):
                    raise AssertionError()
        if not (pc >= base and pc + sec.data_size <= base + len(code)):
            raise AssertionError()
        body = code[pc-base:pc-base+sec.data_size]
        mask, edges = set(), []
        for (offset, kind, _, _), dest in zip(row["fields"], row["links"], strict=True):
            mask.update(range(offset, offset+4))
            if dest in ORDER:
                if not (kind == 4 and body[offset-1] in (0xe8, 0xe9)):
                    raise AssertionError()
                addr = v.dest(body, pc, offset)
                if not (addr == placed.setdefault(dest, addr)):
                    raise AssertionError()
                edges.append([offset, dest, addr])
        direct = [(off, dest) for (off, kind, _, _), dest in zip(row["fields"], row["links"])
                  if kind == 4]
        if not (all(d in ORDER or d == r.U for _, d in direct)):
            raise AssertionError()
        if not (external_direct(bytes.fromhex(row["target"]), a) == direct):
            raise AssertionError()
        linked_calls = external_direct(body, pc)
        if not ([off for off, _ in linked_calls] == [off for off, _ in direct]):
            raise AssertionError()
        if not ([(off, addr) for (off, addr), (_, d) in zip(linked_calls, direct) if d != r.U] == [
            (off, addr) for off, _, addr in edges]):
            raise AssertionError()
        diff = [i for i, (x, y) in enumerate(zip(body, sec.data(), strict=True))
                if x != y and i not in mask]
        if not (not diff):
            raise AssertionError((hex(a), diff))
        row.update(linked=pc, aliases=sorted(funcs[pc]), linked_hex=body.hex(), internal=edges,
                   linked_raw=sum(x == y for x, y in zip(body, bytes.fromhex(row["target"]), strict=True)))
        rows[a] = row

    if not (len(set(placed.values())) == len(ORDER)):
        raise AssertionError()
    for p, q in zip(sorted(placed.values()), sorted(placed.values())[1:]):
        if not (p + max(funcs[p].values()) <= q):
            raise AssertionError()
    for a in (REMOVE, TREE, CONVERT, DROP, v.TREE, r.ALT):
        if not (rows[a]["bound"] == [a]):
            raise AssertionError()
    if not (len({names[DROP], names[v.TREE], names[r.ALT]}) == 3):
        raise AssertionError()
    # The senders and tails have repeated code. Freeze the placement
    # reached from the root, then redirect each internal edge in isolation.
    rejected = 0
    for a, row in rows.items():
        body = bytes.fromhex(row["linked_hex"])
        def matches(candidate):
            return all(v.dest(candidate, placed[a], off) == placed[dest]
                       for off, dest, _ in row["internal"])
        if not (matches(body)):
            raise AssertionError()
        for off, dest, _ in row["internal"]:
            peer = next((q for q in rows if q != dest and ends[q]-q == ends[dest]-dest),
                        DROP if dest != DROP else v.TREE)
            bad = bytearray(body)
            struct.pack_into("<i", bad, off, placed[peer] - placed[a] - off - 4)
            if not (not matches(bad)):
                raise AssertionError()
            rejected += 1
    if not (rejected == 67):
        raise AssertionError()
    print("rejected internal redirects", rejected)
    print("target linked internal target@linked")
    for a, row in rows.items():
        print(hex(a), hex(placed[a]), *(f"{dest:#x}@{addr:#x}" for _, dest, addr in row["internal"]))
    print("windows", len(rows), "bytes", sum(ends[a]-a for a in rows),
          "raw", sum(x["raw"] for x in rows.values()), "fixed", sum(x["fixed"] for x in rows.values()),
          "fields", sum(len(x["fields"]) for x in rows.values()),
          "internal", sum(len(x["internal"]) for x in rows.values()),
          "linked raw", sum(x["linked_raw"] for x in rows.values()))
    return dict(target=v.SHA, windows={hex(a): row for a, row in rows.items()})


if __name__ == "__main__":
    result = json.dumps(replay(Path(sys.argv[1])), indent=2, sort_keys=True) + "\n"
    path = HERE / "split.json"
    if sys.argv[2:] == ["--write"]:
        path.write_text(result)
    if not (path.read_text() == result):
        raise AssertionError()
