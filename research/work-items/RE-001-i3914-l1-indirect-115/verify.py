"""Reconstruct #115 L1 indirect transfers using the binary inventory's ownership set."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone import x86 as x

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INVENTORY = HERE.parent / "RE-001-node115-l1-shared-binary-inventory"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
import x86_115 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SAVED = {"rbp", "rbx", "r12", "r13", "r14", "r15"}


def require(ok, detail):
    if not ok:
        raise ValueError(str(detail))


def slots(image):
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    out = {}
    for section in (".rela.dyn", ".rela.plt"):
        s = image.secs[section]
        data = image.data[s["offset"]:s["offset"] + s["size"]]
        for va, info, add in struct.iter_unpack("<QQq", data):
            kind = info & 0xffffffff
            if kind == 8 and add in image.fdes:
                name = hex(add)
            elif kind in (6, 7) and not add:
                name = symbols[info >> 32][0]
            else:
                continue
            require(va not in out, hex(va))
            out[va] = name
    return out


def ip_ref(i):
    return i.address + i.size + i.disp


def candidates(image, body, limits):
    # Count consecutive signed dwords that point to local instruction starts.
    # A second referenced base terminates a run even if the next word fits.
    sec = image.secs[".rodata"]
    addr = sec["address"]
    end = addr + sec["size"]
    pcs = {i.address for i in body}
    bases = {ip_ref(i) for i in body if i.id == x.X86_INS_LEA
             and i.operands[1].mem.base == x.X86_REG_RIP and addr <= ip_ref(i) < end}
    tables = {}
    for base in bases:
        cells = []
        pos = base
        limit = min(end, limits.get(base, end))
        while pos + 4 <= limit and (pos == base or pos not in bases):
            rel, = struct.unpack_from("<i", image.data, sec["offset"] + pos - addr)
            if base + rel not in pcs:
                break
            cells.append(base + rel)
            pos += 4
        if cells:
            tables[base] = cells
    return tables


def graph(image, body, tables):
    start = body[0].address
    entries = {start}
    for _, _, landing, _ in image.frame(start)["sites"] or ():
        if landing:
            entries.add(start + landing)
    prev = defaultdict(set)
    for i in body:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == x.X86_OP_IMM:
            prev[i.operands[0].imm].add(i.address)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            prev[i.address + i.size].add(i.address)
    # Initially overapproximate every register switch by every local table.
    # Refine only after the base is unambiguous on this larger graph.
    edges = []
    for j, i in enumerate(body):
        if i.mnemonic == "jmp" and i.operands[0].type == x.X86_OP_REG:
            if body[j-2].mnemonic == "movsxd" and body[j-1].mnemonic == "add":
                edges.append(j)
                for cells in tables.values():
                    for target in cells:
                        prev[target].add(i.address)
    ins = {i.address: i for i in body}
    for j in edges:
        load = body[j-2]
        reg = load.reg_name(load.operands[1].mem.base)
        w = source(ins, (entries, prev), load.address, reg)
        if (w and w.id == x.X86_INS_LEA and w.operands[1].mem.base == x.X86_REG_RIP
                and ip_ref(w) in tables):
            keep = set(tables[ip_ref(w)])
            for cells in tables.values():
                for target in cells:
                    if target not in keep:
                        prev[target].discard(body[j].address)
    # Padding after an unconditional exit can fall through in a linear
    # disassembly. Keep edges reachable from the entry or a landing pad.
    successors = defaultdict(set)
    for dst, origins in prev.items():
        for origin in origins:
            successors[origin].add(dst)
    todo, live = list(entries), set()
    while todo:
        at = todo.pop()
        if at not in live:
            live.add(at)
            todo.extend(successors[at])
    for origins in prev.values():
        origins.intersection_update(live)
    return entries, prev


def aliases(reg):
    if reg[1:].isdigit():
        return {reg + suffix for suffix in ("", "d", "w", "b")}
    low = reg[1:]
    names = {reg, "e" + low, low}
    if low.endswith("x"):
        names.update((low[0] + "l", low[0] + "h"))
    else:
        names.add(low + "l")
    return names


def writers_of(ins, graph_info, pc, reg):
    # Stop at every reaching write, including partial register writes.
    entries, prev = graph_info
    names = aliases(reg)
    pending, seen, writers = [pc], set(), set()
    while pending:
        cur = pending.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if cur in entries or not prev[cur]:
            return []
        for at in prev[cur]:
            i = ins[at]
            if i.mnemonic == "call" and reg not in SAVED:
                return []
            if any(i.reg_name(r) in names for r in i.regs_access()[1]):
                writers.add(at)
            else:
                pending.append(at)
    return [ins[at] for at in sorted(writers)]


def source(ins, graph_info, pc, reg):
    writers = writers_of(ins, graph_info, pc, reg)
    return writers[0] if len(writers) == 1 else None


def trace(image, bindings, body, limits):
    ins = {i.address: i for i in body}
    tabs = candidates(image, body, limits)
    graph_info = graph(image, body, tabs)
    for j, i in enumerate(body):
        if i.mnemonic not in ("call", "jmp"):
            continue
        arg = i.operands[0]
        if arg.type == x.X86_OP_IMM or (arg.type == x.X86_OP_MEM and arg.mem.base == x.X86_REG_RIP):
            continue
        row = [hex(body[0].address), hex(i.address), i.mnemonic, i.op_str]
        if arg.type == x.X86_OP_MEM:
            if i.address == 0x38d7fab:
                yield row + ["constructed", "0x38d7fa5", "0x64846a8", "0x3f46c20"], None
            else:
                require(arg.mem.disp == 24 and not arg.mem.index, row)
                yield row + ["dynamic", "-", "-", "-"], None
            continue
        reg = i.reg_name(arg.reg)
        writers = writers_of(ins, graph_info, i.address, reg)
        w = writers[0] if len(writers) == 1 else None
        if i.mnemonic == "jmp" and w and w.id == x.X86_INS_ADD:
            load, add = body[j-2:j]
            require(w == add and load.id == x.X86_INS_MOVSXD, row)
            dst, mem = load.operands
            require(source(ins, graph_info, add.address, reg) == load, row)
            require(mem.mem.base != arg.reg and mem.type == x.X86_OP_MEM, row)
            require(dst.reg == add.operands[0].reg == arg.reg and mem.size == 4
                    and mem.mem.base == add.operands[1].reg and mem.mem.index
                    and mem.mem.scale == 4 and not mem.mem.disp, row)
            w = source(ins, graph_info, load.address, i.reg_name(mem.mem.base))
            if w and w.id == x.X86_INS_LEA and w.operands[1].mem.base == x.X86_REG_RIP:
                base = ip_ref(w)
                require(base in tabs, row)
                yield row + ["switch", hex(w.address), hex(base), str(len(tabs[base]))], tabs[base]
                continue
        require(writers and all(w.id == x.X86_INS_MOV and w.operands[0].reg == arg.reg
                                and w.operands[1].type == x.X86_OP_MEM
                                and w.operands[1].size == 8 for w in writers), row)
        definitions = " ".join(hex(w.address) for w in writers)
        if all(w.operands[1].mem.base == x.X86_REG_RIP for w in writers):
            slots_read = {ip_ref(w) for w in writers}
            require(len(slots_read) == 1, (row, slots_read))
            slot = slots_read.pop()
            yield row + ["slot", definitions, hex(slot), bindings[slot]], None
        else:
            require(all(w.operands[1].mem.base != x.X86_REG_RIP and w.disp == 24
                        for w in writers), row)
            yield row + ["dynamic", definitions, " / ".join(w.op_str for w in writers), "-"], None


def bounds():
    # Bound adjacent switch sections even when the first word of the next
    # section also happens to decode to a local instruction boundary.
    with (INVENTORY / "data.tsv").open() as f:
        selected = {int(r["address"], 16): (r["window"], int(r["size"]))
                    for r in csv.DictReader(f, delimiter="\t")
                    if r["section"] == ".rodata" and r["window"]}
    ids = {name for name, _ in selected.values()}
    windows = {}
    for shard in json.loads((ROOT / "research/catalogue/data-coverage.json").read_bytes())["shards"]:
        for row in json.loads((ROOT / shard).read_bytes())["data_windows"]:
            if row["id"] in ids:
                windows[row["id"]] = row
    # Four selectors each from RE-001-i3914-bole-access-115.
    limits = {0x60920c: 0x60921c, 0x927af8: 0x927b08}
    for base, (name, size) in selected.items():
        if name in windows:
            w = windows[name]
            require(w["start"] <= base < w["end"] and w["end"] - w["start"] == size, name)
            limits[base] = w["end"]
    return limits


def constructed_target(data, bindings):
    """Follow the normal return of both constructors and stop before the indirect call."""
    el = cpu.Image(data)
    m = cpu.Machine(el)
    m.memory.statics = el.relative()
    m.real = {0x4303420, 0x43032d0}
    obj = cpu.HEAP_BASE
    for slot, dest in ((0x64e00b8, 0x5c8afb0), (0x64df480, 0x6355830), (0x64846a8, 0x3f46c20)):
        require(bindings[slot] == hex(dest), hex(slot))

    def payload(vm):
        vm.memory.put_bytes(vm.regs[cpu.RDI], fixture)

    def allocate(vm):
        require(vm.regs[cpu.RDI] == 64, "allocation size")
        vm.regs[cpu.RAX] = obj

    m.slots = {0x5c8afb0: payload, 0x6355830: allocate}
    for fixture in (bytes(48), bytes(range(48)), b"\xff" * 48):
        m.seen.clear()
        m.regs[cpu.RSP] = cpu.STACK_TOP - 0x1000
        m.memory.write(m.regs[cpu.RSP] + 0x50, 8, 1234)
        pc = 0x38d7f9b
        for _ in range(100):
            if pc == 0x38d7fab:
                break
            m.seen.add(pc)
            pc = m.step(cpu.decode(m.read_code, pc))
        require(pc == 0x38d7fab and m.real <= m.seen, "constructor path")
        call = cpu.decode(m.read_code, pc)
        require(call.op == "calli" and m.get(call.a, 8) == 0x3f46c20, "first slot")
        require(m.regs[cpu.RDI] == obj and m.regs[cpu.RCX] == 0x64846a8, "receiver")
        require(m.memory.bytes_at(obj + 8, 48) == fixture and m.memory.read(obj + 56, 8) == 1234,
                "object fields")
    print("0x38d7fab via 0x4303420 and 0x43032d0 -> [0x64846a8] -> 0x3f46c20")


def controls(md, image, bindings, limits, owned):
    # Mutate the local decode buffer only. All three loads must agree on
    # memcmp. Redirect just one to the valid memcpy slot.
    start = 0x28aeac0
    raw = bytearray(image.body(start, owned[start]))
    for off in (0x7e9, 0x828, 0x846):
        original = raw[off+3:off+7]
        require(struct.unpack("<i", original)[0] + start + off + 7 == 0x64dfb50, off)
        struct.pack_into("<i", raw, off+3, 0x64df508 - (start + off + 7))
        try:
            list(trace(image, bindings, list(md.disasm(bytes(raw), start)), limits))
        except ValueError as err:
            require("0x28af4d1" in str(err) and "0x28aeac0" in str(err), err)
        else:
            raise ValueError("accepted conflicting load")
        raw[off+3:off+7] = original
    # Exercise partial-register kills using actual Capstone write sets.
    code = bytes.fromhex("488b1d01000000 b301 ffd3")
    ins = {i.address: i for i in md.disasm(code, 0)}
    require(source(ins, ({0}, {9: {7}, 7: {0}}), 9, "rbx").address == 7,
            "missed bl write")
    print("Three conflicting GOT loads and a partial register write detected")


EXPECTED_OFFLINE_LOG_EXACT = ['0x38d7fab via 0x4303420 and 0x43032d0 -> [0x64846a8] -> 0x3f46c20', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 5.0.7', '923 FDEs, 835 indirect transfers in 409 functions', '420 tables, 37661 local cells', "Counter({('jmp', 'switch'): 427, ('call', 'slot'): 249, ('call', 'dynamic'): 92, ('jmp', 'dynamic'): 66, ('call', 'constructed'): 1})", "Counter({'memcpy': 178, '0x635de30': 42, 'memcmp': 15, '0x167d950': 13, 'bcmp': 1})", 'Three conflicting GOT loads and a partial register write detected', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 offline +0x18 formatter pass', '85 functions, 262 writer error controls', 'supplied 140 sites', '0x1686bd0 18 sites']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / uc.TARGET).read_bytes()
    require(sha256(data).hexdigest() == SHA, "wrong target")
    image = uc.Image(data)
    bindings = slots(image)
    limits = bounds()
    constructed_target(data, bindings)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    sites, switches = [], {}
    with (INVENTORY / "unwind.tsv").open() as f:
        owned = {int(r["start"], 16): int(r["bytes"]) for r in csv.DictReader(f, delimiter="\t")}
    for start, size in owned.items():
        require(image.fdes[start]["end"] == start + size, hex(start))
        raw = image.body(start, size)
        # Avoid materializing the full decode where no indirect transfer occurs.
        linear = list(md.disasm_lite(raw, start))
        require(sum(n for _, n, _, _ in linear) == size, hex(start))
        if not any(op in ("call", "jmp") and not arg.startswith("0x") and "rip" not in arg
                   for _, _, op, arg in linear):
            continue
        body = list(md.disasm(raw, start))
        require(sum(i.size for i in body) == size, hex(start))
        for row, cells in trace(image, bindings, body, limits):
            sites.append(row)
            if cells:
                require(int(row[6], 16) in limits, row)
                require(switches.setdefault(row[6], cells) == cells, row)
    print(SHA, cs.__version__)
    print(len(owned), "FDEs,", len(sites), "indirect transfers in",
          len({r[0] for r in sites}), "functions")
    print(len(switches), "tables,", sum(map(len, switches.values())), "local cells")
    print(Counter((r[2], r[4]) for r in sites))
    print(Counter(r[7] for r in sites if r[4] == "slot"))
    require(Counter(r[4] for r in sites) == {"switch": 427, "slot": 249, "dynamic": 158, "constructed": 1},
            "unexpected site classification")
    require(len(switches) == 420 and sum(map(len, switches.values())) == 37661, "switch runs")
    require(len(owned) == 923 and len(sites) == 835, "inventory changed")
    controls(md, image, bindings, limits, owned)
    tsv = "function\tpc\top\toperand\tkind\tdefinition\tsource\tresult\n"
    tsv += "".join("\t".join(row) + "\n" for row in sites)
    cases = "base\tdestinations\n" + "".join(
        base + "\t" + " ".join(map(hex, cells)) + "\n" for base, cells in switches.items())
    for filename, content in (("sites.tsv", tsv), ("switches.tsv", cases)):
        path = HERE / filename
        if args.write:
            path.write_text(content)
        require(path.read_bytes() == content.encode(), filename)


if __name__ == "__main__":
    main()
