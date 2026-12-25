"""Check independent input projections, competing placements, aliasing and dispatch paths."""
import copy
import struct
import re
from predict import HOLD, Projection, candidates, role, one, check, at_target


def reject(fn, label):
    try:
        fn()
    except (ValueError, KeyError):
        return
    raise ValueError("accepted "+label)


def put(v, address, data):
    pos = address-v.base[".text"]
    prev = bytes(v.parts[".text"][pos:pos+len(data)])
    check(len(prev) == len(data), "bad mutation")
    v.parts[".text"][pos:pos+len(data)] = data
    return prev


def controls(objects, records):
    results = {}
    v = Projection(0x55)
    for sec, pc, n in v.ranges:
        for pos in (pc, pc+n-1):
            reject(lambda: v.at(pos, 1, sec), "held-out read")
    for tag, bound in records.items():
        target, actual = bound["start"], int(bound["destination"], 16)
        obj = objects[tag]
        result = {}
        check(len(bound["candidates"]) == 6, "child candidates")
        # For either selection, make the opposite table addend and all the opposite path's
        # lazy-call fields unavailable. Membership tests on the relocation index remain valid.
        for mode, slot in (("ctor", "display"), ("drop", "boxed")):
            address = int(bound[slot], 16)
            saved = v.dyn[address]
            v.dyn[address] = None
            guards = {}
            for edge in bound["edges"]:
                if (edge["role"] == "ctor") != (mode == "ctor"):
                    pos = int(edge["function"], 16)+edge["field"]
                    guards[pos] = put(v, pos, b"\x55"*4)
                    v.hidden.append((pos, pos+4))
            partial = role(v, obj, tag, mode)
            check(partial["placed"] == bound["placed"] and partial["start"] == target, "omitted evidence")
            result[mode+"_redacted"] = [hex(address)]+list(map(hex, guards))
            for pos, original in guards.items():
                v.hidden.remove((pos, pos+4))
                put(v, pos, original)
            v.dyn[address] = saved
        address = int(bound["boxed"], 16)
        v.dyn[address] = 1+target
        reject(lambda: role(v, obj, tag, "ctor"), "interior drop pointer")
        v.dyn[address] = target
        wrong = next(int(x, 16) for x in bound["candidates"] if int(x, 16) != actual)
        pos = int(bound["methods"]["object_drop"], 16)+18
        prev = put(v, pos, struct.pack("<i", wrong-pos-4))
        reject(lambda: role(v, obj, tag, "drop"), "competing same-shape LazyLock")
        put(v, pos, prev)
        broken = copy.deepcopy(obj)
        broken["functions"]["drop"]["fields"][0]["kind"] = 9
        reject(lambda: role(v, broken, tag, "ctor"), "GOT field")
        if tag != "post":
            broken = copy.deepcopy(obj)
            broken["typeid"] = objects["time" if tag == "parse" else "parse"]["typeid"]
            reject(lambda: role(v, broken, tag, "ctor"), "incorrect TypeId")
        results[tag] = result

    # Count all destructor-table aliases, including untyped ones. Do not infer nominal E
    # from allocation size, the Debug/Display pair or the shared 16-byte implementation.
    tail = candidates(v, objects["parse"]["functions"]["drop"])
    refs = {pc: [] for pc in HOLD}
    for cell, pc in v.dyn.items():
        if pc in refs:
            refs[pc].append(cell)
    tables, mapping = [], {}
    for pc, cells in refs.items():
        tabs = [t for t in cells if v.dyn.get(t+40) in cells]
        check(set(cells) == set(tabs) | {v.dyn[t+40] for t in tabs}, "unexpected additional table")
        tables.extend(tabs)
        mapping[pc] = tabs
    # Start from decoded Storage call sites. Census other FDE-indexed users of those exact dispatchers.
    def direct(pc, off):
        ins = one(i for i in v.code(pc) if i.address == pc+off)
        check(ins.mnemonic == "call" and ins.bytes[0] == 0xe8, "dispatcher call")
        return at_target(ins.bytes, ins.address, 1)

    formatters = [direct(0x1535fd0, 0x4b2), direct(0x1500e50, 0x347)]
    wrappers = {tag: int(r["calls"][-1]["caller"], 16) for tag, r in records.items()}
    incoming = v.incoming(list(HOLD)+tables+formatters+list(wrappers.values()))
    check(not any(incoming[pc] for pc in HOLD), "unexpected exterior text caller")
    aliases = {}
    for pc, tabs in mapping.items():
        rows = []
        for tab in tabs:
            boxed, lea = one(incoming[tab])
            shown = v.dyn[tab+40]
            layout = v.at(tab+8, 16, ".data.rel.ro")
            check(lea == boxed+3 and v.dyn[tab+32] == v.dyn[shown+24] and
                  v.at(shown+8, 16, ".data.rel.ro") == layout and v.dyn[shown] == pc, "alias tables")
            vt = one(k-16 for k, to in v.dyn.items() if to == boxed)
            down = v.dyn[vt+24]
            check(down in candidates(v, objects["parse"]["functions"]["object_downcast"]), "downcast shape")
            identity = v.at(at_target(v.at(down, 33), down, 8), 16, ".rodata").hex()
            rows.append(dict(error=hex(vt), accessor=hex(boxed), boxed=hex(tab), display=hex(shown),
                             downcast=hex(down), typeid=identity, layout=list(struct.unpack("<QQ", layout))))
        aliases[hex(pc)] = rows
    check([len(r) for r in aliases.values()] == [3, 4, 4], "alias count")

    # Static calls to format_err do not necessarily take its literal route. These
    # callers set RSI to a stack-aligned pointer. Confirm the register transfer and test.
    static = []
    sites = [(pc, call-pc) for fmt in formatters for pc, call in incoming[fmt]]
    check(len(sites) == 26 and {(0x1535fd0, 0x4b2), (0x1535fd0, 0x550), (0x1500e50, 0x347)} <= set(sites),
          "static format users")
    for pc, off in sites:
        code = v.code(pc)
        i = one(i for i, ins in enumerate(code) if ins.address == pc+off)
        call = code[i]
        arg = code[i-1]
        if arg.mnemonic == "mov" and arg.op_str.startswith(("rbx,", "rbp,", "r14,")):
            arg = code[i-2]
        match = re.fullmatch(r"rsi, \[rsp \+ (0x[0-9a-f]+|8)\]", arg.op_str)
        check(arg.mnemonic == "lea" and match and int(match[1], 0) % 8 == 0 and
              call.mnemonic == "call" and call.bytes[0] == 0xe8, "stack argument")
        fmt = at_target(call.bytes, call.address, 1)
        ops = v.code(fmt)
        check([i.mnemonic+" "+i.op_str for i in ops[:3]] == ["mov rdx, rsi", "mov rsi, rdi", "test dl, 1"] and
              ops[3].mnemonic == "jne" and int(ops[3].op_str, 16) == ops[-4].address and
              ops[-4].mnemonic == "shr" and ops[-1].mnemonic == "jmp" and
              ops[-1].op_str == records["msg"]["calls"][0]["to"], "formatter literal route")
        static.append(dict(from_pc=hex(pc), arg=arg.op_str, call=hex(call.address), formatter=hex(fmt),
                           untaken_literal=ops[-1].op_str))
    other = {hex(a): hex(at_target(v.at(a, 16), a, 11)) for a in tail}
    check(len(other) == 8 and len(set(other.values())) == 4 and
          all(dest in records["parse"]["candidates"] and dest != records["parse"]["destination"]
              for dest in other.values()), "outside family choices")
    calls = {tag: [[hex(a), hex(b)] for a, b in incoming[pc]] for tag, pc in wrappers.items()}
    return dict(controls=results, aliases=aliases, other_16_byte_matches=other, wrapper_calls=calls,
                no_direct_incoming=list(map(hex, HOLD)), stack_argument_controls=static)
