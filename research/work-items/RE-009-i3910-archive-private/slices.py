"""Static def-use slices for the middle of 0x5828a30. No concrete inputs.

The allocation, lookup, tracker update and cleanup are outside this slice.
Follow both successors of every conditional branch, including infeasible
combinations. Calls supply symbolic outputs. Registers in the ABI clobber
set become undefined. No captured instructions or callees execute.
"""
from collections import Counter
import hashlib
import json

from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM


def check(ok, reason):
    if not ok:
        raise ValueError("middle slice: " + reason)


# These are the only subregisters used in this slice. For a write to a low
# byte only its low byte remains defined. A later full-width read of a
# partially defined register fails unless the value is copied as-is.
ALIAS = {f"e{n}x": f"r{n}x" for n in "abcd"}
ALIAS.update(al="rax", edx="rdx", esi="rsi", r8d="r8", r12d="r12", r12b="r12",
             r13d="r13", r13b="r13", r14d="r14")
CLOBBER = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8")
ARITY = dict(key=3, utc=1, writer=3, encode=3, put=5, free=3, io=1)


def low(v):
    if isinstance(v, int):
        return v & 255
    if isinstance(v, tuple) and v[0] == "low":
        return v[1]
    return ("byte", v)


def full(v):
    check(not isinstance(v, tuple) or v[0] != "low", "undefined upper bytes")
    return v


def expressions(code, calls, inverse):
    # The matching prefix outside call displacements establishes the inputs.
    # Stack values are symbolic words at the observed widths. In particular
    # the dword at +4 belongs to one side and the byte at +7 to the other.
    # No path in either body reads both.
    origin = code[0].address
    end, = (op.address for op in code if op.mnemonic == "mov"
            and op.op_str == "ecx, 0x1fffe5")
    submit, = (op.address for op in code if op.mnemonic == "mov"
               and op.op_str == "rsi, qword ptr [r15 + 0x38]")
    failure, = (op.address for op in code if op.mnemonic == "mov" and op.op_str == "edi, 8")
    begin = origin + 0xe5
    by_address = {op.address: op for op in code if begin <= op.address < end}
    check(code[0].mnemonic == "push" and calls[0xdf] == "alloc", "entry")
    initial = {"rax": "pair", "rbp": "tracker", "r12": "row", "rbx": "height",
               "r14": "table", "r15": "archive", "rsp": "stack",
               ("stack", 0x28): "batch", ("stack", 0x30): "row",
               ("tracker", 0): "tag", ("tracker", 16): "last",
               ("archive", 0x40): "kind", (("archive", 0x48), 0): "writer_word"}
    routes = [(begin, initial, (), ())]
    visited, result = set(), []
    while routes:
        pc, state, tests, effects = routes.pop()
        flags = None
        budget = len(by_address)
        while pc in by_address:
            budget -= 1
            check(budget >= 0 and len(tests) < 24, "cyclic middle")
            visited.add(pc)
            op = by_address[pc]
            src = op.operands
            pc += op.size
            name = op.mnemonic

            def addr(o):
                if o.type == X86_OP_REG:
                    key = op.reg_name(o.reg)
                    return ALIAS.get(key, key)
                check(o.type == X86_OP_MEM and not o.mem.index and not o.mem.segment,
                      "address mode")
                return full(state[op.reg_name(o.mem.base)]), o.mem.disp

            def read(o):
                v = o.imm if o.type == X86_OP_IMM else state[addr(o)]
                return low(v) if o.size == 1 else v

            def save(v):
                key = addr(src[0])
                state[key] = ("low", v) if src[0].size == 1 else v

            if name in ("mov", "movabs", "movzx"):
                save(read(src[1]))
            elif name == "lea":
                save(addr(src[1]))
            elif name in ("test", "cmp", "bt"):
                flags = name, full(read(src[0])), full(read(src[1]))
            elif name == "seta":
                check(flags and flags[0] == "cmp", "unsigned comparison")
                save(("above", *flags[1:]))
            elif name == "cmovs":
                check(flags and flags[0] == "test", "signed error tag")
                save(("if-negative", flags[1], full(read(src[1])), full(read(src[0]))))
            elif name in ("xor", "add", "or"):
                if name == "xor" and addr(src[0]) == addr(src[1]):
                    save(0)
                else:
                    save((name, full(read(src[0])), full(read(src[1]))))
                flags = None
            elif name == "call":
                role = calls[op.address - origin]
                args = tuple(full(state[key]) for key in ARGS[:ARITY[role]])
                stack = lambda *slots: tuple(full(state["stack", k]) for k in slots)
                if role == "writer":
                    args += stack(8, 0x38, 0x40)
                if role == "encode":
                    args += stack(8, 16, 24, 0x80, 0x88)
                    args += (low(state["stack", 0x8c]),)
                # The identical tail reads these stack slots after unwind.
                # For encode the output buffer is clobbered and may be
                # partially filled. Its input and address are already in args.
                live = ()
                if role in ("key", "utc", "writer", "encode", "io"):
                    live = stack(0x28, 0x30, 0x70)
                    if role in ("utc", "writer"):
                        live += stack(0xa0, 0xa8)
                    if role in ("encode", "io"):
                        live += stack(0x68, 0x78)
                effects += ((role, args, live),)
                for r in CLOBBER:
                    state.pop(r, None)
                flags = None
                if role == "key":
                    check(args == (("stack", 0xa0), "table", "height"), "key arguments")
                    state.update({("stack", 0xa0): "key_cap", ("stack", 0xa8): "key_ptr",
                                  ("stack", 0xb0): "key_len"})
                elif role == "utc":
                    check(args == (("stack", 8),), "time result")
                    state["stack", 8] = "time"
                elif role == "encode":
                    check(args[:3] == (("stack", 0x38), "row", ("stack", 0x80)),
                          "encode arguments")
                    state.update({("stack", 0x38): "status", ("stack", 0x40): "error_1",
                                  ("stack", 0x48): "error_2", ("stack", 8): "value_cap",
                                  ("stack", 16): "value_ptr", ("stack", 24): "value_len"})
            elif name == "jmp":
                pc = src[0].imm
            elif name.startswith("j"):
                check(flags is not None, "no local flag producer")
                taken, skipped = src[0].imm, pc
                if name in inverse:
                    taken, skipped, name = skipped, taken, inverse[name]
                routes.append((skipped, state.copy(), tests + ((name, flags, False),), effects))
                tests += ((name, flags, True),)
                pc = taken
                flags = None
            else:
                raise ValueError("unexpected instruction " + name)
        if pc == end:
            exit_kind = "tracking"
            live = ("rax", "rbx", "rbp", "r12", "r15", ("stack", 0x60))
        elif pc == submit:
            exit_kind = "submit-stale"
            live = ("r12", "r15")
        else:
            check(pc == failure, "unidentified exit")
            exit_kind, live = "allocation-failed", ()
        outputs = tuple(full(state[k]) for k in live)
        if exit_kind != "allocation-failed":
            outputs += tuple(full(state[k]) for k in
                             (("pair", 0), ("pair", 8), ("stack", 0x28), ("stack", 0x30)))
        result.append((tests, effects, exit_kind, outputs))
    check(visited == by_address.keys(), "unvisited middle instruction")
    return result, dict(begin=begin - origin, end=end - origin, instructions=len(visited))


def compare_slices(native, compiled, calls_a, calls_b, inverse):
    a, target = expressions(native, calls_a, inverse)
    b, candidate = expressions(compiled, calls_b, inverse)
    check(a == b, "different path conditions, arguments, effects or outputs")
    check(len(a) == 650, "syntactic route count")
    for _, effects, exit_kind, live in a:
        if exit_kind == "allocation-failed":
            check(not effects, "allocation failure effects")
            continue
        check(live[-4:] == ("height", "row", "batch", "row"), "ownership")
        if exit_kind == "submit-stale":
            check(live[:2] == ("row", "archive") and
                  effects == (("free", ("pair", 16, 0), ()),), "stale")
            continue
        check(live[0] == ("byte", "kind") and
              live[2:6] == ("tracker", "row", "archive", "height"), "tracker inputs")
        target_put, = (args for name, args, _ in effects if name == "put")
        check(target_put[:3] == ("batch", "key_ptr", "key_len") and
              target_put[3:] in (("value_ptr", "value_len"), (1, 0)), "put")
    raw = json.dumps(a, separators=(",", ":")).encode()
    return dict(native=target, compiled=candidate, routes=len(a),
                exits=dict(Counter(path[2] for path in a)),
                route_sha256=hashlib.sha256(raw).hexdigest())
