"""Recover the root vtable bindings and independently classify the captured fields."""
from collections import Counter, defaultdict
import struct
import sys

from outside import WORK, STARTS, DIGEST, at_target, check, one

sys.path.insert(0, str(WORK/"RE-009-i3910-a-root-dispatch"))
import map_root
sys.path.pop(0)


def edge(i):
    check(i.mnemonic == "call" and len(i.bytes) == 5 and i.bytes[0] == 0xe8, "direct call")
    return at_target(i.bytes, i.address, 1)


def contains(xs, op, text):
    return any(i.mnemonic == op and i.op_str == text for i in xs)


def calls(xs, start):
    return any(i.mnemonic == "call" and i.bytes[0] == 0xe8 and edge(i) == start for i in xs)


def serializer(v, offset):
    # Independent Exchange encoding path. Identify inputs by their displacement
    # from the common base, separately from any destination in the +24 slots.
    body = v.code(0x5480950)
    n = one(j for j, i in enumerate(body) if i.op_str.endswith(f"[r15 + {offset:#x}]"))
    load, label = body[n:n+2]
    check(label.mnemonic == "lea" and label.op_str.startswith("rdx, [rip "), "key literal")
    key = at_target(label.bytes, label.address, label.size-4)
    call = one(i for i in body[n+2:n+6] if i.mnemonic == "call")
    target = edge(call)
    helper = v.code(target)
    check(calls(helper, 0x57cf860), "key serializer")
    args = [i.op_str for i in body[n+2:n+6] if i.address < call.address and i.mnemonic == "mov"]
    check("rdi, rsp" in args and "rsi, r14" in args, "serializer arguments")
    if load.op_str.startswith("rcx, "):
        length = int(one(i.op_str.split(", ")[1] for i in helper
                         if i.mnemonic == "mov" and i.op_str.startswith("edx, ")), 0)
    else:
        length = int(one(s.split(", ")[1] for s in args if s.startswith("ecx, ")), 0)
    name = v.at(key, length, ".rodata").decode("ascii")
    check(length in range(1, 80) and name.isidentifier(), "Exchange key")

    if load.mnemonic == "movq" and load.op_str.startswith("xmm0, qword ptr"):
        check(contains(helper, "movsd", "qword ptr [rsp + 8], xmm0") and
              contains(helper, "movsd", "xmm0, qword ptr [rsp + 8]") and calls(helper, 0x4e380c0),
              "floating-point serializer")
        number = v.code(0x4e380c0)
        check(contains(number, "mov", "byte ptr [rax + rsi], 0xcb") and
              contains(number, "movq", "rax, xmm0") and contains(number, "bswap", "rax"),
              "MessagePack binary64")
        role = "double"
    elif load.mnemonic == "movzx" and load.op_str.startswith("r8d, byte ptr"):
        check(contains(helper, "mov", "ebp, r8d") and contains(helper, "or", "bpl, 0xc2") and
              contains(helper, "movzx", "edi, bpl"), "MessagePack boolean")
        role = "byte"
    else:
        reg = load.op_str.split(",")[0]
        check(load.mnemonic == "mov" and reg in ("rcx", "r8") and "qword ptr" in load.op_str and
              contains(helper, "mov", "r14, "+reg) and contains(helper, "mov", "rdx, r14") and
              calls(helper, 0x57d00b0), "word argument chain")
        number = v.code(0x57d00b0)
        check(all(contains(number, "mov", f"qword ptr [rbx + 8], {i:#x}") for i in range(0xcc, 0xd0)),
              "MessagePack unsigned integer cases")
        role = "word"
    return dict(role=role, address=key, name=name, load=load.address, raw=load.bytes.hex(),
                call=call.address, serializer=target)


def dispatch(v):
    check(map_root.SHA == DIGEST and v.sizes[map_root.START] == map_root.END-map_root.START,
          "dispatch function")
    # The preexisting collector checks 74 exterior captures, the 59 table
    # loads, two singleton lists, five call edges and the loader bindings.
    # It only tests membership in 'frames' for the pointed-to methods.
    visible = {**v.sizes, **dict.fromkeys(STARTS)}
    result = map_root.collect(lambda section, a, n: v.at(a, n, section), visible, v.dyn)
    rows = []
    for item in result["rows"]:
        pc = item["visitor"]
        if pc not in STARTS:
            continue
        offset = one(item["state_offsets"])
        slot = item["slot"]
        label = serializer(v, offset)
        expected = 1 if label["role"] == "byte" else 8
        check(item["size"] == item["alignment"] == expected and item["drop"] == 0 and
              item["captures"] == [slot+15], "vtable layout")
        rows.append(dict(**item, offset=offset, **label))
    check(len(rows) == 9 and len({r["table"] for r in rows}) == 4 and
          Counter(r["role"] for r in rows) == {"double": 2, "word": 3, "byte": 4}, "nine slots")
    mapping = {p: one({r["role"] for r in rows if r["visitor"] == p}) for p in STARTS}
    check(set(mapping.values()) == {"double", "word", "byte"}, "ambiguous slot family")
    incoming = {pc: sorted(k for k, dest in v.dyn.items() if dest == pc) for pc in STARTS}
    check(sum(map(len, incoming.values())) == 65, "loader references")
    return mapping, dict(rows=rows, incoming=incoming, calls=result["calls"], body_sha256=result["body_sha256"])
