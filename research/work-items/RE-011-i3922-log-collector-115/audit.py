"""Resolve edges from the same Rust build as the per-block collector."""
from hashlib import sha256
import struct
import capstone as cs

from objects import Unit, parts, frame, uw
import unwind

START = unwind.ROOT
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
need = uw.require

# Role, target call VA, target callee and compiler symbol fragment.
# These seven links are identified before comparing either body.
DIRECT = (
    ("predicate", 0x16C0152, 0x1450AD0, "6Filter7matches"),
    ("transaction", 0x16C01E4, 0x1756F50, "11Transaction4hash"),
    ("growth", 0x16C03C1, 0x16E0B00, "8grow_one"),
    ("error", 0x16C0497, 0x17024E0, "5owned"),
    ("header", 0x16C050A, 0x172DFC0, "OnceCell"),
    ("log-drop", 0x16C054B, 0x16B9A80, "collector..Log$"),
    ("error-drop", 0x16C0589, 0x16BA050, "collector..SizeError$"),
)


def operand(img, name, va, size):
    pos = img._offset(name, va)
    need(img._offset(name, va + size - 1) == pos + size - 1, "section bounds")
    return img.data[pos:pos + size]


def disp(code, base, i):
    return base + i + 4 + struct.unpack_from("<i", code, i)[0]


def called(img, pc):
    ins = next(MD.disasm(img.body(pc, 6), pc))
    need(ins.mnemonic == "call", "not a call")
    arg, = ins.operands
    if arg.type == cs.CS_OP_IMM:
        return arg.imm
    need(arg.type == cs.CS_OP_MEM and arg.mem.base == cs.x86.X86_REG_RIP, "not a GOT call")
    return int(img.slots[ins.address + ins.size + arg.mem.disp], 16)


def function_link(unit, item, position, label):
    body, links = parts(item)
    ty, name, add = links[position]
    need((ty, add) == (4, -4) and body[position - 1] == 0xe8 and label in name, "callee role")
    return unit.one(name)


def item_data(unit, item, position):
    obj, sec, offset, _ = item
    ty, symbol, add = obj.relocations(sec)[offset + position]
    need((ty, add) == (2, -4), "data operand")
    return unit.static(obj, symbol)


def table(unit, img, item, addr, pos, count):
    obj, section, base = item_data(unit, item, pos)
    need(base == 0 and obj.section(section) == bytes(4 * count), "unfilled table")
    relocs = obj.relocations(section)
    need(set(relocs) == set(range(0, 4*count, 4)), "table relocations")
    code = img.body(addr, item[3])
    va = disp(code, addr, pos)
    raw = operand(img, ".rodata", va, 4*count)
    offsets = []
    for at in sorted(relocs):
        ty, sym, add = relocs[at]
        _, _, sec, begin, _ = obj.syms[sym]
        need(obj is item[0] and ty == 2 and sec == item[1], "table code section")
        block = begin + add - at - item[2]
        need(0 <= block < len(code) and va + struct.unpack_from("<i", raw, at)[0] == addr + block,
             "switch target")
        offsets.append(block)
    return offsets


def match(img, item, addr, role, records):
    body, links = parts(item)
    n = img.frame(addr)["range"]
    need(n == len(body), f"extent {role}")
    native = img.body(addr, n)
    fields = tuple((i, 4) for i in sorted(links))
    need(uw.same_code(body, fields, native) and item[0].relaxed(item[1], item[2], body, native),
         f"fixed bytes {role}")
    need(not uw.differences(frame(item), img.frame(addr)), f"unwind {role}")
    equal = sum(a == b for a, b in zip(body, native))
    records.append(f"{role}\t{addr:#x}\t{n}\t{equal}\t{len(links)}\t{n-4*len(links)}\t{sha256(body).hexdigest()}")


def errors(unit, img, parent):
    for pos, va, length in ((0x4a6, 0x4595c8, 8), (0x4c4, 0x448d8a, 25), (0x4e4, 0x47c3cd, 19)):
        obj, section, base = item_data(unit, parent, pos)
        raw = obj.section(section)[base:base+length]
        need(raw == operand(img, ".rodata", va, length), "budget/literal")
    # First three words only, then follow the drop slot separately.
    obj, section, base = item_data(unit, parent, 0x550)
    need(obj.section(section)[base:base+24] == operand(img, ".data.rel.ro", 0x64094B8, 24), "error box")
    kind, idx, add = obj.relocations(section)[base]
    need((kind, add) == (1, 0) and obj.symbol(idx) == parts(parent)[1][0x5f9][1], "error drop slot")
    need(img.slots[0x64094B8] == "0x16ba050", "target error drop")


def children(unit, img, direct, records):
    tx = direct["transaction"]
    offsets = table(unit, img, tx, 0x1756F50, 7, 5)
    need(offsets == [0x14, 0xa6, 0x54, 0x7d, 0x2b], "transaction arms")
    table(unit, img, direct["error"], 0x17024E0, 0x7f, 4)
    for pos in (0x4b, 0x74, 0x9d, 0xca, 0xe2):
        lock = function_link(unit, tx, pos, "OnceLock")
        dest = called(img, 0x1756F50 + pos - 1)
        match(img, lock, dest, f"lazy-tx-{pos:x}", records)
        # Compare the Rust Location and its complete path by content.
        owner, sec, at = item_data(unit, lock, 0x37)
        loc = owner.section(sec)[at:at+24]
        target_loc = disp(img.body(dest, lock[3]), dest, 0x37)
        need(loc == operand(img, ".data.rel.ro", target_loc, 24), "cache Location")
        n, = struct.unpack_from("<Q", loc, 8)
        ty, sym, add = owner.relocations(sec)[at]
        need(ty == 1, "cache filename relocation")
        ob, s, p = unit.static(owner, sym)
        name = ob.section(s)[p+add:p+add+n]
        need(name == operand(img, ".rodata", int(img.slots[target_loc], 16), n), "cache filename")

    growth = function_link(unit, direct["growth"], 0x36, "finish_grow")
    dest = called(img, 0x16E0B00 + 0x35)
    need(dest == 0x16E0BE0, "growth edge")
    match(img, growth, dest, "finish-grow", records)

    obj, sec, base = item_data(unit, direct["header"], 0x33)
    va = disp(img.body(0x172DFC0, 71), 0x172DFC0, 0x33)
    need(va == 0x640DBB0 and obj.section(sec)[base:base+40] == operand(img, ".data.rel.ro", va, 40),
         "header vtable")
    methods = []
    for pos in (24, 32):
        kind, sym, add = obj.relocations(sec)[base + pos]
        need((kind, add) == (1, 0), "callback relocation")
        callback = unit.one(obj.symbol(sym))
        dest = int(img.slots[va + pos], 16)
        match(img, callback, dest, f"header-slot-{pos}", records)
        (field, (ty, symbol, adj)), = parts(callback)[1].items()
        need(ty == 9 and "6header8supplied" in symbol and adj == -4, "fixture hash boundary")
        methods.append(called(img, dest + field - 2))
    need(methods == [0x1426DC0, 0x1426DC0], "header callback destinations")


def check_frame_calls(body, target, links):
    # The clone calls are dynamic. No relocation identifies their destinations.
    for code, pos in ((body, 0x2FB), (target, 0x303)):
        ins = next(MD.disasm(code[pos:], pos))
        need(ins.mnemonic == "call" and ins.op_str == "qword ptr [rax]", "Bytes clone")
    need("handle_alloc_error" in links[0x598][1] and links[0x598][0] == 9, "box failure")
    need("panic_in_cleanup" in links[0x5C0][1], "double unwind")
    need(len([k for k, sym, _ in links.values() if sym == "_Unwind_Resume" and k == 4]) == 2,
         "both resume calls")


def inspect(unit, img):
    records = ["role\tstart\tbytes\traw_equal\tfields\tfixed_equal\tobject_sha256"]
    need(called(img, 0x2A2E341) == START, "per-block edge")
    need(called(img, 0x16C052A) == 0x141E251, "box allocation error")
    need(called(img, 0x16C0552) == 0x1680CAB, "panic in cleanup")
    parent = unit.entry()
    body, fields = parts(parent)
    target = img.body(START, img.frame(START)["range"])
    need(len(body) == 1541 and len(target) == 1526 and len(fields) == 24, "collector extent")
    need(sha256(target).hexdigest() == "1acc597383a24580b37d0e8f8048100413b56561a53c1dca0600423d39e1d603",
         "collector digest")
    need(len(frame(parent)["sites"]) == len(img.frame(START)["sites"]) == 8, "exception ranges")
    need(uw.cause(frame(parent), img.frame(START)) == "range", "parent differs")
    check_frame_calls(body, target, fields)
    print("parent", len(body), len(target), "raw aligned", sum(a == b for a,b in zip(body, target)),
          sha256(body).hexdigest())
    sites = sorted(p for p, (k, s, _) in fields.items() if k == 4 and s != "_Unwind_Resume")
    direct = {}
    for site, (role, pc, dest, label) in zip(sites, DIRECT, strict=True):
        need(called(img, pc) == dest, "target call")
        child = function_link(unit, parent, site, label)
        match(img, child, dest, role, records)
        direct[role] = child
    errors(unit, img, parent)
    children(unit, img, direct, records)
    need(len(records) == 16, "helper count")
    return ("\n".join(records) + "\n").encode()
