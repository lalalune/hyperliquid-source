"""Adapted from RE-002-i3929-elf-price-readers/check.py (MIT). Compare #115 price and signed size readers, visitors, GOT slots and RELRO objects."""
import json
from collections import defaultdict, Counter
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from vaults_registry_i3925 import load, upsert_windows
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
if not (u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


def raw(sec, va, n):
    at = t._offset(sec, va)
    if not (t._offset(sec, va+n-1) == at+n-1):
        raise AssertionError()
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def same(o, s, f):
    return (f in t.fdes and all(r in (2, 4, 9) for r, _, _ in o.relocations(s).values())
            and u.same_code(o.section(s), [(k, 4) for k in sorted(o.relocations(s))], body(f)))


def resolve(o, i):
    _, _, s, x, _ = o.syms[i]
    if s:
        return (o, s) if x == 0 else None
    refs = index.get((o.group, o.symbol(i)), [])
    if len(refs) == 1:
        return refs[0]
    return None


if not (sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"):
    raise AssertionError()
sec = t.secs[".rela.dyn"]
dynamic = {}
for address, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    if not (address not in dynamic):
        raise AssertionError()
    dynamic[address] = (info, add)
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
for path in sorted(root.glob("*/release/deps/*.rcgu.o")):
    if "no-opt" in path.name or "pre-lto" in path.name:
        continue
    obj = u.Object(path.read_bytes())
    obj.group = path.relative_to(root).parts[0]
    obj.name = obj.group + "/" + path.name
    objects.append(obj)
    for pos, typ, s, x, n in obj.syms:
        if typ in (1, 2) and s and n and x == 0 and n == len(obj.section(s)):
            index[obj.group, obj.text(pos)].append((obj, s))


def pc(f, k):
    return f+k+4+struct.unpack_from("<i", body(f), k)[0]


def check_data(a, o, s, j, ptr):
    b = o.section(s)
    got = raw(".data.rel.ro", a, len(b))
    slot = {a+k: dynamic[a+k] for k in range(len(b)) if a+k in dynamic}
    rel = dict(offset=j, kind=8, addend=ptr)
    result = bp.compare_data(b, got, [rel], slot, a)
    if not (result["raw_equal"] and result["relocation_qualified"]):
        raise AssertionError()
    bad = got[:8]+bytes([got[8] ^ 1])+got[9:]
    if not (not bp.compare_data(b, bad, [rel], slot, a)["relocation_qualified"]):
        raise AssertionError()
    for candidate, refs in ((got[:-1], [rel]), (got, []), (got, [dict(rel, addend=ptr+1)])):
        try:
            bp.compare_data(b, candidate, refs, slot, a)
        except ValueError:
            continue
        raise AssertionError("corruption accepted")
    if a not in data:
        print("D", hex(a), b.hex(), j, hex(ptr), prior[a])
        data[a] = result
    if not (result == data[a]):
        raise AssertionError()


field_types = Counter()
hashes = set()


def check_code(f, o, s):
    if not (same(o, s, f)):
        raise AssertionError()
    dst, src = body(f), o.section(s)
    fields = sorted(o.relocations(s))
    masks = [(j, 4) for j in fields]
    if not (len({i for k in fields for i in range(k, k+4)}) == 4*len(fields)):
        raise AssertionError()
    if not (not u.same_code(src, masks, dst[:-1])):
        raise AssertionError()
    if not (not u.same_code(src, masks, bytes([dst[0]^1])+dst[1:])):
        raise AssertionError()
    if f in code:
        if not (code[f][0] == u.cause(o.frame(s, 0), t.frame(f))):
            raise AssertionError()
    else:
        operands = set()
        md.detail = True
        for ins in md.disasm(dst, f):
            if ins.disp_size == 4 and "[rip " in ins.op_str:
                operands.add(ins.address-f+ins.disp_offset)
            if ins.imm_size == 4 and (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)):
                operands.add(ins.address-f+ins.imm_offset)
        if not (ins.address + ins.size == f + len(dst)):
            raise AssertionError()
        if not (set(fields) <= operands):
            raise AssertionError()
        cause = u.cause(o.frame(s, 0), t.frame(f))
        eq = sum(a == b for a, b in zip(dst, src))
        print("F", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), cause,
              sha256(src).hexdigest(), sha256(dst).hexdigest(), eq, len(fields), ",".join(map(str, fields)) or "-")
        code[f] = cause, eq, len(fields)
        if sys.argv[3:] == ["readers"]:
            hashes.add(sha256(src).digest())
            for k, (kind, sym, addend) in sorted(o.relocations(s).items()):
                field_types[kind, addend] += 1
                damaged = bytearray(dst)
                damaged[k] ^= 1
                if not (u.same_code(src, masks, damaged)):
                    raise AssertionError()
                if not (not u.same_code(src, [m for m in masks if m[0] != k], dst)):
                    raise AssertionError()
                if not (damaged[k:k+4] != dst[k:k+4]):
                    raise AssertionError()


prior = {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        va, size, kind, compared, owner = row.split("\t")
        a = int(va, 16)
        prior[a] = int(compared)
# A pooled string can occupy a nonzero subrange of a data section.
pool = defaultdict(list)
for o in objects:
    for pos, typ, s, x, n in o.syms:
        if typ == 1 and s and n and o.text(pos):
            pool[o.text(pos)].append((o, s, x, n))


def data_ref(o, s, k):
    r, i, add = o.relocations(s)[k]
    if not ((r, add) == (2, -4)):
        raise AssertionError()
    _, _, d, x, n = o.syms[i]
    if d:
        return o.section(d)[x:x+n] if n else o.section(d)[x:]
    (q, d, x, n), = pool[o.symbol(i)]
    return q.section(d)[x:x+n]


def location(o, s, a):
    b = o.section(s)
    if not (len(b) == 24 and sorted(o.relocations(s)) == [0]):
        raise AssertionError()
    kind, i, add = o.relocations(s)[0]
    _, _, ps, off, _ = o.syms[i]
    if not (kind == 1 and ps and off+add >= 0):
        raise AssertionError()
    zero, n, line, col = struct.unpack("<QQII", b)
    ptr = dynamic[a][1]
    path = o.section(ps)[off+add:off+add+n]
    if not (not zero and path == raw(".rodata", ptr, n) != raw(".rodata", ptr+1, n)):
        raise AssertionError()
    if not (path.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/")):
        raise AssertionError()
    check_data(a, o, s, 0, ptr)
    locations[a] = path.decode(), line, col
    return line, col


data, code, locations = {}, {}, {}
# Resolve the lazy-binding jump through the ELF's symbol index.
stub = raw(".plt", 0x63f0a50, 6)
if not (stub[:2] == bytes.fromhex("ff25")):
    raise AssertionError()
slot = 0x63f0a56+struct.unpack_from("<i", stub, 2)[0]
section = t.secs[".rela.plt"]
entries = struct.iter_unpack("<QQq", raw(".rela.plt", section["address"], section["size"]))
(info, delta), = [(info, delta) for at, info, delta in entries if at == slot]
if not (slot == 0x64ee178 and (info & 0xffffffff, delta) == (7, 0)):
    raise AssertionError()
symbol = list(t._symtab(".dynsym", ".dynstr"))[info >> 32][0]
if not (symbol == "_Unwind_Resume"):
    raise AssertionError()
print("PLT", stub.hex(), hex(slot), info >> 32, symbol)

# (vtable, a containing caller FDE, call site)
if not (sys.argv[3:] in ([], ["size"], ["extra-io"], ["readers"], ["original-memchr"], ["no-raw"])):
    raise AssertionError()
size = len(sys.argv) == 4
sites = {0x4217720: (0x6483378, 0x3753020, 0x3753156)} if size else {
    0x3f0f350: (0x6474ed8, 0x375b2d0, 0x375b406),
    0x3f10130: (0x6474bb8, 0x375f960, 0x375fa96),
}
def jump_table(f, o, s, field=280):
    # Only test the reader's own dispatch. No .rodata registration.
    addr = pc(f, field)
    q, d = resolve(o, o.relocations(s)[field][1])
    if not (q == o and q.section(d) == bytes(132)):
        raise AssertionError()
    fields = q.relocations(d)
    if not (sorted(fields) == list(range(0, 132, 4))):
        raise AssertionError()
    starts = {a for a, *_ in md.disasm_lite(body(f), f)}
    placed = bytearray()
    delta = []
    for j, (r, i, add) in sorted(fields.items()):
        if not (r == 2 and resolve(q, i) == (o, s)):
            raise AssertionError()
        off = add-j
        if not (f+off in starts):
            raise AssertionError()
        delta.append(off)
        placed.extend(struct.pack("<i", f+off-addr))
    if not (placed == raw(".rodata", addr, 132) != raw(".rodata", addr+4, 132)):
        raise AssertionError()
    if not (len(set(delta)) == 6):
        raise AssertionError()
    if not ([i+91 for i, x in enumerate(delta) if x != delta[1]] == list(b"[fnt{")):
        raise AssertionError()
    print("switch", hex(f), hex(addr), sha256(placed).hexdigest(), delta)


def reader_edges(reader, key):
    def child(ref, offset):
        obj, sec = ref
        r, sym, add = obj.relocations(sec)[offset]
        if not (add == -4 and r in (2, 4, 9)):
            raise AssertionError()
        return resolve(obj, sym)

    def detector(slot, ref):
        # Follow the GOT to the initial function pointer, before any dynamic dispatch.
        storage, start, sse, avx = {
            0x64eb010: (0x64fdc08, 0x47562d0, 0x4756370, 0x4756330),
            0x64eb018: (0x64fdc00, 0x4756570, 0x47569d0, 0x47565d0),
        }[slot]
        if not (dynamic[slot] == (8, storage) and dynamic[storage] == (8, start)):
            raise AssertionError()
        q, d = ref
        if not (q.section(d) == raw(".data", storage, 8) == bytes(8)):
            raise AssertionError()
        ((zero, (kind, sym, add)),) = q.relocations(d).items()
        if not ((zero, kind, add) == (0, 1, 0)):
            raise AssertionError()
        probe = resolve(q, sym)
        check_code(start, *probe)
        if not (pc(start, 70) == slot and child(probe, 70) == ref):
            raise AssertionError()
        for j, dest in [(27, sse), (63, avx)]:
            if not (pc(start, j) == dest):
                raise AssertionError()
            check_code(dest, *child(probe, j))
        # The two detectors have the same shape. Their dispatch arguments differ.
        twin = 0x47562d0 if start == 0x4756570 else 0x4756570
        if not (same(*probe, twin) and pc(twin, 70) != slot and pc(twin, 27) != sse):
            raise AssertionError()
        print("dispatch", *map(hex, (slot, storage, start, sse, avx, twin)))

    num = child(key, 55)
    if not (pc(0x3f4ca70, 55) == 0x3ef3110 and pc(0x3f4c9b0, 55) == 0x3ef2dc0):
        raise AssertionError()
    if not ("5implsj" in key[0].symbol(key[0].relocations(key[1])[55][1])):
        raise AssertionError()
    if not (same(*num, 0x3ef2dc0)):
        raise AssertionError()
    for offset, va, ptr, label in [(284, 0x5c54bd0, 0x44f07a, b"invalid type: "),
                                   (370, 0x5c54c30, 0x446a6b, b"invalid value: ")]:
        error = child(num, offset)
        if not (dynamic[pc(0x3ef3110, offset)] == (8, va)):
            raise AssertionError()
        if not (same(*error, 0x5c54bd0) and same(*error, 0x5c54c30)):
            raise AssertionError()
        template = bytes([len(label)]) + label + b"\xc0\x0b, expected \xc0\0"
        if not (pc(va, 75) == ptr):
            raise AssertionError()
        if not (data_ref(*error, 75) == raw(".rodata", ptr, len(template)) == template):
            raise AssertionError()
        wrong = 0x44f07a if offset == 370 else 0x446a6b
        if not (raw(".rodata", wrong, len(template)) != template):
            raise AssertionError()
        print("template", hex(va), hex(ptr), template)
    peek = child(reader, 143)
    roots = [(0x3ef3110, num), (0x3ef1a90, peek), (0x3ef3450, child(reader, 1292)),
             (0x5c56920, child(peek, 39)), (0x5c56b60, child(reader, 397))]
    for start, (obj, sec) in roots:
        check_code(start, obj, sec)
        for k, (r, sym, add) in sorted(obj.relocations(sec).items()):
            a = dest = pc(start, k)
            name = obj.symbol(sym)
            ref = child((obj, sec), k)
            if r == 9:
                info, dest = dynamic[a]
                if not (raw(".got", a, 8) == bytes(8)):
                    raise AssertionError()
                if name == "memcpy":
                    if not (a == 0x64df508 and (info & 0xffffffff, dest) == (6, 0)):
                        raise AssertionError()
                    if not (list(t._symtab(".dynsym", ".dynstr"))[info >> 32][0] == name):
                        raise AssertionError()
                else:
                    if not (info == 8):
                        raise AssertionError()
            print("binding", hex(start), k, r, hex(a), hex(dest), name)
            if name == "memcpy":
                continue
            if a in (0x64eb010, 0x64eb018):
                if not (r == 9):
                    raise AssertionError()
                detector(a, ref)
            elif a in (0x646d730, 0x647b270):
                if not (start == 0x3ef3110 and r == 2):
                    raise AssertionError()
                q, d = ref
                if not (q.section(d) == header and sorted(q.relocations(d)) == [24]):
                    raise AssertionError()
                kind, i, delta = q.relocations(d)[24]
                if not ((kind, delta) == (1, 0)):
                    raise AssertionError()
                check_data(a, q, d, 24, 0x38db760)
                fmt = resolve(q, i)
                check_code(0x38db760, *fmt)
                if not (pc(0x38db760, 14) == 0x94518f):
                    raise AssertionError()
                if not (data_ref(*fmt, 14) == raw(".rodata", 0x94518f, 5) == b"usize"):
                    raise AssertionError()
                other = {0x646d730: 0x646b0f0, 0x647b270: 0x647b210}[a]
                if not (pc(0x3ef2dc0, k) == other and dynamic[other+24] == (8, 0x38db960)):
                    raise AssertionError()
                if not (pc(0x38db960, 14) == 0x94518c and raw(".rodata", 0x94518c, 3) == b"u64"):
                    raise AssertionError()
                if not (not same(*fmt, 0x38db960)):
                    raise AssertionError()
                print("key", hex(a), "usize", hex(other), "u64")
            elif r == 2:
                location(*ref, a)
            elif name == "_Unwind_Resume":
                if not (r == 4 and dest == 0x63f0a50):
                    raise AssertionError()
            elif dest == 0x3f3c090:
                if not ("ErrorCode" in name and not same(*ref, dest)):
                    raise AssertionError()
                mismatches[dest] = len(body(dest)), len(ref[0].section(ref[1]))
            else:
                check_code(dest, *ref)


windows, mismatches, got = [], {}, {}
checked = set()
for f, (table, caller, ip) in sites.items():
    if not ((ip, 5, "call", hex(f)) in md.disasm_lite(body(caller), caller)):
        raise AssertionError()
    print("caller", hex(caller), hex(t.fdes[caller]["end"]), hex(t.fdes[caller]["fde"]),
          hex(ip), body(caller)[ip-caller:ip-caller+5].hex(), hex(f))
    label = "3qty2Px" if caller == 0x375b2d0 else "5other7OtherPx"
    if size:
        label = "5sizes3Szi"
    [(co, cs)] = [(obj, sec) for obj in objects for names, sec, x, n in obj.functions()
                  if n == 620 and not x and "9visit_map" in names[0] and label in names[0]]
    check_code(caller, co, cs)
    if not ("6MapKey" in co.symbol(co.relocations(cs)[151][1])):
        raise AssertionError()
    if not ("deserialize_u64" in co.symbol(co.relocations(cs)[151][1])):
        raise AssertionError()
    if not (pc(caller, 151) == 0x3f4ca70):
        raise AssertionError()
    if not (pc(caller, 311) == f and ip-caller == 310):
        raise AssertionError()
    o, s = resolve(co, co.relocations(cs)[311][1])
    for off, (kind, index_id, addend) in sorted(co.relocations(cs).items()):
        print("map", hex(caller), off, kind, addend, hex(pc(caller,off)), co.symbol(index_id))
    # Distinct table choices distinguish identical unplaced code.
    if not size:
        alternate = next(g for g in sites if g != f)
        if not (same(o, s, alternate) and pc(alternate, 835) != table):
            raise AssertionError()
    if not (pc(caller, 568) == 0x647dd08):
        raise AssertionError()
    if not (data_ref(co, cs, 538)[:13] == raw(".rodata", pc(caller, 538), 13) == b"duplicate key"):
        raise AssertionError()
    key_obj, key_sec = resolve(co, co.relocations(cs)[151][1])
    if not (len(key_obj.section(key_sec)) == 175 and len(body(0x3f4ca70)) == 184):
        raise AssertionError()
    print("key mismatch", hex(caller), "0x3f4ca70", len(body(0x3f4ca70)), 175)
    if size and sys.argv[3] == "extra-io":
        if not (sys.argv[2] == "--compare"):
            raise AssertionError()
        src = o.section(s)
        if not (not same(o, s, f) and len(src) == 1724):
            raise AssertionError()
        if not (src[0x59a:0x59e] == bytes.fromhex("498b7f08")):
            raise AssertionError()
        if not (body(f)[0x59a:0x5a1] == bytes.fromhex("4c89ff4883c708")):
            raise AssertionError()
        print("extra io users", hex(f), len(src), sha256(src).hexdigest(),
              src[0x59a:0x59e].hex(), body(f)[0x59a:0x5a1].hex())
        sys.exit()
    if size:
        check_code(f, o, s)
        if not (code[f] == ("equal", 1563, 43) and code[caller] == ("equal", 571, 14)):
            raise AssertionError()
        if not (len(o.section(s)) == 1727 and all(o.section(s)[k:k+4] == bytes(4) for k in o.relocations(s))):
            raise AssertionError()
        if not (pc(f, 245) == 0x7c7738):
            raise AssertionError()
        jump_table(f, o, s, 245)
        if not (pc(f, 196) == pc(f, 530) == 0x3ef2440):
            raise AssertionError()
        if not (pc(f, 325) == pc(f, 631) == 0x3f4cb30):
            raise AssertionError()
        if not (pc(f, 466) == 0x3fbc6a0 and "deserialize_i64" in o.symbol(o.relocations(s)[466][1])):
            raise AssertionError()
        if not (pc(f, 608) == 0x41fbb80 and pc(f, 1362) == 0x45a8f80):
            raise AssertionError()
        if not (pc(f, 1039) == 0x42327b0 and pc(f, 1442) == 0x4232440):
            raise AssertionError()
        ops = {a: (m, args) for a, _, m, args in md.disasm_lite(body(f), f)}
        if not (ops[0x4217971] == ("test", "r14, r14")):
            raise AssertionError()
        if not (ops[0x4217974] == ("jns", "0x4217a02")):
            raise AssertionError()
        if not (ops[0x421797f] == ("call", "0x41fbb80")):
            raise AssertionError()
        if not (ops[0x4217cbd] == ("add", "rdi, 8")):
            raise AssertionError()
        if not (pc(f, 951) == pc(f, 1350) == pc(f, 1409) == table):
            raise AssertionError()
        q, d = resolve(o, o.relocations(s)[951][1])
        if not (q.section(d) == header and sorted(q.relocations(d)) == [24]):
            raise AssertionError()
        kind, i, add = q.relocations(d)[24]
        if not ((kind, add) == (1, 0)):
            raise AssertionError()
        fmt = 0x4229970
        check_data(table, q, d, 24, fmt)
        refs = [(f, o, s), (caller, co, cs), (fmt, *resolve(q, i)),
                (0x41fbb80, *resolve(o, o.relocations(s)[608][1]))]
        for g, obj, sec in refs[2:]:
            check_code(g, obj, sec)
            k = 37 if g == fmt else 25
            want = (b"\x03i64\xc0\x0c for SziPriv\0" if g == fmt else
                    b"\x0einvalid value \xc0\x1e for SziPriv when visiting u64\0")
            if not (data_ref(obj, sec, k)[:len(want)] == raw(".rodata", pc(g, k), len(want)) == want):
                raise AssertionError()
            print("literal", hex(pc(g, k)), want)
        if not (not same(o, s, 0x4216900) and not same(o, s, 0x4217050)):
            raise AssertionError()
        for k in o.relocations(s):
            damaged = bytearray(body(f))
            damaged[k] ^= 1
            if not (u.same_code(o.section(s), [(j, 4) for j in sorted(o.relocations(s))], damaged)):
                raise AssertionError()
            if not (f+k+4+struct.unpack_from("<i", damaged, k)[0] != pc(f, k)):
                raise AssertionError()
        print("masked destination changes", hex(f), len(o.relocations(s)))
        windows.append((f, (o, s), "JSON signed size reader via SziPriv, public wrapper unresolved"))
        if not ("invalid_length" in o.symbol(o.relocations(s)[1362][1])):
            raise AssertionError()
        refs = refs[:2] + [(0x45a8f80, *resolve(o, o.relocations(s)[1362][1])),
                           (0x4232440, *resolve(o, o.relocations(s)[1442][1]))]
        if not (pc(0x45a8f80, 29) == 0x64df6c8 and dynamic[0x64df6c8] == (8, 0x1689420)):
            raise AssertionError()
        if not (pc(0x45a8f80, 51) == 0x452a050 and pc(0x45a8f80, 73) == 0x46f32c0):
            raise AssertionError()
    else:
        check_code(f, o, s)
        if not (raw(".text", f, len(body(f))) == body(f)):
            raise AssertionError()
        windows.append((f, (o, s), "JSON nonzero price reader via PxPriv, public wrapper unresolved"))
        if not (len(o.relocations(s)) == 42):
            raise AssertionError()
        if not (not same(o, s, 0x269c7a0)):
            raise AssertionError()
        if not (code[f][0] == code[caller][0] == "equal"):
            raise AssertionError()
        # Verify both paths out of the number parser on instruction boundaries.
        decoded = {a-f: (m, args) for a, _, m, args in md.disasm_lite(body(f), f)}
        if not (decoded[0xc1] == ("je", hex(f+0x21b))):
            raise AssertionError()
        if not (decoded[0xe6] == ("js", hex(f+0x246))):
            raise AssertionError()
        if not (decoded[0x240] == ("jns", hex(f+0xec))):
            raise AssertionError()
        if not (decoded[0xd8] == decoded[0x232] == ("jne", hex(f+0x4e1))):
            raise AssertionError()
        if not (pc(f, 180) == pc(f, 524) == 0x3ef2440):
            raise AssertionError()
        print("dispatch", hex(f), [hex(f+j) for j in (0xc1, 0xe6, 0x240, 0x4e1)])
        if not (all(o.section(s)[k:k+4] == bytes(4) for k in o.relocations(s))):
            raise AssertionError()
        jump_table(f, o, s)
        seq, zero, unsigned, neg = [pc(f, k) for k in (348, 253, 1304, 588)]
        if not ((zero, unsigned, neg) == (0x3bd00d0, 0x3bd0860, 0x3bd0080)):
            raise AssertionError()
        if not (seq == {0x3f0f350: 0x3bd07a0, 0x3f10130: 0x3bd0490}[f]):
            raise AssertionError()
        if not (pc(f, 835) == pc(f, 1262) == pc(seq, 168) == table):
            raise AssertionError()
        q, d = resolve(o, o.relocations(s)[835][1])
        if not (q.section(d) == header and sorted(q.relocations(d)) == [24]):
            raise AssertionError()
        kind, i, add = q.relocations(d)[24]
        if not ((kind, add) == (1, 0)):
            raise AssertionError()
        fmt = dynamic[table+24][1]
        check_data(table, q, d, 24, fmt)
        refs = [(f, o, s), (seq, *resolve(o, o.relocations(s)[348][1])),
                (zero, *resolve(o, o.relocations(s)[253][1])),
                (unsigned, *resolve(o, o.relocations(s)[1304][1])),
                (neg, *resolve(o, o.relocations(s)[588][1])), (fmt, *resolve(q, i))]
        if not (fmt == 0x3c4cea0):
            raise AssertionError()
        if not (pc(zero, 13) == pc(unsigned, 13) == 0x64e0a98 and pc(neg, 13) == 0x64e0bc8):
            raise AssertionError()
        if not (all(pc(a, 52) == 0x46f3350 for a in (zero, neg, unsigned))):
            raise AssertionError()
        # These two helpers have identical instructions outside relocations.
        # Check the actual signed and unsigned destinations independently.
        if not (same(*refs[2][1:], neg)):
            raise AssertionError()
        if not (pc(neg, 25) != pc(zero, 25)):
            raise AssertionError()
        for k in (348, 253, 835, 1262, 1304, 588):
            damaged = bytearray(body(f))
            damaged[k] ^= 1
            if not (u.same_code(o.section(s), [(j, 4) for j in sorted(o.relocations(s))], damaged)):
                raise AssertionError()
            if not (f+k+4+struct.unpack_from("<i", damaged, k)[0] != pc(f, k)):
                raise AssertionError()
        print("masked destination changes", hex(f), 6)
        print("path", *map(hex, (f, seq, neg, zero, unsigned, table, fmt)))
    for g, obj, sec in refs:
        if not same(obj, sec, g):
            print("miss", hex(g), len(body(g)), len(obj.section(sec)), obj.section_name(sec))
            mismatches[g] = len(body(g)), len(obj.section(sec))
            continue
        check_code(g, obj, sec)
        if g in checked:
            continue
        checked.add(g)
        print("source", hex(g), obj.name, sec, obj.section_name(sec))
        for k, (r, sym, add) in sorted(obj.relocations(sec).items()):
            if not (r in (2, 4, 9) and add == -4):
                raise AssertionError()
            name, ref = obj.symbol(sym), resolve(obj, sym)
            a = dest = pc(g, k)
            if r == 9:
                typ, dest = dynamic[a]
                if not (typ == 8 and dest in t.fdes and raw(".got", a, 8) == bytes(8)):
                    raise AssertionError()
                if not (got.setdefault(a, dest) == dest):
                    raise AssertionError()
            print("edge", hex(g), k, r, hex(a), hex(dest), name)
            if a == table:
                if not (r == 2 and ref == (q, d)):
                    raise AssertionError()
            elif size and (g, k) == (0x45a8f80, 63):
                want = b"\x0finvalid length \xc0\x0b, expected \xc0\0"
                if not (r == 2 and a == 0x44a7ff):
                    raise AssertionError()
                if not (data_ref(obj, sec, k) == raw(".rodata", a, len(want)) == want):
                    raise AssertionError()
                print("literal", hex(a), want)
            elif size and g == caller and k == 538:
                if not (r == 2):
                    raise AssertionError()
            elif g == f and k == (245 if size else 280):
                if not (r == 2):
                    raise AssertionError()
            elif not size and (g, k) in ((fmt, 13), (fmt, 37), (neg, 25), (zero, 25), (unsigned, 25)):
                if g == fmt:
                    want = struct.pack("<QQ", 1, 0) if k == 13 else b"\x0aNonZeroU64\xc0\x0b for PxPriv\0"
                else:
                    tail = b" for PxPriv"
                    if g == neg:
                        tail += b" converting to intermediate u64"
                    tail += b" when visiting " + (b"u64" if g == unsigned else b"i64")
                    want = b"\x0einvalid value "+bytes([192, len(tail)])+tail+b"\0"
                lit = data_ref(obj, sec, k)
                if not (lit[:len(want)] == want == raw(".rodata", a, len(want))):
                    raise AssertionError()
                if not (raw(".rodata", a+1, len(want)) != want):
                    raise AssertionError()
                print("literal", hex(a), want)
            elif r == 2 and a not in t.fdes:
                if not (g in (f, caller) and location(*ref, a) in ((570, 9), (1434, 17), (1445, 17))):
                    raise AssertionError()
            elif name == "sdallocx":
                if not ((r, a, dest) == (9, 0x64df4a0, 0x635de30)):
                    raise AssertionError()
            elif name == "_Unwind_Resume":
                if not ((r, a) == (4, 0x63f0a50)):
                    raise AssertionError()
            elif same(*ref, dest):
                check_code(dest, *ref)
            else:
                if not (dest in t.fdes):
                    raise AssertionError()
                mismatches[dest] = len(body(dest)), len(ref[0].section(ref[1]))

if size and sys.argv[3] in ("readers", "original-memchr", "no-raw"):
    if not (sys.argv[2] == "--compare"):
        raise AssertionError()
    if not (len(code) == {"readers": 29, "original-memchr": 26, "no-raw": 28}[sys.argv[3]]):
        raise AssertionError()
    expected = {0x3f4ca70: (184, 175)}
    if sys.argv[3] == "readers":
        reader_edges((o, s), (key_obj, key_sec))
        expected[0x3f3c090] = (44, 242)
    else:
        expected[0x5c56b60] = (619, 1069)
        if sys.argv[3] == "original-memchr":
            expected.update({0x3ef1a90: (102, 207), 0x3ef3450: (71, 207)})
    if sys.argv[3] == "readers":
        if not ((len(code), len(data), len(locations)) == (47, 16, 13)):
            raise AssertionError()
        if not (all(row[0] == "equal" for row in code.values())):
            raise AssertionError()
        if not (sum(len(body(a)) for a in code) == 13972):
            raise AssertionError()
        if not (sum(row[1] for row in code.values()) == 12820):
            raise AssertionError()
        if not (len(hashes) == 45 and field_types == {(2, -4): 82, (4, -4): 99, (9, -4): 138}):
            raise AssertionError()
        print("object hashes", len(hashes), "fields", sorted(field_types.items()))
    print("remaining", mismatches)
    if not (mismatches == expected):
        raise AssertionError()
    print("summary", len(code), sum(len(body(a)) for a in code),
          sum(row[1] for row in code.values()), sum(row[2] for row in code.values()),
          Counter(row[0] for row in code.values()), len(data), len(locations))
    for a, v in sorted(locations.items()):
        print("location", hex(a), *v)
    sys.exit()

if size:
    if not (len(code) == 26 and all(row[0] == "equal" for row in code.values())):
        raise AssertionError()
    if not (len(got) == 8 and len(data) == 5 and len(locations) == 4):
        raise AssertionError()
    for a in (0x3753020, 0x4217720):
        frame = t.frame(a)
        print("frame", hex(a), frame["cfa"].hex(), frame["lsda"].hex(), frame["sites"])
    print("code totals", len(code), sum(len(body(a)) for a in code),
          sum(row[1] for row in code.values()), sum(row[2] for row in code.values()))
    if not (mismatches == {
        0x3ef1a90: (102, 207), 0x5c56b60: (619, 1069), 0x3ef3450: (71, 207),
        0x3f4ca70: (184, 175),
    }):
        raise AssertionError()
else:
    if not (mismatches == {
        0x3ef1a90: (102, 207), 0x3ef2440: (390, 391), 0x3bd07a0: (192, 258),
        0x5c56b60: (619, 1069), 0x3ef3450: (71, 207), 0x3f38b20: (206, 160),
        0x46f3350: (179, 173), 0x3bd0490: (192, 258),
    }):
        raise AssertionError()
    if not (len(got) == 9 and len(locations) == 3 and len(data) == 5):
        raise AssertionError()
    if not (len(code) == 20 and {a for a, v in code.items() if v[0] != 'equal'} == {0x141e3a0}):
        raise AssertionError()

# Compare mismatches against prior registered builds.
reg = load()
helpers = set(mismatches) | {0x3f4ca70}
by_address = {w["start"]: w for w in reg["windows"] if w["target"] == "node115"}
for a in sorted(helpers):
    w = by_address[a]
    src = w["source"]
    pool = Path(src["path"]).read_bytes()
    if not (sha256(pool).hexdigest() == reg["evidence_sha256"][src["path"]]):
        raise AssertionError()
    off = src.get("offset", 0)
    buf = pool[off:off+src["length"]]
    if not (w["end"] == t.fdes[a]["end"] and len(buf) == len(body(a))):
        raise AssertionError()
    if not (sha256(buf).hexdigest() == src["body_sha256"]):
        raise AssertionError()
    if not (sha256(body(a)).hexdigest() == w["target_body_sha256"]):
        raise AssertionError()
    fields = w.get("relocations") or []
    if isinstance(fields, dict):
        packed = Path(fields["path"]).read_bytes()
        if not (sha256(packed).hexdigest() == reg["evidence_sha256"][fields["path"]]):
            raise AssertionError()
        rows = json.loads(packed)
        for key in fields["pointer"]:
            rows = rows[key]
        fields = rows
    result = bp.compare(buf, body(a), fields)
    if not (result["relocation_qualified"]):
        raise AssertionError()
    print("prior helper", hex(a), w["id"], len(body(a)), result["raw_equal_bytes"], len(fields))

for a, v in sorted(locations.items()):
    print("location", hex(a), *v)
print("GOT", [(hex(a), hex(d)) for a, d in sorted(got.items())])
print("mismatches", [(hex(k), *v) for k, v in mismatches.items()])
print("unwind", Counter(v[0] for v in code.values()))
print("data", bp.summarize(list(data.values())))
records, blob = [], b""
for f, (o, s), label in windows:
    src = o.section(s)
    rels = [dict(offset=k, width=4, kind=r, addend=add, destination=hex(pc(f, k)), symbol=o.symbol(i))
            for k, (r, i, add) in sorted(o.relocations(s).items())]
    record = dict(start=f, end=f+len(src), fde=t.fdes[f]["fde"], label=label, source_offset=0,
                  target_body_sha256=sha256(body(f)).hexdigest(), source_body_sha256=sha256(src).hexdigest(),
                  symbol=o.section_name(s), object=o.name, section=s, relocations=rels, raw_equal=code[f][1])
    if not (bp.compare(src, body(f), rels)["relocation_qualified"]):
        raise AssertionError()
    records.append(record)
    if not (not blob or blob == src):
        raise AssertionError()
    blob = src
print("windows", sum(w["end"]-w["start"] for w in records), sum(w["raw_equal"] for w in records), sum(len(w["relocations"]) for w in records))
base_dir = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, binary = base_dir/"records.json", base_dir/"body.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=records), indent=2)+"\n").encode()
if size:
    doc, binary = base_dir/"size.json", base_dir/"size.bin"
mode = sys.argv[2]
if not (mode in ("--record", "--register", "--check", "--compare")):
    raise AssertionError()
if mode == "--record":
    doc.write_bytes(encoded)
    binary.write_bytes(blob)
    sys.exit()
if not (encoded == doc.read_bytes() and blob == binary.read_bytes()):
    raise AssertionError()
if mode == "--compare":
    sys.exit()
entries = []
for i, row in enumerate(records):
    f = row["start"]
    role, units = ("szi", 16) if size else ("px", 4)
    entries.append(dict(
        id=f"node115-elf-json-{role}-{f:x}", target="node115", component="assets", start=f, end=row["end"], label=f"{row['label']} ({f:#x})",
        source_kind=f"Rust 1.95.0 ThinLTO RE-004 private quantity probe, serde_json 1.0.152, CGU {units}",
        target_body_sha256=row["target_body_sha256"], evidence=str(doc),
        source=dict(path=str(binary), encoding="binary", offset=row["source_offset"], length=row["end"]-f,
                    body_sha256=row["source_body_sha256"]),
        boundary_basis="Complete FDE, direct caller, two invalid types and sequence length sharing an Expected vtable",
        relocations=dict(path=str(doc), pointer=["records", i, "relocations"])))
pins = {str(doc): sha256(encoded).hexdigest(), str(binary): sha256(blob).hexdigest()}
for entry in entries:
    hits = [w for w in reg["windows"] if w["target"] == "node115"
            and w["start"] < entry["end"] and w["end"] > entry["start"]]
    if not (hits == [entry] or (not hits and mode == "--register")):
        raise AssertionError(hits)
if mode == "--register":
    upsert_windows(entries, shard="research/byte-windows/fp-assets.json", evidence=pins)
else:
    if not (pins.items() <= reg["evidence_sha256"].items()):
        raise AssertionError()
