"""RE-001 #3925: compare the receiver of a value clone and two map row clones."""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VALUE, ROW, FOLD = 0x51d10d0, 0x561de40, 0x50f8a80
RING, TREE, SET = 0x582f200, 0x522bc40, 0x521b4d0
STRIDE = 208
TAG = 1 << 63
BASE = x.HEAP_BASE


def require(ok, why):
    if not ok:
        raise ValueError(why)


def words(mem, start, *values):
    mem.put_bytes(start, struct.pack("<" + "Q" * len(values), *values))


def case(image, va, tag, tree, patches=None):
    rig = x.Machine(image, patches)
    mem = rig.memory
    mem.reset()
    trace = []
    alloc = []
    src, dst = BASE + 0x1000, BASE + 0x2000
    offset = 0 if va == VALUE else 24
    record = src + offset
    if offset:
        mem.put_bytes(src, bytes(range(20)))
    words(mem, record, tag, BASE+0x5200, 1, 3)
    for field, data in ((32, b"test-vault"), (56, b"second field")):
        ptr = BASE + 0x3000 + field
        words(mem, record+field, len(data)+7, ptr, len(data))
        mem.put_bytes(ptr, data)
    words(mem, record+80, TAG if tree else 8, BASE+0x5000, 1, 2)
    tail = bytes(range(68)) + bytes([1, 0, 1, 1])
    mem.put_bytes(record+112, tail)
    before = mem.bytes_at(src, 184+offset)

    def malloc(m):
        addr = BASE + 0x4000 + len(alloc)*64
        alloc.append((addr, m.regs[x.RDI]))
        m.regs[x.RAX] = addr

    def copy(m):
        a, b, n = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        require(alloc[-1] == (a, n), "copy extent")
        mem.copy(a, b, n)
        m.regs[x.RAX] = a

    def nested(fn):
        def call(m):
            out, val, height = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
            trace.append(hex(fn))
            if fn == RING:
                require(val == record+80, "ring field")
                words(mem, out, 2, BASE+0x6000, 0, 2)
            else:
                delta = 0 if fn == TREE else 0x200
                require((val, height) == (BASE+0x5000+delta, 1), "tree field")
                words(mem, out, BASE+0x6000+delta, 1, 2 if fn == TREE else 3)
            m.regs[x.RAX] = out
        return call

    for slot, hook in ((0x64df480, malloc), (0x64df508, copy)):
        dest = image.relative().get(slot, slot)
        mem.statics[slot] = dest
        rig.slots[dest] = hook
    rig.calls = {fn: nested(fn) for fn in (TREE, RING, SET)}
    left, ring, head, count = BASE+128, BASE+160, BASE+192, BASE+224
    words(mem, left, 1)
    words(mem, ring, 8, dst)
    words(mem, head, 1)
    words(mem, count, 0)
    if va == VALUE:
        args = (dst, src)
    elif va == ROW:
        words(mem, BASE, BASE+32)
        words(mem, BASE+32, ring, head, count, 2)
        args = (BASE, src)
    else:
        words(mem, BASE, src, src+STRIDE)
        words(mem, BASE+32, left, ring, head, count, 2)
        args = (BASE, BASE+32)
    rig.run(va, {x.RDI: args[0], x.RSI: args[1]})
    require(mem.bytes_at(src, len(before)) == before, "source changed")
    require(trace == [hex(TREE if tree else RING)] + ([hex(SET)] if tag == 2 else []), trace)
    if offset:
        require(mem.read(count, 8) == 1, "row count")
        require(mem.bytes_at(dst, STRIDE*3) == bytes([x.STACK_MARK]) * (STRIDE*3), "prefix")
        dst += STRIDE*3
        require(mem.bytes_at(dst, 20) == before[:20], "key")
        if va == FOLD:
            require(mem.read(BASE, 8) == src+STRIDE and not mem.read(left, 8), "iterator")
    out = dst+offset
    require(mem.read(out, 8) == tag, "relationship")
    if tag == 2:
        require(mem.bytes_at(out+8, 24) == struct.pack("<QQQ", BASE+0x6200, 1, 3), "child addresses")
    require(len(alloc) == 2, "allocations")
    for field, (address, size) in zip((32, 56), alloc, strict=True):
        require(mem.bytes_at(out+field, 24) == struct.pack("<QQQ", size, address, size), "strings")
        require(mem.bytes_at(address, size) == mem.bytes_at(BASE+0x3000+field, size), "text")
    expected = (TAG, BASE+0x6000, 1, 2) if tree else (2, BASE+0x6000, 0, 2)
    require(mem.bytes_at(out+80, 32) == struct.pack("<QQQQ", *expected), "user_states")
    require(mem.bytes_at(out+112, 72) == tail, "record tail")
    require(mem.read(out+184, 1) == x.STACK_MARK, "suffix")
    return dict(entry=hex(va), tag=tag, tree=tree, calls=trace, steps=rig.steps)


WRITER = 0x28ba160
FIELDS = {"name": 32, "description": 56, "create_time": 128, "vault_user": 140, "leader": 160,
          "user_states": 80, "leader_commission": 112, "is_closed": 180, "lockup_duration": 120,
          "allow_deposits": 181, "relationship": 0, "always_close_on_withdraw": 182, "s": 183}
WRAPPERS = (0x293aa20, 0x293add0, 0x293b170)


def writer(image, patches=None):
    """Observe key and value arguments of the pretty serializer on its success path."""
    m = x.Machine(image, patches)
    mem = m.memory
    mem.reset()
    obj = BASE+0x1000
    words(mem, BASE, BASE+128, 0, 0, 0, 0)
    words(mem, BASE+128, 512, BASE+512, 0)
    seen = []
    keys = []

    def key(r):
        keys.append(mem.bytes_at(r.regs[x.RSI], r.regs[x.RDX]).decode("ascii"))
        r.regs[x.RAX] = 0

    def value(ptr):
        seen.append((keys.pop(), ptr-obj))
        m.regs[x.RAX] = 0

    def entry(r):
        key(r)
        value(r.regs[x.RCX])

    def wrapper(fn):
        # Follow the wrapper up to its key-write call or tail jump.
        def observe(r):
            pc = fn
            child = x.Machine(image, patches)
            child.memory = mem
            child.regs = r.regs.copy()
            child.push(x.RETURN_SENTINEL)
            for _ in range(20):
                insn = x.decode(child.read_code, pc)
                if insn.target in (0x25b7700, 0x26077c0):
                    key(child)
                    value(r.regs[x.RSI])
                    return
                pc = child.step(insn)
            raise ValueError("missing key")
        return observe

    m.calls = {fn: entry for fn in (0x25a0750, 0x2596410, 0x25a16e0, 0x25a2440, 0x25b5b60)}
    m.calls.update({fn: wrapper(fn) for fn in WRAPPERS})
    m.calls.update({0x26077c0: key, 0x2630fd0: lambda r: value(r.regs[x.RDX]),
                    0x2506190: lambda r: value(mem.read(mem.read(r.regs[x.RSI], 8), 8)),
                    0x293bcc0: lambda r: None})
    m.run(WRITER, {x.RDI: obj, x.RSI: BASE})
    require(seen == list(FIELDS.items()) and not keys, seen)
    return dict(seen)


# One-key MessagePack field writers, followed by the serializer taking their iterator.
MAP = {0x2940610: 0x220e980, 0x44fad20: 0x4168af0, 0x4e0c820: 0x52a3070}


def map_case(image, va, named, mode, patches=None, capacity=64, covered=None):
    m = x.Machine(image, patches)
    mem = m.memory
    mem.reset()
    out, ser, arg, state, buf = [BASE+i for i in (0, 128, 256, 512, 2048)]
    words(mem, ser, capacity, buf, 1)
    mem.write(ser+27, 1, named)
    mem.write(buf, 1, 0x41)
    if mode == "ring":
        words(mem, arg, 8, state, 6, 4)
        start, end, split = state+6*72, state+8*72, state+2*72
        expected = (2, start, end, state, split, 0, end, state, 2)
    elif mode in ("short", "zero"):
        length = 2 if mode == "short" else 0
        words(mem, arg, 8, state, 1, length)
        start = state+72 if length else state
        end = start+length*72
        expected = (2, start, end, state, state, 0, end, state, 0)
    elif mode == "tree":
        words(mem, arg, TAG, state, 1, 7)
        expected = (1, 0, state, 1, 1, 0, state, 1, 7)
    else:
        words(mem, arg, TAG, 0, 0, 0)
        expected = (0,) * 9

    calls = []
    def handoff(r):
        require((r.regs[x.RDI], r.regs[x.RSI]) == (out, ser), "serializer arguments")
        addr = r.regs[x.RDX]
        calls.append(tuple(mem.read(addr+8*i, 8) for i in range(9)))
        r.regs[x.RAX] = out

    reserves = []

    def reserve(r):
        require(r.regs[x.RDI] == ser and r.regs[x.RSI] == mem.read(ser+16, 8), "reserve")
        require(r.regs[x.RCX] == r.regs[x.R8] == 1, "element size")
        reserves.append(r.regs[x.RDX])
        mem.write(ser, 8, 64)

    m.calls[RESERVE[va]] = reserve
    m.calls[MAP[va]] = handoff
    m.run(va, {x.RDI: out, x.RSI: ser, x.RDX: arg})
    if covered is not None:
        covered.update(m.seen)
    require(reserves == ([1] if capacity == 1 else [11] if capacity == 2 else []), reserves)
    require(calls == [expected], calls)
    key = b"\xabuser_states" if named else b""
    require(mem.read(ser+16, 8) == 1+len(key), "serializer length")
    require(mem.bytes_at(buf, len(key)+2) == b"A" + key + bytes([x.STACK_MARK]), "one key")
    return dict(entry=hex(va), named=named, mode=mode, key=key.hex(),
                capacity=capacity, reserves=reserves, iterator=list(expected), steps=m.steps)


RESERVE = {0x2940610: 0x231e050, 0x44fad20: 0x43bd910, 0x4e0c820: 0x5963a10}


def placement(image, va):
    packet = "vault-clone-51d10d0" if va == VALUE else "exchange-state-clones"
    path = HERE.parent / ("RE-010-node115-" + packet)
    records = json.loads((path / "records.json").read_text())
    require(records["target_sha256"] == SHA, packet)
    if va == VALUE:
        row, = records["records"]
        require(row["start"] == va, packet)
        fields = row["relocations"]
        refs = row["operands"]
        source_hash = row["source_body_sha256"]
    else:
        row, = (item for item in records["models"] if int(item["address"], 16) == va)
        fields = refs = row["fields"]
        source_hash = row["body_sha256"]
    _, end = image.exact_fde(va)
    start = row["source_offset"]
    original = (path / "bodies.bin").read_bytes()[start:start+end-va]
    require(hashlib.sha256(original).hexdigest() == source_hash, "Rust object")
    pos = image.offset(va)
    target = image.blob[pos:pos+end-va]
    require(hashlib.sha256(target).hexdigest() == row["target_body_sha256"], "target")
    body = bytearray(original)
    bindings = []
    for field, ref in zip(fields, refs, strict=True):
        off, k = field["offset"], field["kind"]
        require(off == ref["offset"] and k in (2, 4, 9) and field["addend"] == -4, field)
        require(body[off:off+4] == bytes(4), off)
        name = "destination" if va == VALUE else "target"
        binding = int(ref["slot" if k == 9 else name], 16)
        if k == 9 and binding != 0x64df508:
            require(image.relative()[binding] == int(ref[name], 16), ref)
        struct.pack_into("<i", body, off, binding-4-va-off)
        bindings.append([off, k, hex(binding)])
    require(body == target, hex(va))
    for off, _, _ in bindings:
        changed = body.copy()
        changed[off] ^= 1
        require(changed != target, "corrupt relocation")
    return dict(source=packet, unplaced_sha256=source_hash, fields=bindings,
                unplaced_equal=sum(a == b for a, b in zip(original, target, strict=True)),
                placed_equal=len(body), placed_sha256=hashlib.sha256(body).hexdigest())


def run(image):
    import capstone

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    functions = {}
    starts = {}
    for va in (WRITER, *WRAPPERS, VALUE, ROW, FOLD, *MAP, *MAP.values(), *RESERVE.values(), TREE, RING, SET):
        _, end = image.exact_fde(va)
        first = image.offset(va)
        code = image.blob[first:first+end-va]
        functions[hex(va)] = dict(end=hex(end), sha256=hashlib.sha256(code).hexdigest())
        if va in MAP:
            insns = list(decoder.disasm(code, va))
            require(sum(i.size for i in insns) == len(code), "decode")
            starts[va] = {i.address for i in insns}
    result = dict(sha256=SHA, functions=functions, fields=writer(image))
    result["placements"] = {hex(va): placement(image, va) for va in (VALUE, ROW, FOLD)}
    result["clones"] = [case(image, va, tag, tree) for va in (VALUE, ROW, FOLD)
                        for tag in range(3) for tree in (False, True)]
    result["maps"] = []
    result["unique_instructions"] = {}
    for va in MAP:
        covered = set()
        for named in (False, True):
            for mode in ("ring", "tree", "empty", "short", "zero"):
                for cap in ((1, 2, 64) if named else (64,)):
                    result["maps"].append(map_case(image, va, named, mode, capacity=cap, covered=covered))
        require(covered == starts[va], list(map(hex, sorted(starts[va] ^ covered))))
        result["unique_instructions"][hex(va)] = len(covered)
    controls = []
    for entry, field in ((VALUE, 0x51d1285), (ROW, 0x561e00e), (FOLD, 0x50f8d1d),
                         (WRITER, 0x28ba1b5), *((va, va+0x3e) for va in MAP)):
        old = image.blob[image.offset(field)]
        new = old ^ 1 if entry in MAP else old - 2
        try:
            if entry in MAP:
                map_case(image, entry, True, "ring", {field: new})
            elif entry == WRITER:
                writer(image, {field: new})
            else:
                case(image, entry, 2, True, {field: new})
        except ValueError as e:
            reason = str(e)
            if entry in MAP:
                require(reason == "one key", reason)
            elif entry == WRITER:
                require(reason.startswith("[('name', 30)"), reason)
            else:
                require(reason == "record tail", reason)
            controls.append(dict(entry=hex(entry), at=hex(field), old=old, new=new, reason=reason))
        else:
            raise ValueError(f"accepted mutation at {field:#x}")
    result["controls"] = controls
    return result


if __name__ == "__main__":
    result = run(x.load_image(expected=SHA))
    path = HERE / "records.json"
    text = json.dumps(result, indent=2) + "\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(path.read_text() == text, "replay drift")
    print("node #115", SHA, flush=True)
    print("Named field offsets", result["fields"], flush=True)
    for va, row in result["placements"].items():
        print(va, row["unplaced_equal"], "->", row["placed_equal"], "fields", len(row["fields"]), flush=True)
    print("Clones", len(result["clones"]), "map writers", len(result["maps"]), flush=True)
    print("All instructions observed", result["unique_instructions"], flush=True)
    print("Rejected mutations", len(result["controls"]), flush=True)
