"""RE-011 #3922. Static, offline interpretation of selected node #115 gas decisions."""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
N = 1 << 63
MAX = 2 * N - 1
SP, REF, OUT = x.STACK_TOP - 0x4000, x.HEAP_BASE, x.HEAP_BASE + 0x100
EXEC = 0x2962AA0
ACCOUNT = 0x294E890
PREP = 0x2A04660
COPY = 0x64DF508
EMPTY = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
END = {0x2A08148, 0x2A0924B, 0x2A087CB, 0x2A08662, 0x2A086E9,
       0x2A087D0, 0x2A080D3, 0x2A07F13, 0x2A07F15, 0x2A091CD}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def read(image, addr, size):
    offset = image.offset(addr)
    require(image.offset(addr + size - 1) == offset + size - 1, hex(addr))
    return bytes(image.blob[offset:offset + size])


def machine(image, changes=None):
    m = x.Machine(image, changes)
    m.regs[:] = [x.POISON] * 16
    m.regs[x.RSP] = SP
    m.memory.reset(0x1000)
    m.memory.put_bytes(SP, bytes(0x1800))
    m.memory.write(REF, 8, 1)
    m.memory.write(SP + 0x18, 8, OUT)
    return m


def interpret(m, pc, stops, ranges):
    trace = []
    for _ in range(20000):
        if pc in stops:
            return pc, trace
        require(any(a <= pc < b for a, b in ranges), f"outside expected FDEs at {pc:#x}")
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        trace.append(pc)
        pc = m.step(m.cache[pc])
    raise ValueError("bounded interpretation did not stop")


def prepare(image, supplied, sender, stored):
    """Only the lookup prefix of the common preparation FDE, through the option write."""
    m = machine(image)
    req, ctx = REF + 0x300, REF + 0x500
    m.regs[x.RSP] -= 8
    m.regs[x.RDX], m.regs[x.RCX] = req, ctx
    m.memory.write(req + 0x90, 8, int(supplied is not None))
    m.memory.write(req + 0x98, 8, supplied if supplied is not None else x.POISON)
    m.memory.write(req + 0x1B2, 1, int(sender))
    m.memory.put_bytes(req + 0x1B3, bytes(range(1, 21)))
    keys = []

    def account(m):
        require(m.regs[x.RSI] == ctx, "wrong lookup context")
        keys.append(m.memory.bytes_at(m.regs[x.RDX], 20).hex())
        out = m.regs[x.RDI]
        m.memory.put_bytes(out, bytes(0x60))
        m.memory.write(out, 8, int(stored is not None))
        m.memory.write(out + 0x48, 8, stored or 0)

    m.calls[ACCOUNT] = account
    _, trace = interpret(m, PREP, {0x2A047EE}, [image.exact_fde(PREP)])
    pair = [m.memory.read(req + idx, 8) for idx in (0x90, 0x98)]
    want = [] if supplied is not None else [(bytes(range(1, 21)) if sender else bytes(20)).hex()]
    require(keys == want and pair == [1, supplied if supplied is not None else (stored or 0)], "lookup")
    return dict(supplied=supplied, sender=sender, stored=stored, keys=keys, result=pair), trace


def estimate(image, case, changes=None):
    """The case supplies only external answers. Probe choice and resulting tag come from #115."""
    m = machine(image, changes)
    r, mem = m.regs, m.memory
    def put(offset, value, size=8):
        mem.write(SP + offset, size, value)

    # No overrides, a valid shared counter and zeroed fields except the listed options.
    put(0x490, REF)
    put(0x3F0, case.get("block", 30_000_000))
    put(0x480, int("optional" in case), 1)
    put(0x488, case.get("optional", 0))
    put(0xDB0, int("request" in case))
    put(0xDB8, case.get("request", 0))
    put(0xD30, case.get("flag", 0))
    put(0xDC0, 1)
    mem.statics[COPY] = 0xFEED0000
    mem.statics[0x64E6F58] = image.relative()[0x64E6F58]
    require(mem.statics[0x64E6F58] == 0x5BE62F0, "constructor slot")
    m.slots[0x5BE62F0] = lambda _: None
    m.slots[0xFEED0000] = lambda _: mem.copy(r[x.RDI], r[x.RSI], r[x.RDX])
    m.calls = {i: lambda _: None for i in (0x29F0370, 0x29E7050, 0x29EF330, 0x29E2FC0,
                                           0x29F0D70, 0x2327FD0)}
    m.calls[0x2A00BE0] = lambda _: mem.copy(r[x.RDI], r[x.RSI], 0x120)
    m.calls[0x2A18F20] = lambda _: mem.copy(r[x.RDI], r[x.RSI], 0x150)
    m.real = {0x2A05AC0}
    calls = []
    probes = []

    def prepared(_):
        require((r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX]) ==
                tuple(SP + off for off in (0x590, 0x360, 0xE0, 0x968)), "preparation ABI")
        require(mem.read(r[x.RDX] + 0x90, 8) == 0, "request default not cleared")
        mem.put_bytes(r[x.RDI], bytes(0x120))
        put(0x590 + 0xD8, case.get("prepared", 30_000_000))
        put(0x590 + 0x40, case.get("length", 0))
        put(0x590 + 0xFC, int("account" in case), 1)
        put(0x590 + 0x50, int("allowance" in case))
        calls.append("prepare")

    def account(_):
        require(r[x.RSI] == SP + 0x968, "lookup context")
        out = r[x.RDI]
        mem.put_bytes(out, bytes(0x60))
        kind = case["account"]
        mem.write(out, 8, int(kind != "missing"))
        value = bytearray(EMPTY)
        if kind == "different":
            value[31] ^= 1
        mem.put_bytes(out + 0x28, value)
        calls.append("lookup")

    def allowance(_):
        value = case["allowance"]
        mem.write(r[x.RDI], 8, int(value is None))
        mem.put_bytes(r[x.RDI] + 8, bytes(64))
        mem.write(r[x.RDI] + 8, 8, value or 0)
        calls.append("allowance")

    def execute(_):
        require(r[x.RDX] == SP + 0x968, "driver context")
        site = mem.read(r[x.RSP], 8) - 5
        gas = mem.read(r[x.R8] + 0xD8, 8)
        out = r[x.RDI]
        mem.put_bytes(out, bytes(0xA0))
        # A scripted reply can force one particular arm of a selected execution site.
        role = {0x2A07B38: "fast", 0x2A07DAE: "upper", 0x2A08298: "trial",
                0x2A08CE6: "bisect", 0x2A05AF7: "retry"}[site]
        kind = case.get(role, "ok" if gas >= case.get("need", 0) else "revert")
        words = case.get("alternative" if role == "trial" and "alternative" in case else "words",
                         [21_000, 0, 0])
        probes.append([role, gas, kind])
        if kind.startswith("api"):
            mem.write(out, 8, N + 2)
            mem.write(out + 0x10, 1, 15)
            mem.write(out + 0x20, 8, int(kind[3:]))
            return
        tag, start = {"ok": (0, 0x50), "revert": (N, 0x40), "halt": (N + 1, 0x38)}[kind]
        mem.write(out, 8, tag)
        for delta, word in zip((0, 16, 24), words, strict=True):
            mem.write(out + start + delta, 8, word)
        if kind == "halt":
            mem.write(out + 0x20, 8, N)
            mem.write(out + 0x28, 1, case.get("reason", 0))
        if kind == "revert":
            payload = bytes.fromhex(case.get("retry_data" if role == "retry" else "data", "74657374"))
            ptr = REF + (0x700 if role == "retry" else 0x600)
            for idx, word in enumerate([REF + 0x500, ptr, len(payload), 0]):
                mem.write(out + 0x20 + idx * 8, 8, word)
            mem.put_bytes(ptr, payload)

    m.calls.update({PREP: prepared, ACCOUNT: account, 0x2A2FD10: allowance, EXEC: execute})
    stop, trace = interpret(m, 0x2A072BA, END, [image.exact_fde(a) for a in (0x2A07040, 0x2A05AC0)])
    tag = mem.read(OUT, 1)
    require(tag in (15, 37), f"unexpected output at {stop:#x}")
    reply = [tag, mem.read(OUT + (8 if tag == 37 else 16), 8)]
    if tag == 37:
        require(mem.read(OUT + 16, 24) == 0, "nonzero upper limbs")
    elif reply[1] == 22:
        reply.append(mem.bytes_at(mem.read(OUT + 32, 8), mem.read(OUT + 40, 8)).hex())
    elif reply[1] in (6, 17, 18, 19, 20, 21):
        reply.append(mem.read(OUT + 24, 8))
    result = dict(case=case, calls=calls, probes=probes, reply=reply, stop=hex(stop), steps=len(trace))
    if tag == 15 and not changes:
        result["conversion"] = convert(image, mem)
    return result, trace


def convert(image, source):
    """Bridge the 96-byte worker reply to the handler's post-join registers and spill slots."""
    sys.path.insert(0, str(ROOT / "research/work-items/RE-011-i3922-get-logs-limits"))
    from emulate import Run, BUMP
    sys.path.pop(0)
    runtime = Run(image)
    runtime.bump = BUMP
    m = runtime.m
    mem = m.memory
    mem.reset(0x20000)
    r = m.regs
    # Include the synthetic Bytes backing memory, with an inert dynamic drop target.
    mem.put_bytes(REF, source.bytes_at(REF, 0x1000))
    mark = 0xFAFAFAFA
    mem.write(REF + 0x520, 8, mark)
    m.slots[mark] = lambda _: None
    native = m.real

    class Follow:
        def __contains__(self, addr):
            return addr != mark and addr in native

    m.real = Follow()
    r[x.RSP] = SP
    for idx, reg in [(0, x.RBP), (8, x.R12), (16, x.R13), (32, x.R15)]:
        r[reg] = mem.read(OUT + idx, 8)
    for dst, src, size in [(0x28, 1, 7), (0x10, 24, 8), (0xB0, 40, 56)]:
        mem.copy(SP + dst, OUT + src, size)
    pc = 0x2A22DEA
    for step in range(50000):
        if pc == 0x2A22EC0:
            break
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        pc = m.step(m.cache[pc])
    else:
        raise ValueError("converter did not stop")
    require(0x5BDBF30 in m.cache and r[x.RSP] == SP, "converter route")
    out = SP + 0x60
    kind, code = struct.unpack("<Ii", mem.bytes_at(out + 48, 8))
    ptr, size = struct.unpack("<QQ", mem.bytes_at(out + 32, 16))
    message = mem.bytes_at(ptr, size).decode()
    data_tag, ptr, size = struct.unpack("<QQQ", mem.bytes_at(out, 24))
    require(data_tag in (1, 2), "unexpected error data tag")
    data = mem.bytes_at(ptr, size).decode() if data_tag == 1 else None
    return dict(kind=kind, code=code, message=message, data=data, steps=step)


CASES = {
    "no_account": dict(account="missing"),
    "empty_code": dict(account="empty"),
    "changed_digest": dict(account="different"),
    "nonempty_input": dict(account="empty", length=1),
    "fast_revert": dict(account="missing", fast="revert", need=22000),
    "fast_api": dict(account="empty", fast="api8"),
    "absent_gas": dict(block=MAX, prepared=MAX),
    "zero_gas": dict(request=0, upper="api8"),
    "one_below_cap": dict(block=MAX, optional=MAX, request=29999999),
    "cap": dict(block=MAX, optional=MAX, request=30000000),
    "one_above_cap": dict(block=MAX, optional=MAX, request=30000001, prepared=MAX),
    "block_min": dict(block=26000, optional=27000, request=28000),
    "optional_min": dict(block=28000, optional=26000, request=27000),
    "request_min": dict(block=28000, optional=27000, request=26000),
    "prepared_min": dict(request=45000, prepared=23000),
    "allowance_min": dict(request=45000, allowance=22000),
    "allowance_error": dict(allowance=None),
    "adaptive": dict(need=77000, words=[50000, 0, 0]),
    "trial_equal": dict(request=53130, words=[50000, 0, 0]),
    "trial_lower": dict(request=53131, words=[50000, 0, 0]),
    "trial_from_second_result": dict(need=77000, words=[50000, 0, 0], alternative=[44000, 3000, 0]),
    "refund": dict(words=[50000, 1000, 0]),
    "floor_dominates": dict(words=[50000, 1000, 49001]),
    "refund_tie": dict(words=[50000, 1000, 49000]),
    "refund_saturates": dict(words=[50000, 50001, 17000]),
    "spent_saturates": dict(words=[MAX, 0, 0]),
    "mul_saturates": dict(words=[1 << 58, 0, 0]),
    "zero_net": dict(words=[0, 0, 0]),
    "adjacent": dict(request=21000),
    "inverted": dict(request=20998),
    "below_ratio": dict(request=20000, words=[19702, 0, 0]),
    "ratio_equal": dict(request=20000, words=[19701, 0, 0]),
    "above_ratio": dict(request=20000, words=[19700, 0, 0]),
    "revert_payload": dict(upper="revert"),
    "retry_revert": dict(upper="revert", request=42000, retry="revert", retry_data="7265747279"),
    "binary_revert": dict(upper="revert", data="ff0000aa"),
    "retry_ok": dict(upper="revert", request=42000, retry="ok"),
    "retry_halt": dict(upper="api9", request=42000, retry="halt", reason=2),
    "retry_api": dict(upper="api10", request=42000, retry="api8"),
    "retry_by_flag": dict(upper="api9", flag=1, retry="ok"),
    "retry_ceiling": dict(upper="api9", request=26000, block=55000, optional=51000, retry="ok"),
    "retry_allowance": dict(upper="api10", request=42000, allowance=24000, retry="ok"),
    "trial_halt": dict(trial="halt"),
    "trial_error": dict(trial="api8"),
    "bisect_revert": dict(bisect="revert"),
    "bisect_halt": dict(bisect="halt"),
    **{f"upper_halt_{k}": dict(upper="halt", reason=k) for k in range(5)},
    **{f"{site}_api_{tag}": {site: f"api{tag}"} for site in ("upper", "bisect") for tag in (8, 9, 10, 11)},
}


def fixture(case):
    words = case.get("words", [21000, 0, 0])
    row = [case.get("block", 30000000), case.get("optional", "-"), case.get("request", "-"),
           case.get("prepared", 30000000), case.get("allowance", "-"), case.get("length", 0),
           case.get("account", "-"), case.get("flag", 0), case.get("need", 0), case.get("reason", 0),
           *words, *case.get("alternative", words)]
    row.extend(case.get(phase, "-") for phase in ("fast", "upper", "retry", "trial", "bisect"))
    row.extend([case.get("data", "74657374"), case.get("retry_data", "74657374")])
    return " ".join("err" if item is None else str(item) for item in row)


def response(result):
    reply = ",".join(map(str, result["reply"]))
    probes = ",".join("/".join(map(str, p)) for p in result["probes"])
    return reply + " " + (probes or "-")


def vectors(image):
    rows = {}
    addresses = set()
    for name, case in CASES.items():
        row, trace = estimate(image, case)
        rows[name] = row
        addresses.update(trace)
    lookups = []
    for supplied, sender, stored in [(0, True, 5), (99, False, 5), (None, False, None),
                                      (None, False, 50), (None, True, 0), (None, True, MAX)]:
        row, trace = prepare(image, supplied, sender, stored)
        lookups.append(row)
        addresses.update(trace)
    return rows, lookups, addresses


def bindings(image, visited, replacements=None):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    records = []
    fdes = {}
    boundaries = {}
    relative = image.relative()
    changes = replacements or {}

    def body(start):
        if start not in boundaries:
            _, end = image.exact_fde(start)
            raw = read(image, start, end - start)
            rows = list(md.disasm_lite(raw, start))
            require(rows and rows[-1][0] + rows[-1][1] == end, f"partial decode {start:#x}")
            boundaries[start] = {va: size for va, size, *_ in rows}
            fdes[hex(start)] = [hex(end), hex(image.offset(start)), len(raw), hashlib.sha256(raw).hexdigest()]
        return boundaries[start]

    def insn(start, site):
        size = body(start)[site]
        return read(image, site, size)

    def edge(start, site, dest):
        raw = insn(start, site)
        require(raw[0] == 0xE8 and len(raw) == 5, "expected E8")
        result = site + len(raw) + int.from_bytes(raw[1:], "little", signed=True)
        require(changes.get(site, result) == dest, f"wrong call {site:#x}")
        body(dest)
        records.append(["call", hex(start), hex(site), raw.hex(), hex(dest)])

    def lea(start, site, prefix):
        raw = insn(start, site)
        require(len(raw) == 7 and raw[:3] == bytes.fromhex(prefix), f"expected LEA at {site:#x}")
        ptr = site + 7 + int.from_bytes(raw[3:], "little", signed=True)
        records.append(["lea", hex(start), hex(site), raw.hex(), hex(ptr)])
        return ptr

    def table(start, site, reg, offset, dest):
        slot = lea(start, site, reg) + offset
        require(changes.get(slot, relative[slot]) == dest, f"wrong relocation {slot:#x}")
        body(dest)
        records.append(["relative", hex(slot), hex(relative[slot])])

    # literal site, registration helper, descriptor, callback, poll table, outer poll,
    # inner poll table, handler, spawn, factory, task table, async closure, lock and shim.
    for name, literal, reg, desc, callback, future, outer, inner, handler, spawn, factory, task, \
            worker, loc, lock_site, lock, shims, shim, leaves, leaf, prep, gas, driver in [
        ("eth_estimateGas", 0x2A06017, 0x2D02A20, 0x2D02A88, 0x2D03BA0, 0x2D03C0D,
         0x2D062F0, 0x2D06804, 0x2A225C0, 0x2A229E9, 0x2B3A8C0, 0x2B3A977, 0x2B29F80,
         0x2B2A1A6, 0x2B2A1C2, 0x29C87B0, (0x29C883B, 0x29C8FDC), 0x2A52D40,
         (0x2A52EF1, 0x2A532B0), 0x2A07040, 0x2A073DE, 0x2A0772E,
         (0x2A07B38, 0x2A07DAE, 0x2A08298, 0x2A08CE6)),
        ("eth_call", 0x2A05FAB, 0x2D02F60, 0x2D02FC8, 0x2D03200, 0x2D0326D,
         0x2D087E0, 0x2D090A2, 0x2A2A0E0, 0x2A2A524, 0x2B3C190, 0x2B3C247, 0x2B215D0,
         0x2B217F6, 0x2B21812, 0x29C1EE0, (0x29C1F6B, 0x29C270C), 0x2A4DC20,
         (0x2A4DDD1, 0x2A4E0AF), 0x2A098B0, 0x2A0A3A9, 0x2A0A5CC, (0x2A0AA67,)),
    ]:
        base = 0x2A05F60
        records.append(["method", name])
        ptr = lea(base, literal, "488d15")
        length = insn(base, literal + 15)
        require(length == b"\xb9" + struct.pack("<I", len(name)), name)
        require(read(image, ptr, len(name)) == name.encode(), name)
        records.append(["len", hex(literal + 15), length.hex()])
        edge(base, literal + 20, reg)
        table(reg, desc, "488d05", 0x28, callback)
        table(callback, future, "488d15", 0x18, outer)
        table(outer, inner, "488d05", 0x18, handler)
        edge(handler, spawn, factory)
        table(factory, task, "488d05", 0, worker)
        path = lea(worker, loc, "4c8d05")
        require(image.location(path, relative) == ("evm_rpc/src/evm_rpc.rs", 466, 34), "worker Location")
        records.append(["location", hex(relative[path]), *image.location(path, relative)])
        edge(worker, lock_site, lock)
        for site in shims:
            edge(lock, site, shim)
        for site in leaves:
            edge(shim, site, leaf)
        edge(leaf, prep, PREP)
        edge(leaf, gas, 0x2A2FD10)
        for site in driver:
            edge(leaf, site, EXEC)

    for start, site, dest in [(PREP, 0x2A046D8, ACCOUNT), (0x2A07040, 0x2A075C9, ACCOUNT),
                              (0x2A07040, 0x2A07EBA, 0x2A05AC0), (0x2A07040, 0x2A0807A, 0x2A05AC0),
                              (0x2A05AC0, 0x2A05AF7, EXEC)]:
        edge(start, site, dest)
    for start, site in [(0x2A07040, 0x2A08389), (0x2A05AC0, 0x2A05C26), (0x2A2A0E0, 0x2A2ACB5)]:
        require(lea(start, site, "488d0d") == 0x603028, "halt table")
    fields = {0x2A076A4: (0x452020, EMPTY[16:]), 0x2A076AC: (0x4537F0, EMPTY[:16]),
              0x2A08A8F: (0x4596B0, struct.pack("<d", 0.015)),
              0x2A08A4E: (0x451210, bytes.fromhex("0000304300003045")),
              0x2A08A5A: (0x450170, struct.pack("<dd", 2 ** 52, 2 ** 84))}
    for site, (addr, data) in fields.items():
        raw = insn(0x2A07040, site)
        require(site + len(raw) + int.from_bytes(raw[-4:], "little", signed=True) == addr, "RIP")
        require(read(image, addr, len(data)) == data, hex(addr))
        records.append(["constant", hex(site), raw.hex(), hex(addr), data.hex()])
    halt = read(image, 0x603028, 40)
    require(struct.unpack("<5Q", halt) == (17, 19, 18, 20, 21), "halt mapping")
    records.append(["halt", "0x603028", halt.hex()])
    raw = insn(0x2A225C0, 0x2A22EBA)
    slot = 0x2A22EBA + 6 + int.from_bytes(raw[-4:], "little", signed=True)
    require(raw[:2] == b"\xff\x15" and slot == 0x64E2238 and relative[slot] == 0x5BDBF30, "converter")
    body(relative[slot])
    records.append(["error conversion", "0x2a22eba", raw.hex(), hex(slot), hex(relative[slot])])
    # Validate memcpy's dynamic import, without assuming a particular runtime definition.
    symbol = [n for slot, kind, _, n in image.relocations() if slot == COPY and kind == 6]
    require(len(symbol) == 1, "memcpy relocation")
    string = struct.unpack("<I", read(image, image.named[".dynsym"]["address"] + symbol[0]*24, 4))[0]
    require(read(image, image.named[".dynstr"]["address"] + string, 7) == b"memcpy\0", "memcpy")
    records.append(["import", hex(COPY), "memcpy", symbol[0]])
    # Check instruction starts and lengths from both decoders, and retain each covered byte once.
    ranges = []
    m = x.Machine(image)
    for pc in sorted(visited):
        raw = insn(image.fde(pc)[0], pc)
        require(x.decode(m.read_code, pc).size == len(raw), hex(pc))
        if not ranges or ranges[-1][1] != pc:
            ranges.append([pc, pc, ""])
        ranges[-1][1] += len(raw)
        ranges[-1][2] += raw.hex()
    return dict(sha256=SHA, fdes=fdes, edges=records,
                interpreted=[[hex(a), hex(b), raw] for a, b, raw in ranges])


def controls(image, baseline):
    mutations = [
        (0x2A08A9C, 0x87, 0x83, "ratio_equal"),        # JA to JAE
        (0x2A081CB, 4, 5, "adaptive"),                  # 2300 to 2299
        (0x2A089F6, 3, 2, "adaptive"),                  # 3x to 2x
        (0x2A078ED, 8, 9, "empty_code"),                # first probe 21001
        (0x2A08E6D, 8, 7, "bisect_api_8"),              # low branch tag
        (0x2A0738A, 0x80, 0x81, "one_above_cap"),      # 30,000,001
    ]
    controls = []
    for at, old, new, name in mutations:
        require(read(image, at, 1) == bytes([old]), hex(at))
        changed, _ = estimate(image, CASES[name], {at: new})
        require(response(changed) != response(baseline[name]), f"survived {at:#x}")
        controls.append([hex(at), old, new, name, response(changed)])
    for at, wrong in [(0x644A1E0, 0x2B215D0), (0x2A073DE, 0x2A05AC0)]:
        try:
            bindings(image, set(), {at: wrong})
        except ValueError as err:
            require(hex(at) in str(err), "wrong rejection")
            controls.append([hex(at), hex(wrong), str(err)])
        else:
            raise ValueError("survived redirected binding")
    return controls


def compare_rust(rows):
    import subprocess
    import tempfile
    import os

    def run(*argv, stdin=None, cwd=None):
        return subprocess.run(argv, text=True, input=stdin, cwd=cwd, stdout=subprocess.PIPE, check=True).stdout

    compiler = ["rustc", "+1.95.0", "--edition=2021", "-C", "overflow-checks=yes"]
    inputs = "".join(fixture(c) + "\n" for c in CASES.values())
    expected = [response(rows[name]) for name in CASES]
    print(run(*compiler, "--version").strip())
    print(" ".join(compiler), "estimate.rs -o <scratch>/probe")
    print(" ".join(compiler), "estimate.rs --target=x86_64-unknown-linux-gnu --emit=obj -o <scratch>/probe.o")
    hashes = []
    with tempfile.TemporaryDirectory(dir=Path(os.getenv("TMPDIR", ROOT / "work")).resolve()) as temp:
        temp = Path(temp)
        for attempt in ["first", "second", "mutant"]:
            folder = temp / attempt
            folder.mkdir()
            source = HERE / "estimate.rs"
            if attempt == "mutant":
                source = folder / "estimate.rs"
                source.write_text((HERE / "estimate.rs").read_text().replace(">= 0.015", "> 0.015"))
            exe = folder / "probe"
            run(*compiler, source.name, "-o", exe, cwd=source.parent)
            actual = run(exe, stdin=inputs).splitlines()
            diff = [name for name, a, b in zip(CASES, actual, expected, strict=True) if a != b]
            if attempt == "mutant":
                require("ratio_equal" in diff, "Rust ratio mutant")
                print("Rust strictness mutant rejected by", ",".join(diff))
                continue
            require(not diff, f"Rust disagreement {diff}")
            obj = folder / "probe.o"
            run(*compiler, source.name, "--target=x86_64-unknown-linux-gnu", "--emit=obj", "-o", obj, cwd=source.parent)
            hashes.append(hashlib.sha256(obj.read_bytes()).hexdigest())
            print(attempt, len(actual), "probe sequences and internal replies agree, Linux object", hashes[-1])
    require(hashes[0] == hashes[1], "nonreproducible Linux objects")


def main():
    import capstone
    import platform
    require(sys.argv[1:] in ([], ["--write"]), "usage: check.py [--write]")
    image = x.load_image(expected=SHA)
    print("RE-011-i3922-pair23-B-estimate-search #115", SHA)
    print("Python", platform.python_version(), "Capstone", capstone.__version__)
    rows, lookups, visited = vectors(image)
    data = bindings(image, visited)
    data["controls"] = controls(image, rows)
    counter = {k: v for k, v in CASES["one_above_cap"].items() if k != "prepared"}
    require(response(estimate(image, counter)[0]) ==
            response(estimate(image, counter, {0x2A0738A: 0x81})[0]), "masked cap case")
    print(len(data["fdes"]), "FDE digests,", len(data["edges"]), "binding records,",
          len(visited), "distinct instruction addresses,", sum((len(raw)//2 for _, _, raw in data["interpreted"])), "bytes interpreted")
    print(len(lookups), "lookup prefixes,", len(rows), "search vectors,",
          sum(len(row["probes"]) for row in rows.values()), "synthetic driver calls")
    print(sum("conversion" in v for v in rows.values()), "error replies passed through delegated conversion")
    print(len(data["controls"]), "mutation controls passed. Prepared limit masks cap mutation on initial control.")
    compare_rust(rows)
    data["lookups"] = lookups
    for name, content in [("records.json", json.dumps(data, indent=2) + "\n"),
                          ("vectors.jsonl", "".join(json.dumps(dict(name=k, **v)) + "\n" for k, v in rows.items()))]:
        raw = content.encode()
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, f"{name} drift")
        print(hashlib.sha256(raw).hexdigest(), name)
    print("PASS. Static interpretation only. No captured executable run.")


if __name__ == "__main__":
    main()
