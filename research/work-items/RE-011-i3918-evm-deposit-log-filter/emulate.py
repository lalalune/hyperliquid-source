#!/usr/bin/env python3
"""RE-011 #3918: run the node #115 EVM-log deposit filter 0x42100c0 in the offline x86-64 interpreter.

The binary is never executed: tools/x86_115.py interprets its instruction bytes. 0x42100c0 and everything it
reaches run as real code: the `Received` and `Transfer` decoders 0x3897560 / 0x3897340, the decimal scaler
0x434f910 (through GOT slot 0x64e7ec0), the sorted-deque search 0x4553270 and the decoder-error drop 0x4233010.
Only libc `memcmp`/`memcpy`/`memset` (GLOB_DAT imports without file bytes) and the jemalloc free are stubbed.

Arguments (observed, see README): rdi = out (0x50 bytes), rsi = log, rdx = token map, rcx = &Option<u64>
(HYPE token), r8 = &[u8; 32] context.

    python3 -B emulate.py            # interpret every case and compare with cases.tsv
    python3 -B emulate.py --write    # regenerate cases.tsv
"""
import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import RAX, RCX, RDI, RDX, RSI, R8, HEAP_BASE, Halt, Machine, load_image  # noqa: E402

FILTER = 0x42100C0
OUT_SIZE = 0x50
IMPORTS = {0x64DF508: "memcpy", 0x64DF750: "memset", 0x64DFB50: "memcmp"}
MARK = 0x7700000000
NICHE = 0x8000000000000000

LOG, TOPICS, DATA, MAP, HYPE, CTX, OUT, ENTRIES = (HEAP_BASE + i * 0x1000 for i in range(8))
NODES = HEAP_BASE + 0x10000

RECEIVED = bytes.fromhex("88a5966d370b9919b20f3e2c13ff65706f196a4e32cc2c12bf57088f88525874")
TRANSFER = bytes.fromhex("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
HYPE_SYSTEM = b"\x22" * 20
CONTEXT = bytes(range(0x40, 0x60))


def u64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def word(v):
    return v.to_bytes(32, "big")


def system_address(token):
    return b"\x20" + bytes(11) + token.to_bytes(8, "big")


class Run(Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        relative = image.relative()
        self.memory.statics.update(relative)
        for i, slot in enumerate(IMPORTS):
            self.memory.statics[slot] = MARK + 0x10 * i
        text = image.named[".text"]
        self.real = frozenset(s for s in image.starts if text["address"] <= s < text["address"] + text["size"])
        self.step_limit = 400_000
        self.events = []
        mem = self.memory
        ev = self.events

        def memcpy(m):
            mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memset(m):
            mem.put_bytes(m.regs[RDI], bytes([m.regs[RSI] & 0xFF]) * m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memcmp(m):
            a = mem.bytes_at(m.regs[RDI], m.regs[RDX])
            b = mem.bytes_at(m.regs[RSI], m.regs[RDX])
            ev.append("memcmp")
            m.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

        def dealloc(m):
            ev.append("dealloc")

        hooks = {relative[0x64DF4A0]: dealloc}
        for i, name in enumerate(IMPORTS.values()):
            hooks[MARK + 0x10 * i] = {"memcpy": memcpy, "memset": memset, "memcmp": memcmp}[name]
        self.slots = hooks
        self.real = self.real - set(hooks)


def put_map(mem, entries, variant, head=0):
    """entries: sorted list of (address, token, decimals). variant 'btree' (one leaf or a two-level tree) or
    'deque' (sorted VecDeque of 0x28-byte rows, `head` rotates its storage)."""
    if variant == "deque":
        cap = max(len(entries), 1) + (2 if head else 0)
        rows = [bytes(0x28)] * cap
        for i, (addr, token, dec) in enumerate(entries):
            rows[(head + i) % cap] = addr + bytes(4) + u64(token) + bytes([dec & 0xFF]) + bytes(7)
        mem.put_bytes(ENTRIES, b"".join(rows))
        mem.put_bytes(MAP, u64(cap) + u64(ENTRIES) + u64(head) + u64(len(entries)))
        return
    if variant == "empty-btree":
        mem.put_bytes(MAP, u64(NICHE) + u64(0) + u64(0) + u64(0))
        return

    def leaf(at, items, children=None):
        node = bytearray(0x198 + (8 * 12 if children else 0))
        for i, (addr, token, dec) in enumerate(items):
            node[0x10 * i:0x10 * i + 9] = u64(token) + bytes([dec & 0xFF])
            node[0xB8 + 20 * i:0xB8 + 20 * i + 20] = addr
        node[0x196:0x198] = struct.pack("<H", len(items))
        if children:
            for i, child in enumerate(children):
                node[0x198 + 8 * i:0x1A0 + 8 * i] = u64(child)
        mem.put_bytes(at, bytes(node))
        return at
    if len(entries) <= 11:
        root, height = leaf(NODES, entries), 0
    else:
        # two levels: separators every 4th entry
        seps = entries[4::5]
        groups, rest = [], [e for e in entries if e not in seps]
        for i in range(len(seps) + 1):
            groups.append(rest[4 * i:4 * i + 4])
        kids = [leaf(NODES + 0x400 * (i + 1), g) for i, g in enumerate(groups)]
        root, height = leaf(NODES, seps, kids), 1
    mem.put_bytes(MAP, u64(NICHE) + u64(root) + u64(height) + u64(len(entries)))


def run_case(image, case, patches=None):
    m = Run(image, patches)
    mem = m.memory
    mem.reset()
    topics, data, emitter = case["topics"], case["data"], case["emitter"]
    mem.put_bytes(TOPICS, b"".join(topics) or bytes(32))
    mem.put_bytes(DATA, data or bytes(1))
    mem.put_bytes(LOG, u64(len(topics)) + u64(TOPICS) + u64(len(topics)) + u64(0x6403FC0) + u64(DATA)
                  + u64(len(data)) + u64(0) + emitter + bytes(4))
    put_map(mem, case["map"], case["variant"], case.get("head", 0))
    hype = case["hype"]
    mem.put_bytes(HYPE, (u64(1) + u64(hype)) if hype is not None else u64(0) + u64(0x5A5A))
    mem.put_bytes(CTX, CONTEXT)
    mem.put_bytes(OUT, b"\xa5" * OUT_SIZE)
    try:
        ret = m.run(FILTER, {RDI: OUT, RSI: LOG, RDX: MAP, RCX: HYPE, R8: CTX})
    except (Halt, X.EvidenceError) as exc:
        return {"outcome": "halt:%s" % exc}
    out = mem.bytes_at(OUT, OUT_SIZE)
    if ret != OUT:
        return {"outcome": "halt:return %#x" % ret}
    tag = struct.unpack_from("<Q", out)[0]
    if tag == 0:
        return {"outcome": "none", "memcmp": m.events.count("memcmp")}
    if tag != 1:
        return {"outcome": "halt:tag %#x" % tag}
    return {"outcome": "some", "context": out[8:0x28], "token": struct.unpack_from("<Q", out, 0x28)[0],
            "amount": struct.unpack_from("<Q", out, 0x30)[0], "user": out[0x38:0x4C],
            "memcmp": m.events.count("memcmp")}


# ---- cases --------------------------------------------------------------------------------------------------

USER = b"\xa1" * 20
OTHER = b"\xb2" * 20
TOKEN_A = b"\x11" * 19 + b"\x01"


def received(amount, user=USER, topics=None, data=None, emitter=HYPE_SYSTEM, hype=150, token_map=(), variant="btree"):
    t = topics if topics is not None else [RECEIVED, bytes(12) + user]
    return dict(topics=t, data=word(amount) if data is None else data, emitter=emitter, hype=hype,
                map=list(token_map), variant=variant)


def transfer(value, frm=USER, to=None, token=7, dec=0, emitter=TOKEN_A, hype=150, token_map=None, variant="btree",
             topics=None, data=None, head=0):
    to = system_address(token) if to is None else to
    t = topics if topics is not None else [TRANSFER, bytes(12) + frm, bytes(12) + to]
    tm = [(emitter, token, dec)] if token_map is None else token_map
    return dict(topics=t, data=word(value) if data is None else data, emitter=emitter, hype=hype,
                map=sorted(tm), variant=variant, head=head)


def cases():
    out = []
    E18 = 10 ** 18
    for amount in (0, 1, 10 ** 10 - 1, 10 ** 10, 10 ** 10 + 1, 15 * 10 ** 17, E18, 123456789 * 10 ** 10 + 77,
                   0x0CCCCCCCCCCCCCCB * 10 ** 10, 0x0CCCCCCCCCCCCCCC * 10 ** 10, 2 ** 128, 2 ** 255, 2 ** 256 - 1):
        out.append(("received-%x" % amount, received(amount)))
    out.append(("received-hype-none", received(E18, hype=None)))
    out.append(("received-hype-0", received(E18, hype=0)))
    out.append(("received-trailing-data", received(E18, data=word(E18) + b"\x01\x02")))
    out.append(("received-short-data", received(E18, data=word(E18)[:31])))
    out.append(("received-dirty-topic", received(E18, topics=[RECEIVED, b"\xff" * 12 + USER])))
    out.append(("received-1-topic", received(E18, topics=[RECEIVED])))
    out.append(("received-3-topics", received(E18, topics=[RECEIVED, bytes(12) + USER, bytes(32)])))
    out.append(("received-bad-signature", received(E18, topics=[TRANSFER, bytes(12) + USER])))
    out.append(("received-other-emitter", received(E18, emitter=b"\x22" * 19 + b"\x23")))
    # zero / failed Received from 0x2222.. falls through to the token-map path
    hm = [(HYPE_SYSTEM, 150, 10)]
    out.append(("received-zero-mapped", received(0, token_map=hm)))
    out.append(("received-hype-none-mapped", received(E18, hype=None, token_map=hm)))
    out.append(("transfer-from-hype-system-mapped",
                transfer(E18, emitter=HYPE_SYSTEM, token=150, dec=10, hype=None, to=system_address(150))))
    for dec in (-3, -1, 0, 1, 2, 8, 10, 18, 19, 20, 127, -128):
        for value in (0, 1, 999, 10 ** 8, 12345678901234567890, 2 ** 100):
            out.append(("transfer-d%d-%x" % (dec, value), transfer(value, dec=dec)))
    for token in (0, 1, 150, 0x0102030405060708, 2 ** 64 - 1):
        out.append(("transfer-token-%x" % token, transfer(10 ** 8, token=token, dec=2)))
    out.append(("transfer-to-other", transfer(10 ** 8, to=OTHER)))
    out.append(("transfer-to-other-token-sys", transfer(10 ** 8, token=7, to=system_address(8))))
    out.append(("transfer-to-0x21-prefix", transfer(10 ** 8, to=b"\x21" + system_address(7)[1:])))
    out.append(("transfer-hype-token-to-2222", transfer(10 ** 8, token=150, hype=150, to=HYPE_SYSTEM)))
    out.append(("transfer-hype-token-to-sys", transfer(10 ** 8, token=150, hype=150, to=system_address(150))))
    out.append(("transfer-hype-none-to-2222", transfer(10 ** 8, token=150, hype=None, to=HYPE_SYSTEM)))
    out.append(("transfer-other-hype-to-2222", transfer(10 ** 8, token=7, hype=150, to=HYPE_SYSTEM)))
    out.append(("transfer-unmapped-emitter", transfer(10 ** 8, token_map=[(OTHER, 7, 0)])))
    out.append(("transfer-empty-map", transfer(10 ** 8, token_map=[])))
    out.append(("transfer-empty-btree", transfer(10 ** 8, token_map=[], variant="empty-btree")))
    out.append(("transfer-dirty-topics", transfer(10 ** 8, topics=[TRANSFER, b"\xee" * 12 + USER,
                                                                     b"\xdd" * 12 + system_address(7)])))
    out.append(("transfer-2-topics", transfer(10 ** 8, topics=[TRANSFER, bytes(12) + USER])))
    out.append(("transfer-4-topics", transfer(10 ** 8, topics=[TRANSFER, bytes(12) + USER,
                                                                bytes(12) + system_address(7), bytes(32)])))
    out.append(("transfer-bad-signature", transfer(10 ** 8, topics=[RECEIVED, bytes(12) + USER,
                                                                     bytes(12) + system_address(7)])))
    out.append(("transfer-short-data", transfer(10 ** 8, data=word(10 ** 8)[:31])))
    out.append(("transfer-trailing-data", transfer(10 ** 8, data=word(10 ** 8) + bytes(5))))
    # map shapes: many keys, both variants, deque rotation
    many = sorted([(bytes([k]) * 20, 100 + k, 2) for k in range(3, 40, 2)])
    for addr, token, _ in (many[0], many[5], many[-1]):
        for variant, head in (("btree", 0), ("deque", 0), ("deque", 3)):
            out.append(("map-%s%d-%02x" % (variant, head, addr[0]),
                        transfer(10 ** 6, emitter=addr, token=token, dec=2, token_map=many, variant=variant,
                                 head=head)))
    for variant, head in (("btree", 0), ("deque", 0), ("deque", 3)):
        out.append(("map-%s%d-miss" % (variant, head),
                    transfer(10 ** 6, emitter=b"\x04" * 20, token=104, dec=2, token_map=many, variant=variant,
                             head=head)))
        out.append(("map-%s%d-miss-high" % (variant, head),
                    transfer(10 ** 6, emitter=b"\xf0" * 20, token=104, dec=2, token_map=many, variant=variant,
                                 head=head)))
    for variant in ("deque",):
        out.append(("deque-single", transfer(10 ** 8, dec=-2, variant=variant)))
        out.append(("deque-received-zero", dict(received(0, token_map=hm), variant=variant)))
    return out


def model(case):
    """Mirror of src/evm/src/deposit_filter.rs."""
    def scale(value, exponent):
        exponent = exponent - 256 if exponent >= 128 else exponent
        factor = 10 ** abs(exponent)
        if factor >= 2 ** 64:
            return None
        if exponent < 0:
            value *= factor
            if value >= 2 ** 256:
                return None
        else:
            value //= factor
        return value if value < 0x0CCCCCCCCCCCCCCC else None

    def decode(sig, n):
        topics, data = case["topics"], case["data"]
        if len(topics) != n + 1 or topics[0] != sig or len(data) < 32:
            return None
        return [t[12:] for t in topics[1:]], int.from_bytes(data[:32], "big")

    if case["emitter"] == HYPE_SYSTEM:
        got = decode(RECEIVED, 1)
        if got and got[1] != 0 and case["hype"] is not None:
            amount = scale(got[1], 10)
            if amount is None:
                return {"outcome": "none"}
            return {"outcome": "some", "context": CONTEXT, "token": case["hype"], "amount": amount,
                    "user": got[0][0]}
    found = [e for e in case["map"] if e[0] == case["emitter"]]
    if not found:
        return {"outcome": "none"}
    _, token, dec = found[0]
    got = decode(TRANSFER, 2)
    if not got:
        return {"outcome": "none"}
    (frm, to), value = got
    expected = HYPE_SYSTEM if case["hype"] is not None and case["hype"] == token else system_address(token)
    if to != expected:
        return {"outcome": "none"}
    amount = scale(value, dec & 0xFF)
    if amount is None:
        return {"outcome": "none"}
    return {"outcome": "some", "context": CONTEXT, "token": token, "amount": amount, "user": frm}


def inputs(case):
    hype = "-" if case["hype"] is None else str(case["hype"])
    tokens = ";".join("%s:%d:%d" % (a.hex(), t, d) for a, t, d in case["map"]) or "-"
    topics = ",".join(t.hex() for t in case["topics"]) or "-"
    return "%s\t%s\t%s\t%s\t%s" % (case["emitter"].hex(), hype, tokens, topics, case["data"].hex() or "-")


def row(name, r):
    if r["outcome"] != "some":
        return "%s\t%s" % (name, r["outcome"])
    return "%s\tsome\t%d\t%d\t%s\t%s" % (name, r["token"], r["amount"], r["user"].hex(), r["context"].hex())


MUTATIONS = (
    # (address, original byte, patched byte, why)
    (0x421025A, 0x0A, 0x09, "HYPE exponent immediate `mov esi, 0xa` at 0x4210259"),
    (0x42105C6, 0x20, 0x21, "system-address prefix byte `mov byte [rsp+0x60], 0x20` at 0x42105c2"),
    (0x4210549, 0x22, 0x23, "HYPE recipient `mov dword [rsp+0x70], 0x22222222` at 0x4210545"),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    rows, bad = [], 0
    results = {}
    for name, case in cases():
        r = run_case(image, case)
        results[name] = (case, r)
        line = row(name, r)
        rows.append(inputs(case) + "\t" + line)
        if r["outcome"].startswith("halt"):
            print("HALT", line)
            bad += 1
        want = row(name, model(case))
        if want != line:
            print("MODEL DIFFERS\n  #115 %s\n  model %s" % (line, want))
            bad += 1
    table = HERE / "cases.tsv"
    header = "emitter\thype\ttokens\ttopics\tdata\tname\toutcome\ttoken\tamount\tuser\tcontext"
    text = header + "\n" + "\n".join(rows) + "\n"
    if args.write:
        table.write_text(text)
    elif table.read_text() != text:
        print("cases.tsv differs from a fresh interpretation")
        bad += 1
    some = sum(1 for _, r in results.values() if r["outcome"] == "some")
    print("cases %d some %d none %d" % (len(rows), some, len(rows) - some))
    # mutation controls: each patch must change at least one outcome
    for va, old, new, why in MUTATIONS:
        code = image.blob[image.offset(va)]
        if code != old:
            print("mutation %#x expects %#x, image has %#x" % (va, old, code))
            bad += 1
            continue
        changed = sum(1 for name, (case, r) in results.items()
                      if row(name, run_case(image, case, {va: new})) != row(name, r))
        print("mutation %#x %#x->%#x (%s): %d outcomes change" % (va, old, new, why, changed))
        bad += changed == 0
    if bad:
        print("FAIL %d" % bad)
        sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
