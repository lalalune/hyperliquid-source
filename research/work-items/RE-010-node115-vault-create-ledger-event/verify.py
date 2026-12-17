#!/usr/bin/env python3
"""RE-010 #3925 #115: which ledger event the create-vault bodies record, and what Vault::new (0x44ae320) does
with the move core's vaultDeposit.

Static reads plus interpretation of the real #115 bytes with tools/x86_115.py. The target is never executed.
`--write` regenerates records.json; the default mode recomputes everything and requires equality.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import (Halt, Machine, decode, load_image, MARK_BASE, POISON, STACK_TOP, HEAP_BASE,  # noqa: E402
                     RAX, RCX, RDX, RBX, RSP, RSI, RDI, R8)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOP = (1 << 64) - 1
NICHE = 1 << 63
EMPTY = NICHE + 0x19

VAULT_NEW, MOVE_CORE, SERIALIZER, HASH = 0x44AE320, 0x44AE810, 0x53D2FF0, 0x421DC00
DROP_DELTA, DROP_VAULT = 0x44E1250, 0x44E0B60
RECORD_SINK, DISCARD_SINK = 0x51FB310, 0x3FBB2A0
SLOT_NEW, SLOT_MOVE, SLOT_RECORD, SLOT_DISCARD = 0x64E7B90, 0x64E7BB0, 0x64EBC18, 0x64E6AD0
SLOT_ALLOC, SLOT_MEMCPY = 0x64DF480, 0x64DF508
FIELD_HELPERS = {0x509A2B0: "tag", 0x506D150: "address", 0x507EFC0: "f64", 0x5079EE0: "u64", 0x5B2C010: "close"}

# The three bodies that call Vault::new through slot 0x64e7b90. Frame offsets are rsp-relative at `entry`.
BODIES = {
    "inner_a": dict(start=0x559AC10, new_call=0x559B1B4, ctx_call=0x559BAAE, sink_call=0x559BAF2, slot=SLOT_RECORD,
                    entry=0x559B989, stop=0x559BAF8, state_at=0x08, amount_at=0xB8, key0_at=0x210, delta_at=0x140,
                    receiver=0x7C0, mode_at=0x170A, tag_add=0x559B9FF, copy_at=None),
    "inner_b": dict(start=0x559E900, new_call=0x559EEA4, ctx_call=0x559F79E, sink_call=0x559F7FE, slot=SLOT_DISCARD,
                    entry=0x559F679, stop=0x559F804, state_at=0x08, amount_at=0xB8, key0_at=0x210, delta_at=0x268,
                    receiver=0xB9B, mode_at=0xB9A, tag_add=0x559F6EF, copy_at=0x100),
    "arm": dict(start=0x2C3D6A0, new_call=0x2C3DC3E, ctx_call=0x2C3E438, sink_call=0x2C3E498, slot=SLOT_DISCARD,
                entry=0x2C3E2FB, stop=0x2C3E49E, state_at=0x30, amount_at=0x88, key0_at=0x1E0, delta_at=0x258,
                receiver=0xB9B, mode_at=0xB9A, tag_add=0x2C3E38F, copy_at=0xB0),
}
VAULT_AT = 0x90                                      # vault address in every body's frame

FRAME = STACK_TOP - 0x1000
BASE = HEAP_BASE + 0x10000                           # exchange state image
BUMP0 = HEAP_BASE + 0x100000
VAULT = bytes(range(0x41, 0x55))
CREATOR = bytes(range(0x71, 0x85))
TIME = bytes.fromhex("0123456789abcdef1a2b3c4d")
AMOUNTS = (0x2540BE400, 0x8000000000000401)          # 10,000 USDC; a u64 with the top bit set


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def h(value):
    return "%#x" % value


def f64_bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pattern(tag, count):
    out, seed = b"", tag.encode()
    while len(out) < count:
        seed = hashlib.sha256(seed).digest()
        out += seed
    return out[:count]


# ---------------------------------------------------------------- static facts
def insns(image, start):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    s, e = image.exact_fde(start)
    out = list(md.disasm(bytes(image.blob[image.offset(s):image.offset(e)]), s))
    require(out and out[-1].address + out[-1].size == e, "linear decode of %#x reaches its FDE end" % s)
    return s, e, out


def calls_of(body, slots, direct):
    sites = []
    for ins in body:
        if ins.bytes[:2] == b"\xff\x15":
            slot = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]
            if slot in slots:
                sites.append([h(ins.address), "slot", h(slot)])
        elif ins.mnemonic == "call" and ins.op_str in direct:
            sites.append([h(ins.address), "direct", ins.op_str])
    return sites


def statics(image):
    rel = image.relative()
    for slot, target in ((SLOT_NEW, VAULT_NEW), (SLOT_MOVE, MOVE_CORE), (SLOT_RECORD, RECORD_SINK),
                         (SLOT_DISCARD, DISCARD_SINK)):
        require(rel.get(slot) == target, "slot %#x -> %#x" % (slot, target))
    text = image.named[".text"]
    blob, base, off = image.blob, text["address"], text["offset"]
    new_sites, at = [], blob.find(b"\xff\x15", off, off + text["size"])
    while at != -1:
        va = base + at - off
        if va + 6 + struct.unpack_from("<i", blob, at + 2)[0] == SLOT_NEW:
            new_sites.append(h(va))
        at = blob.find(b"\xff\x15", at + 1, off + text["size"])
    require(new_sites == [h(b["new_call"]) for b in (BODIES["arm"], BODIES["inner_a"], BODIES["inner_b"])],
            "the three ff15 calls of slot 0x64e7b90")
    out = {"slots": {h(s): h(rel[s]) for s in (SLOT_NEW, SLOT_MOVE, SLOT_RECORD, SLOT_DISCARD)},
           "vault_new_callers": new_sites, "bodies": {}}
    for name, b in BODIES.items():
        s, e, body = insns(image, b["start"])
        sites = calls_of(body, {SLOT_NEW, SLOT_MOVE, SLOT_RECORD, SLOT_DISCARD}, {h(HASH)})
        require(sites == [[h(b["new_call"]), "slot", h(SLOT_NEW)], [h(b["ctx_call"]), "direct", h(HASH)],
                          [h(b["sink_call"]), "slot", h(b["slot"])]],
                name + ": Vault::new, then 0x421dc00, then one sink call")
        at = {i.address: n for n, i in enumerate(body)}[b["tag_add"]]
        require(body[at - 1].op_str == "rax, 0x8000000000000000" and body[at].op_str == "rax, 3"
                and body[at + 1].mnemonic == "mov", name + ": head 2^63 + 3 built at %#x" % b["tag_add"])
        out["bodies"][name] = {"fde": [h(s), h(e)], "calls": sites, "head_store": h(body[at + 1].address)}
    s, e, body = insns(image, VAULT_NEW)
    slots = sorted({h(ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0])
                    for ins in body if ins.bytes[:2] == b"\xff\x15"})
    require(slots == ["0x64df4a0", "0x64df4c0", "0x64df508", h(SLOT_MOVE)], "Vault::new calls no sink slot")
    by = {i.address: i for i in body}
    require(by[0x44AE5A7].op_str == "r9d, 1" and by[0x44AE5AD].bytes[:2] == b"\xff\x15", "r9d = 1 at the move core")
    direct = sorted({i.op_str for i in body if i.mnemonic == "call" and i.bytes[0] == 0xE8})
    out["vault_new"] = {"fde": [h(s), h(e)], "slots": slots, "direct_calls": direct}
    # 0x44e1250 decodes the same 25-variant niche as the serializer: index = word ^ 2^63 if negative, else 0x15.
    s, e, drop = insns(image, DROP_DELTA)
    seq = [(i.mnemonic, i.op_str) for i in drop[6:12]]
    require(seq == [("mov", "rsi, qword ptr [rdi]"), ("movabs", "rcx, 0x8000000000000000"), ("xor", "rcx, rsi"),
                    ("test", "rsi, rsi"), ("mov", "eax, 0x15"), ("cmovs", "rax, rcx")],
            "0x44e1250 dispatches on the LedgerDelta niche")
    out["drop_delta"] = {"fde": [h(s), h(e)], "niche_decode": [h(drop[6].address), h(drop[11].address)]}
    return out


# ---------------------------------------------------------------- interpreter plumbing
class Rig:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = Machine(image, patches)
        self.m.memory.reset()
        self.m.memory.statics.clear()
        self.bump = BUMP0

    def hook_slot(self, slot, fn):
        self.m.memory.statics[slot] = MARK_BASE + slot
        self.m.slots[MARK_BASE + slot] = fn

    def alloc(self, size):
        at = self.bump
        self.bump += (size + 0x3F) & ~0x3F
        return at

    def put(self, addr, data):
        self.m.memory.put_bytes(addr, data)

    def q(self, addr, value):
        self.m.memory.write(addr, 8, value)

    def read(self, addr, count):
        return self.m.memory.bytes_at(addr, count)

    def word(self, addr):
        return self.m.memory.read(addr, 8)

    def drive(self, pc, regs, stops, limit=40000):
        m = self.m
        m.regs = [POISON] * 16
        for reg, value in regs.items():
            m.regs[reg] = value
        m.xmm = [POISON | POISON << 64] * 16
        while pc not in stops:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = decode(m.read_code, pc)
                m.cache[pc] = row
            pc = m.step(row)
        return pc


def context_id(image, rsi, rdx, rcx, r8, patches=None):
    """The real 0x421dc00 with the call site's argument registers (only the memcpy import hooked)."""
    m = Machine(image, patches)
    m.memory.reset()
    m.memory.statics.clear()

    def memcpy(mm):
        r = mm.regs
        mm.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]
    m.memory.statics[SLOT_MEMCPY] = MARK_BASE + SLOT_MEMCPY
    m.slots[MARK_BASE + SLOT_MEMCPY] = memcpy
    out = HEAP_BASE + 0x100
    m.run(HASH, {RDI: out, RSI: rsi, RDX: rdx, RCX: rcx, R8: r8})
    return m.memory.bytes_at(out, 32)


def serialize(image, delta):
    """Run the real LedgerDelta serializer 0x53d2ff0 on a 0xb0-byte image with recording field writers."""
    rig = Rig(image)
    at, writer, state, buf = rig.alloc(0xB0), rig.alloc(0x18), rig.alloc(8), rig.alloc(0x1000)
    rig.put(at, delta)
    rig.put(writer, struct.pack("<QQQ", 0x1000, buf, 0))
    rig.q(state, writer)
    out = []

    def field(kind):
        def hook(m):
            r = m.regs
            if kind == "close":
                out.append(["close", rig.read(r[RSI], r[RDX]).decode()])
            elif kind == "tag":
                out.append(["tag", rig.read(r[RSI], r[RDX]).decode(), rig.read(r[RCX], r[R8]).decode()])
            else:
                out.append([kind, rig.read(r[RSI], r[RDX]).decode(), r[RCX] - at])
            r[RAX] = 0
        return hook
    for va, kind in FIELD_HELPERS.items():
        rig.m.calls[va] = field(kind)
    rig.m.run(SERIALIZER, {RDI: at, RSI: state})
    return out


# ---------------------------------------------------------------- the three create-vault tails
def body_run(image, name, amount, state_tag=1, patches=None):
    b = BODIES[name]
    rig = Rig(image, patches)
    calls, sinks = [], []
    rig.put(FRAME, pattern("frame:" + name, 0x400))
    stale = rig.read(FRAME + b["delta_at"], 0xB0)
    rig.q(FRAME + b["state_at"], BASE)
    rig.put(FRAME + VAULT_AT, VAULT)
    rig.put(FRAME + b["key0_at"], CREATOR)
    rig.q(FRAME + b["amount_at"], amount)
    rig.put(BASE, pattern("state-head", 0x80))
    rig.q(BASE, state_tag)
    rig.put(BASE + 0x60, TIME)
    rig.m.memory.write(BASE + b["mode_at"], 1, 2)

    def alloc(m):
        calls.append(["alloc", m.regs[RDI]])
        m.regs[RAX] = rig.alloc(m.regs[RDI])

    def memcpy(m):
        r = m.regs
        calls.append(["memcpy", h(r[RDI] - FRAME), h(r[RSI] - FRAME), r[RDX]])
        m.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def ctx(m):
        r = m.regs
        calls.append(["hash", h(r[RDI] - FRAME), r[RSI] & 0xFF, h(r[RDX]), h(r[RCX]), r[R8]])
        rig.put(r[RDI], context_id(image, r[RSI], r[RDX], r[RCX], r[R8], patches))

    def sink(kind):
        def fn(m):
            r = m.regs
            cap, ptr, n = (rig.word(r[RSI] + 8 * i) for i in range(3))
            sinks.append({"sink": kind, "receiver": h(r[RDI] - BASE),
                          "users": {"cap": cap, "len": n, "keys": [rig.read(ptr + 20 * i, 20).hex() for i in range(n)]},
                          "time": rig.read(r[RDX], 12).hex(), "hash": rig.read(r[RCX], 32).hex(),
                          "delta": rig.read(r[R8], 0xB0).hex()})
        return fn
    rig.hook_slot(SLOT_ALLOC, alloc)
    rig.hook_slot(SLOT_MEMCPY, memcpy)
    rig.hook_slot(SLOT_RECORD, sink("record"))
    rig.hook_slot(SLOT_DISCARD, sink("discard"))
    rig.m.calls[HASH] = ctx
    end = rig.drive(b["entry"], {RSP: FRAME}, {b["stop"]})
    return {"end": h(end), "calls": calls, "sinks": sinks, "stale_tail": stale[0x2C:].hex()}


def check_body(name, amount, row, serialized=None):
    b = BODIES[name]
    head = pattern("state-head", 0x80)
    a, bw = struct.unpack_from("<Q", head, 0x28)[0], struct.unpack_from("<Q", head, 8)[0]
    require(row["end"] == h(b["stop"]) and len(row["sinks"]) == 1, name + ": one sink call")
    s = row["sinks"][0]
    require(s["sink"] == ("record" if b["slot"] == SLOT_RECORD else "discard") and s["receiver"] == h(b["receiver"]),
            name + ": sink and receiver")
    require(s["users"] == {"cap": 2, "len": 2, "keys": [CREATOR.hex(), VAULT.hex()]} and s["time"] == TIME.hex(),
            name + ": users [frame key, vault] and block time")
    hashes = [c for c in row["calls"] if c[0] == "hash"]
    require(len(hashes) == 1 and hashes[0][2:] == [2, h(a), h(bw), 0]
            and s["hash"] == context_id_cached(a, bw).hex(), name + ": hash = 0x421dc00(mode, [+0x28], [+8], 0)")
    d = bytes.fromhex(s["delta"])
    want = struct.pack("<QdQ", NICHE + 3, float(amount) / 1e6, 0) + VAULT
    require(d[:0x2C] == want, name + ": vaultCreate head, usdc = u64 amount / 1e6, fee = 0.0, vault at +0x18")
    require(d[0x2C:].hex() == row["stale_tail"], name + ": bytes past +0x2c are the frame's previous contents")
    copies = [c for c in row["calls"] if c[0] == "memcpy"]
    require(copies == ([] if b["copy_at"] is None else [["memcpy", h(b["copy_at"]), h(b["delta_at"]), 0xB0]]),
            name + ": the discarding bodies copy the 0xb0-byte delta before the sink; the recording one does not")
    if serialized is not None:
        fields = sorted(c for c in serialized if c[0] not in ("tag", "close"))
        require([c for c in serialized if c[0] == "tag"] == [["tag", "type", "vaultCreate"]]
                and fields == [["address", "vault", 0x18], ["f64", "fee", 0x10], ["f64", "usdc", 0x08]],
                name + ": the serializer names it vaultCreate {vault +0x18, usdc +0x08, fee +0x10}")


CONTEXT = {}


def context_id_cached(a, b):
    return CONTEXT[(a, b)]


# ---------------------------------------------------------------- Vault::new after the move core
def vault_new_tail(image, head, patches=None):
    rig = Rig(image, patches)
    calls = []
    rig.put(FRAME, pattern("vault-new-frame", 0x300))
    result = struct.pack("<Q", head) + pattern("move-result", 0xA8)
    rig.put(FRAME + 0x180, result)
    vault_obj = pattern("vault-object", 0xB8)
    rig.put(FRAME + 0xC8, vault_obj)
    out = rig.alloc(0xC0)
    rig.put(out, pattern("output", 0xC0))

    def drop_delta(m):
        calls.append(["drop_delta", h(m.regs[RDI] - FRAME), rig.read(m.regs[RDI], 0xB0) == result])

    def drop_vault(m):
        calls.append(["drop_vault", h(m.regs[RDI] - FRAME)])

    def memcpy(m):
        r = m.regs
        calls.append(["memcpy", h(r[RDI] - out), h(r[RSI] - FRAME), r[RDX]])
        m.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]
    rig.m.calls[DROP_DELTA] = drop_delta
    rig.m.calls[DROP_VAULT] = drop_vault
    rig.hook_slot(SLOT_MEMCPY, memcpy)
    end = rig.drive(0x44AE5B3, {RSP: FRAME, RBX: out}, {0x44AE3A7})
    got = rig.read(out, 0xC0)
    return {"end": h(end), "calls": calls, "out_word0": struct.unpack_from("<Q", got)[0],
            "out_vault": got[8:0xC0] == vault_obj, "out_err_fields": got[0x10:0x80] == result[0x10:0x80],
            "out_rest_kept": got[8:0x10] + got[0x80:] == pattern("output", 0xC0)[8:0x10] + pattern("output", 0xC0)[0x80:]}


def check_vault_new(ok, err):
    require(ok["end"] == "0x44ae3a7" and ok["calls"] == [["drop_delta", "0x238", True], ["memcpy", "0x8", "0xc8", 0xB8]]
            and ok["out_word0"] == 0 and ok["out_vault"],
            "Vault::new Ok: the move core's 0xb0-byte vaultDeposit is copied and dropped; Ok(vault object)")
    require(err["end"] == "0x44ae3a7" and err["calls"] == [["drop_vault", "0xc8"]] and err["out_word0"] == 1
            and err["out_err_fields"] and err["out_rest_kept"],
            "Vault::new Err: result +0x10..+0x80 forwarded as Err, the new vault dropped")


# ---------------------------------------------------------------- controls
def controls(image):
    originals = {0x559BA02: 0x03, 0x559F6F2: 0x03, 0x2C3E458: 0x9B, 0x44AE5BD: 0x19}
    for va, byte in originals.items():
        require(image.blob[image.offset(va)] == byte, "control site %#x holds %#x" % (va, byte))

    def detected(fn):
        try:
            fn()
        except (SystemExit, Halt, KeyError, IndexError) as err:
            return str(err)[:140] or type(err).__name__
        return None
    out = []
    for label, name, patch in (("inner_a head 2^63+3 -> 2^63+4", "inner_a", {0x559BA02: 0x04}),
                               ("inner_b head 2^63+3 -> 2^63+4", "inner_b", {0x559F6F2: 0x04}),
                               ("arm receiver +0xb9b -> +0xb9c", "arm", {0x2C3E458: 0x9C})):
        def run(name=name, patch=patch):
            row = body_run(image, name, AMOUNTS[0], patches=patch)
            check_body(name, AMOUNTS[0], row, serialize(image, bytes.fromhex(row["sinks"][0]["delta"])))
        out.append([label, detected(run)])
    out.append(["Vault::new Err head 2^63+0x19 -> 2^63+4", detected(lambda: check_vault_new(
        vault_new_tail(image, NICHE + 4, {0x44AE5BD: 0x04}), vault_new_tail(image, EMPTY, {0x44AE5BD: 0x04})))])
    require(all(r[1] for r in out), "every control is detected: %r" % out)
    return out


def run(write):
    image = load_image()
    require(hashlib.sha256(image.blob).hexdigest() == SHA, "digest")
    static = statics(image)
    head = pattern("state-head", 0x80)
    a, b = struct.unpack_from("<Q", head, 0x28)[0], struct.unpack_from("<Q", head, 8)[0]
    CONTEXT[(a, b)] = context_id(image, 2, a, b, 0)
    bodies = {}
    for name in BODIES:
        for amount in AMOUNTS:
            row = body_run(image, name, amount)
            row["serializer"] = serialize(image, bytes.fromhex(row["sinks"][0]["delta"]))
            check_body(name, amount, row, row["serializer"])
            bodies["%s/%#x" % (name, amount)] = row
    zero = body_run(image, "inner_a", AMOUNTS[0], state_tag=0)
    require(not [c for c in zero["calls"] if c[0] == "hash"] and zero["sinks"][0]["hash"] == "00" * 32,
            "state dword 0: no 0x421dc00 call, 32 zero bytes")
    bodies["inner_a/state_tag_0"] = zero
    ok, err = vault_new_tail(image, NICHE + 4), vault_new_tail(image, EMPTY)
    check_vault_new(ok, err)
    doc = {"target_sha256": SHA, "static": static, "bodies": bodies, "vault_new": {"ok": ok, "err": err},
           "controls": controls(image)}
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if write:
        path.write_text(text)
    else:
        require(path.read_text() == text, "records.json reproduces byte for byte")
    print("ok: %d create-vault runs, Vault::new Ok/Err tails, %d/%d controls detected" % (
        len(bodies), sum(1 for r in doc["controls"] if r[1]), len(doc["controls"])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
