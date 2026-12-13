"""Node #115 recovery wrapper, modeled C boundaries and independent public points."""
from functools import lru_cache
import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-005-node115-action-signing")))
import verify as signing
from recovery import G, N, P, R, S, add, multiply, row

model, require = signing.model, signing.require
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ROOT/"work/action-wire-115/recovery-proof"
CURVE, CONVERT, INIT = 0x1536a90, 0x14cca30, 0x5c4dfd0
PARSE, RECOVER, SERIALIZE, ONCE = 0x632b660, 0x632b7b0, 0x632b480, 0x5c87d50
CELL, STATE, STATIC = 0x64f00a0, 0x64f00a8, 0x64da2c0
ACT, OUT, RAX = model.ACT, model.OUT, model.RAX
RDI, RSI, RDX, RCX = model.RDI, model.RSI, model.RDX, model.RCX


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cases():
    typed = row("actions.tsv", index="62", case="3")
    plain = row("noop.tsv", chain="3", vault="1", expiry="1")
    digest = bytes.fromhex(plain["digest"])
    for v in range(256):
        yield R, S, v, digest
    for v in (0, 28):
        for data in (bytes.fromhex(typed["standalone"]), bytes.fromhex(typed["payload"]),
                     bytes(32), bytes([255])*32, bytes(range(32))):
            yield R, S, v, data
        for r, s in ((0, S), (R, 0), (N, S), (R, N), (N-1, S), (R, N-1), (R, N-S),
                     (1, 1), (5, S), (S, R), (2**256-1, S), (R, 2**256-1)):
            yield r, s, v, digest


@lru_cache(None)
def point(r, s, parity, digest):
    if not (0 < r < N and 0 < s < N):
        return None
    y = pow((r**3 + 7) % P, (P+1)//4, P)
    if (y*y - r**3 - 7) % P:
        return None
    inv = pow(r, -1, N)
    p = (r, y if (y & 1) == parity else P-y)
    key = add(multiply(s*inv % N, p), multiply(-int.from_bytes(digest, "big")*inv % N, G))
    if key is not None:
        return b"".join(axis.to_bytes(32, "big") for axis in key)


def native(r, s, v, digest):
    return r.to_bytes(32, "little") + s.to_bytes(32, "little") + bytes([v])


def trace(rig, case, cold):
    rig.reset()
    machine = rig.m
    mem = machine.memory
    r, s, v, digest = case
    wire = native(*case)
    rid = (v-35) % 2 if v >= 35 else {0: 0, 1: 1, 27: 0, 28: 1}.get(v)
    parsed = r < N and s < N
    key = point(r, s, rid, digest) if rid is not None else None
    expected = "6" if rid is None else "3" if key is None else model.keccak256(key)[12:].hex()
    context, failure = ACT + 0x900, ACT + 0xa00
    mem.statics[STATE] = 3 if cold else 0
    mem.statics[CELL] = INIT if cold else context
    mem.put_bytes(ACT, wire + b"padding")
    mem.put_bytes(ACT+256, digest)
    mem.put_bytes(OUT, bytes([0xcc])*24)
    events = []

    def parse(cpu):
        a = cpu.regs
        require(a[RDI] == STATIC and a[RCX] == rid, "parser context or recovery ID")
        compact = mem.bytes_at(a[RDX], 64)
        require(compact == r.to_bytes(32, "big") + s.to_bytes(32, "big"), "scalar order")
        events.append("parse")
        if parsed:
            # Local token for the opaque 65-byte library result.
            mem.put_bytes(a[RSI], bytes(range(65)))
        a[RAX] = int(parsed)

    def init(cpu):
        a = cpu.regs
        require([a[RDI], a[RSI], a[RCX], a[8]] == [STATE, 1, 0x63fd698, 0x63fd6c0], "Once")
        require(mem.read(mem.read(a[RDX], 8), 8) == CELL and mem.read(CELL, 8) == INIT, "context cell")
        events.append("init")
        mem.statics[STATE] = 0
        mem.statics[CELL] = context

    def recover(cpu):
        a = cpu.regs
        require(a[RDI] == context and mem.bytes_at(a[RDX], 65) == bytes(range(65)), "opaque signature")
        require(mem.bytes_at(a[RCX], 32) == digest, "hash forwarding")
        events.append("recover")
        if key is not None:
            mem.put_bytes(a[RSI], bytes(range(64)))
        a[RAX] = int(key is not None)

    def serialize(cpu):
        a = cpu.regs
        require(a[RDI] == STATIC and mem.read(a[RDX], 8) == 65 and a[8] == 2, "uncompressed output")
        require(mem.bytes_at(a[RCX], 64) == bytes(range(64)), "opaque public key")
        events.append("serialize")
        mem.put_bytes(a[RSI], b"\x04"+key)
        a[RAX] = 1

    def error(cpu):
        events.append("error")
        require(str(cpu.regs[RDI]) == expected, "secp error variant")
        cpu.regs[RAX] = failure

    machine.slots.update({PARSE: parse, RECOVER: recover, SERIALIZE: serialize, ONCE: init})
    machine.calls[CONVERT] = error
    returned = machine.run(CURVE, {RDI: OUT, RSI: ACT, RDX: ACT+256})
    require(returned == OUT, "sret")
    want = []
    if rid is not None:
        want.append("parse")
        if parsed:
            if cold:
                want.append("init")
            want.append("recover")
    if key is None:
        want.append("error")
        require(mem.read(OUT, 1) == 1 and mem.read(OUT+8, 8) == failure and not rig.updates, "error")
    else:
        want.append("serialize")
        require(mem.read(OUT, 1) == 0 and mem.bytes_at(OUT+1, 20).hex() == expected, "address")
        if rig.fast:
            require(rig.updates == [key], "only hash X || Y")
    require(events == want, ("call order", events, want))
    require(mem.bytes_at(ACT, 72) == wire + b"padding" and mem.bytes_at(ACT+256, 32) == digest, "input")
    return expected, ",".join(events)


def main():
    print(HERE.name, TARGET, flush=True)
    image = model.load_image(expected=TARGET)
    rig = model.Rig(image)
    rows = list(cases())
    data = "".join(native(*case).hex()+" "+case[3].hex()+"\n" for case in rows)
    one, two = [subprocess.check_output([BUILD/str(i)/"replay"], input=data, text=True) for i in (1, 2)]
    require(one == two, "local links")
    results = []
    for case, result in zip(rows, one.splitlines(), strict=True):
        a, warm = trace(rig, case, False)
        b, cold = trace(rig, case, True)
        require(a == b == result, (case, a, result))
        results.append((native(*case).hex(), case[3].hex(), a, warm, cold))
    rig.set_mode(False)
    for case, row_out in zip(rows, results, strict=True):
        require(trace(rig, case, True) == (row_out[2], row_out[4]), "instruction-mode Keccak")
    content = signing.table("signature digest result warm cold", results)
    path = HERE/"recovery.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(content)
    require(content == path.read_text(), "recovery vectors")
    n3, n6 = (sum(r[2] == k for r in results) for k in ("3", "6"))
    print(len(rows), "public inputs,", len(rows)*3, "static traces, all 256 recovery bytes")
    print(len(rows)-n3-n6, "addresses,", n3, "curve errors,", n6, "invalid recovery IDs")
    print(path.name, sha(path.read_bytes()))


if __name__ == "__main__":
    main()
