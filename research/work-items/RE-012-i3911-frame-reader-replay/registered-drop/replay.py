"""Replay nested RPC timeout drops with synthetic registered state."""
import sys
from pathlib import Path
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify as v

x = v.X
image = x.load_image()
MAX = (1 << 64) - 1
CANCEL = 0x5ceafd0
TABLE = x.HEAP_BASE + 0x3000
DROP = 0xede00000

def check(va, digest):
    lo, hi = image.exact_fde(va)
    start = image.offset(lo)
    body = image.blob[start:start + hi - lo]
    assert sha256(body).hexdigest() == digest
    print(hex(lo), hex(hi), len(body), digest)

def pending(body, tag, deadline, state, waker, patch=None):
    run = v.Run(image, "rpc", dict(time_header=True, desc="timer", limit=9), patch)
    m = run.m
    mem = m.memory
    prefix = bytes.fromhex(v.frame(9, 1)) + b"a" if body else b"\0"
    poll = run.poll([("d", prefix), ("p", None)], False)
    assert poll["status"] == "P" and not run.frees
    entry = v.FUT + (0x180 if body else 0x168)
    assert mem.read(entry, 4) == 2
    driver = v.HANDLE + (0x160 if tag else 0x240)
    mem.write(entry, 4, tag)
    for offset, value in [(8, v.HANDLE), (16, 0), (24, 0), (32, MAX),
                          (40, deadline), (48, TABLE if waker else 0),
                          (56, 12345), (64, state)]:
        mem.write(entry + offset, 8, value)
    mem.write(entry + 72, 1, 9)
    mem.write(TABLE + 24, 8, DROP)
    mem.write(driver + 0x68, 8, entry + 16 if deadline != MAX else 0)
    mem.write(driver + 0x70, 8, mem.read(driver + 0x68, 8))
    m.real |= {CANCEL}
    drops = []
    before = mem.read(v.HANDLE, 8)

    def release(machine):
        assert machine.regs[x.RDI] == 12345
        drops.append((mem.read(driver + 80, 1), before - mem.read(v.HANDLE, 8)))

    m.slots[DROP] = release
    return m, entry, driver, before, drops

def replay(body, tag, deadline, state, waker, patch=None):
    m, entry, driver, before, drops = pending(body, tag, deadline, state, waker, patch)
    read = m.memory.read
    m.run(0x5a462f0 if body else 0x5a47120, {x.RDI: v.FUT + (0x88 if body else 0x50)})
    result = (drops, before - read(v.HANDLE, 8), read(driver + 80, 1),
              read(driver + 104, 8), read(driver + 112, 8), read(entry + 40, 8),
              read(entry + 64, 8), read(entry + 72, 1))
    print(body, tag, deadline, state, waker, patch, result)
    return result

if __name__ == "__main__":
    check(0x5a52490, "705daf660afec15eefd57037bdb58fba9143a31935a22ae885a8d297426cefbd")
    check(CANCEL, "5b1addcef08123e292e9e2110d74cdf9516ac713d91a19fb6a988b9bee7c52a3")
    assert image.relative()[0x64dfe40] == CANCEL
    for body in (False, True):
        for tag in (0, 1):
            for deadline, state in [(42, 0), (42, 1), (MAX, 0)]:
                for waker in (False, True):
                    take = deadline != MAX and state == 0
                    drops = [(1, 1) if take else (0, 2)] if waker else []
                    expected = (drops, 2, 0, 0, 0, MAX, 3 if state else 0, 9 if deadline == MAX else 0)
                    assert replay(body, tag, deadline, state, waker) == expected
    for site, old, new in [(0x5ceb0ef, 0x30, 0x10), (0x5ceb0d6, 2, 4), (0x5ceb118, 0x70, 0x68)]:
        assert image.blob[image.offset(site)] == old
        args = (True, 1, 42, int(site == 0x5ceb0d6), True)
        assert replay(*args, {site: new}) != replay(*args)
