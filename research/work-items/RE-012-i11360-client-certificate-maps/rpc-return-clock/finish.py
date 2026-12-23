"""Continue the prior frame replay through the actual return instruction."""
import sys
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'rpc-request-result'))
import result as prior
from result import X, N, require, native, poll

CLOCK, DIFF, SLOT = 0x5c842e0, 0x5c84210, 0x64e1248
CALLER = X.STACK_TOP - 0x4000
SP = CALLER - 0x1520
CASES = [(10, 500), (11, 499), (10, 501), (9, 999999999), (10, 499), (12, 999999999)]


def inputs(image):
    rows = (HERE.parent/'rpc-request-result/frames.log').read_text().splitlines()
    for i, line in enumerate(rows[:-1]):
        packet, index, error, aux = line.split()[:4]
        vector = (HERE.parent/packet/'vectors.tsv').read_text().splitlines()[int(index)]
        wire = bytes.fromhex(vector.split()[0])[:-8]
        cap, data, _ = poll(image, wire)
        yield i, (image, cap, data, line[line.index('request err: '):].encode(), int(aux)), error


def finish(i, args, error, seen, dest, ret, saved, corrupt=False):
    image = args[0]
    n = prior.setup(image)
    with patch.object(prior, 'setup', return_value=n), patch.object(X, 'STACK_TOP', SP+0x1000):
        require(prior.trace(*args)[1] == error, 'decode')
    m = n.m
    mem, r = m.memory, m.regs
    owner = r[X.RBX]
    require(dict(N.READER.Run.glob_names(n))[SLOT] == 'clock_gettime', 'clock slot')
    now = CASES[i % len(CASES)]
    calls = []

    def clock(machine):
        calls.append(r[X.RDI])
        mem.write(r[X.RSI], 8, now[0])
        mem.write(r[X.RSI]+8, 8, now[1])
        r[X.RAX] = 0

    mem.statics[SLOT] = 0xf0000000 + SLOT
    m.slots[mem.statics[SLOT]] = clock
    m.real |= {CLOCK, DIFF}
    mem.write(owner+0x488, 8, 10)
    mem.write(owner+0x490, 4, 500)
    flags = [0xd79, 0xd7a, 0xd80, 0xd88]
    for off in flags:
        mem.write(owner+off, 1, 0xaa)
    mem.write(SP+0x78, 8, dest)
    for j, value in enumerate((*saved, ret)):
        mem.write(SP+0x14e8+8*j, 8, value)
    mem.put_bytes(dest-1, b'\xcc'*74)
    mem.put_bytes(SP+0x1d9, bytes(range(1, 8)))
    mem.put_bytes(SP+0x210, bytes(range(24, 40)))
    record = mem.bytes_at(SP+0x1d8, 72)
    if corrupt:
        r[X.R13] ^= 1
    pc = 0x5a6bb7b
    for _ in range(300):
        seen.add(pc)
        pc = m.step(X.decode(m.read_code, pc))
        if pc == ret:
            break
    require(pc == ret and r[X.RSP] == CALLER and calls == [1], 'return')
    require([mem.read(owner+off, 1) for off in flags] == [0, 1, 1, 1], 'flags')
    require(mem.bytes_at(dest-1, 74) == b'\xcc'+record+b'\xcc', 'record')
    delta = (now[0]-10)*10**9 + now[1]-500
    duration = [mem.read(SP+0x2a0+off, size) for off, size in [(0,8),(8,8),(16,4)]]
    require(duration == [int(delta < 0), *divmod(abs(delta), 10**9)], duration)
    return n, record, duration


def main():
    image = X.load_image()
    seen = set()
    for i, args, error in inputs(image):
        n, record, duration = finish(i, args, error, seen, CALLER+0x5c0, 0x5a85a31, range(6))
        try:
            finish(i, args, error, set(), CALLER+0x5c0, 0x5a85a31, range(6), True)
        except ValueError as exc:
            require(str(exc) == "record", str(exc))
        else:
            raise AssertionError("accepted corrupted register capacity")
        print(i, error, *CASES[i % 6], *duration, record.hex())
    require(i == 35 and 0x5c8429d in seen, 'coverage')
    native(image, {CLOCK, DIFF, 0x5a6a640}, seen | {0x5a6a660, 0x5a6a663, 0x5a85a2c})


if __name__ == '__main__':
    main()
