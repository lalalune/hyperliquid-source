"""Static #115 read loop with separate rate evaluator and contracted map writes."""
from pathlib import Path
import sys
sys.path.extend(['tools', str(Path(__file__).resolve().parents[2] / 'RE-010-node115-exchange-transitions')])
from periodic import x, funding as f, fragment, STACK, CH, OWNER, MAX

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
img = x.load_image(expected=digest)
slots = img.relative()
assert slots[0x64e7898] == f.RATE
helper = f.Harness(img)
base = x.HEAP_BASE + 0x1000
missing = CH + 0x3000
limit = MAX // 10000


def trace(group, count, patch=None):
    m = x.Machine(img, patch)
    mem = m.memory
    mem.reset()
    mem.statics[0x64e7898] = f.RATE
    m.regs[x.RSP], m.regs[x.RBX] = STACK, OWNER
    rows = [(0, 3), (group, count), (0, 2)]
    for a, v in [(STACK+24, OWNER), (STACK+0x280, 16), (STACK+0x288, missing),
                 (STACK+0x290, 0), (OWNER+0x3ac8, base), (OWNER+0x7c8, CH),
                 (OWNER+0x3ad0, 3), (OWNER+0x7d0, 3)]:
        mem.write(a, 8, v)
    for i, (g, n) in enumerate(rows):
        for off, v in [(16, n), (80, g), (0x4c8, 0)]:
            mem.write(CH+i*1296+off, 8, v)
    rates = {}
    calls = []

    def read(cpu):
        i, rem = divmod(cpu.regs[x.RDI]-base-24, 512)
        assert not rem and 0 <= i < 3
        key = cpu.regs[x.RSI]
        calls.append((i, key))
        # All keys above zero take the same absent-key path for the large row.
        case = f.Case('prefix', 'btree', [(0, [f.to_bits((i+1)*0.001)])],
                      key, {k: [] for k, _ in f.MAPS}, f.to_bits(0.0))
        _, (res, _) = helper.run(case)
        assert res[0] in ('some', 'none')
        cpu.regs[x.RAX] = int(res[0] == 'some')
        cpu.xmm_result = res[1] if len(res)>1 else x.POISON

    def insert(cpu):
        assert cpu.regs[x.RDI] == STACK+96 and cpu.regs[x.RSI] == calls[-1][1]
        rates[cpu.regs[x.RSI]] = cpu.xmm[0] & MAX

    m.slots[f.RATE] = read
    m.calls[0x2dc13a0] = insert
    end = fragment(m, 0x2bdfbb8, (0x2bdfda9, 0x2be282d, 0x2be283f), 100000)
    fault = {0x2bdfda9:0, 0x2be282d:1, 0x2be283f:2}[end]
    if fault:
        assert m.regs[x.RDI] == 0x644d990
    absent = [mem.read(missing+i*8, 8) for i in range(mem.read(STACK+0x290, 8))]
    if patch is None:
        for k, v in sorted(rates.items()):
            print("map", k, v)
    return [fault, mem.read(STACK+32, 8)-1 if fault else 0,
            m.regs[x.R13] if fault else 0, len(rates), sum(rates) & MAX,
            rates.get(0, -1), max(rates, default=-1), sum(rates.values()) & MAX, *absent]


if __name__ == '__main__':
    for va in (0x2bdf8f0, f.RATE, 0x2dc13a0, slots[0x64df870], slots[0x64df520]):
        print('FDE', *map(hex, img.exact_fde(va)))
    for g in (0, 1, limit, limit+1, MAX):
        for n in (0, 1, 3, 1615, 1616, 1617) if g == limit else (0, 1, 3):
            print(g, n, ':', *trace(g, n))
    for g,n,addr,old,new in [(limit+1,1,0x2bdfcc5,0x80,0x81),
                             (limit,1617,0x2bdfcd1,0x82,0x83),
                             (1,3,0x2bdfcbc,16,17)]:
        assert img.blob[img.offset(addr)] == old
        bad = trace(g,n,{addr:new})
        assert bad != trace(g,n,{})
        print('diverged',hex(addr),old,new,*bad)
