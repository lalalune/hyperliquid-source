"""Offline static evaluation only. Run with PYTHONPATH=tools."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import vault_withdraw_gate_115 as v

here = Path(__file__).resolve().parent
CAP, CONVERT = 0x44abfb0, 0x3beb980


def connected(image, patches=None):
    h = v.Harness(image, patches)
    m = h.machine
    assert image.relative()[v.SLOT_AVAIL] == CAP
    assert image.relative()[0x64e6d20] == CONVERT
    m.real |= {CAP}
    m.memory.statics.update({v.SLOT_AVAIL: CAP, 0x64e6d20: CONVERT, 0x64fdaf8: 0})

    def lookup(machine):
        r = machine.regs
        assert r[v.RDI] == machine.memory.read(v.CTX,8) + 0x60, hex(r[v.RDI])
        assert h.key_at(r[v.RSI]) == v.key_n(1)
        r[v.RAX] = 0x12340000

    def convert(machine):
        r = machine.regs
        assert r[v.RSI] == 0x12340000 and (r[v.RDX], r[v.RCX]) == (1, 1)
        assert r[v.R9] == machine.memory.read(v.CTX,8) + 0x148
        assert machine.memory.read(r[v.RSP], 8) == machine.memory.read(v.CTX,8)
        machine.memory.write(r[v.RDI], 8, h.converted & v.M64)
        h.log.append(('convert', h.converted))

    m.calls[0x4716be0] = lookup
    m.slots[CONVERT] = convert
    return h


def oracle(h, row, tree=False):
    tag, mode, own, start, child, held, early, amount, lock = row
    h.converted = start + 2 * 20_000_000 + 10_000_000
    c = v.good_case(tag=tag, mode=mode, amount=amount, locked=lock,
                    self_key=v.key_n(50 if own else 2), set_keys=[v.key_n(3)], set_len=1,
                    date_in=(730000, 3700, 5-early), store='tree' if tree else 'deque',
                    fees={v.key_n(1):h.converted+held, v.key_n(3):child})
    result, log = h.run(c)[1]
    return ' '.join(map(str, result)), [e[0] for e in log]


def compare(rows, expected, probe, legacy=False):
    data = ''.join(' '.join(map(str, row))+'\n' for row in rows)
    print('cases', len(rows), 'expected sha256', hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest())
    for release in (False, True):
        dst = Path('work/vault') / ('release' if release else 'debug')
        subprocess.run(['cargo','build','-q','--locked','--offline','--manifest-path','src/vaults/Cargo.toml',
                        '--target-dir','work/vault']+['--release']*release, check=True)
        for old in ([True, False] if legacy else [False]):
            binary = dst/probe.parent.name
            subprocess.run(['rustc','--edition=2021',str(probe),'-L',str(dst/'deps'),'--extern',
                            'vaults='+str(dst/'libvaults.rlib'),'-o',str(binary)]+['--cfg','legacy']*old,check=True)
            actual = subprocess.check_output([binary], input=data, text=True).splitlines()
            bad = [i for i,(x,y) in enumerate(zip(expected,actual,strict=True)) if x!=y]
            print(dst.name, 'supplied' if old else 'ledger', 'differences', len(bad))
            for i in bad[:2]:
                print(rows[i], expected[i], actual[i])
            assert bool(bad) == old


if __name__ == '__main__':
    image = v.load_image()
    print(v.SHA256)
    for start in [v.GATE,CAP,CONVERT]:
        print('FDE', *map(hex,image.exact_fde(start)))
    h = connected(image)
    rows = list(itertools.product([0,1,2,2**32+2],[0,1],[0,1],[-100000000,150000000,950000000],
                                  [-400000000,1000000000],[0,600000000],[0,1],[180000000],[0]))
    expected = []
    seen = set()
    for row in rows:
        out, calls = oracle(h,row)
        assert oracle(h,row,True)[0] == out
        expected.append(out)
        key = (out.split()[:2],calls)
        if str(key) not in seen:
            print(row,out,calls)
            seen.add(str(key))
    compare(rows,expected,here/'probe.rs',True)
    print('callee reached instructions',sum(CAP<=pc<0x44ac60e for pc in h.machine.seen))
    assert h.machine.read_code(0x44ac540,3).hex() == '480f4c'
    wrong = connected(image,{0x44ac542:0x4f})
    changed = sum(oracle(wrong,row)[0]!=out for row,out in zip(rows,expected))
    print('cmovl to cmovg changes',changed)
    assert changed
