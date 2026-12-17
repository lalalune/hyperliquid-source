"""Compare gate results and equity read order to the decoded #115 body."""
import hashlib
from itertools import product
from pathlib import Path
import subprocess
import sys
import vault_withdraw_gate_115 as v

here = Path(__file__).resolve().parent


def compare(rows, probe=here/'probe.rs'):
    image = v.load_image()
    assert image.exact_fde(v.GATE) == (v.GATE, 0x44abfaf)
    print('ELF', v.SHA256, 'FDE', *map(hex, image.exact_fde(v.GATE)))
    h = v.Harness(image)
    expected = []
    seen = set()
    for row in rows:
        tag, early, lock, mode, frac, own, amount, equity, tree = row
        c = v.good_case(tag=tag, set_keys=[v.key_n(3)], set_len=1, mode=mode,
                        locked=lock, amount=amount, avail={v.key_n(50):amount},
                        store='tree' if tree else 'deque', date_in=(730000,3700,5-early),
                        fees={v.key_n(1):equity,v.key_n(3):10**9})
        if own:
            c.self_key = c.search
        c.entries = [(k, v.make_record(frac,(730000,100,5),bytes(28))) for k,_ in c.entries]
        result, log = h.run(c)[1]
        keys = [{v.key_n(i).hex():i for i in (1,3)}[e[1]] for e in log if e[0]=='fee']
        expected.append(str(keys)+' '+' '.join(map(str,result)))
        trace = tuple(e[0] for e in log)
        group = trace, result[:2]
        if group not in seen:
            print(row, expected[-1], trace)
            seen.add(group)
    print('vectors', len(rows), 'expected SHA256', hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest())
    data = ''.join(' '.join(map(str,row))+'\n' for row in rows)
    for profile in ('debug','release'):
        dst = Path('work/vault')/profile
        subprocess.run(['cargo','build','-q','--offline','--locked','--manifest-path','src/vaults/Cargo.toml',
                        '--target-dir','work/vault']+(['--release'] if profile=='release' else []),check=True)
        binary = dst/probe.parent.name
        subprocess.run(['rustc','--edition=2021',str(probe),'-L',str(dst/'deps'),'--extern',
                        'vaults='+str(dst/'libvaults.rlib'),'-o',str(binary)],check=True)
        actual = subprocess.check_output([binary],input=data,text=True).splitlines()
        bad = [i for i,(a,b) in enumerate(zip(actual,expected,strict=True)) if a!=b]
        print(profile, 'mismatches', len(bad))
        for i in bad[:2]:
            print(rows[i], 'target', expected[i], 'rust', actual[i])
        if len(sys.argv)>1:
            assert len(bad)==int(sys.argv[1])
        else:
            assert not bad
    return expected


if __name__ == '__main__':
    tags = [0,1,2,257,258,2**32+1,2**32+2,0xffffffff00000001]
    rows = list(product(tags,[0,1],[0,200000000],[0,1],[v.bits64(.5)],[0],[200000000],[10**9],[0,1]))
    outputs = dict(zip(rows,compare(rows)))
    for name, mask in [('byte',255),('dword',2**32-1)]:
        count = sum(outputs[(r[0]&mask,*r[1:])]!=out for r,out in outputs.items())
        print(name,'everywhere changes',count)
        assert count
