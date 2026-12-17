"""Static reconstruction of both Locus next-key call sites."""
import hashlib
import importlib.util
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("finish",root/"locus-finish/compare.py")
finish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(finish)
from replay import body, position, frames


def scan(caller, site, back, end):
    ops = finish.caller(caller)
    finish.dump(ops,site-181,site-171)
    assert ops[site-181].disp == ops[site-5].disp == 64
    assert ops[site-176].disp == 72 and finish.imm(ops,site-176) == 1
    finish.dump(ops, back-4, back+5)
    finish.dump(ops, site-8, site+70)
    assert finish.imm(ops, back) == site-8
    assert ops[site+5].disp == 0x338 and ops[site+19].disp == 0x339
    fail = finish.imm(ops, site+13)
    store = finish.imm(ops, fail+8)
    finish.dump(ops, fail, fail+13)
    finish.dump(ops, store, store+20)
    assert ops[fail].disp == 0x340 and finish.imm(ops,store+8) == 2
    assert ops[store+8].disp == ops[end-22].disp
    start = finish.imm(ops,site)
    code = body(start)
    assert frames[start]["end"] == start+355
    def arg(off):
        return finish.imm(code,start+off)
    assert code[start+0x8f].disp == code[start+0x95].disp == 8
    assert arg(0x95) == 0 and arg(0x86) == 0 and arg(0x10b) == 1
    assert arg(0x99) == arg(0x105) and arg(0x80) == arg(0x11c)
    mask = arg(0x22)
    body(arg(0x6a))
    close = finish.scan(finish.imm(ops,end),False)
    def step(data,at,first):
        for phase in range(2):
            while at < len(data) and mask >> data[at] & 1:
                at += 1
            token = data[at] if at < len(data) else None
            if phase:
                kind = arg(0xf7) if token is None else 1 if token == arg(0x105) else (
                    arg(0x122) if token == arg(0x11c) else arg(0x143))
            elif token is None:
                kind = arg(0x56)
            elif token == arg(0x80):
                kind = 0
            elif first:
                first = arg(0x95)
                kind = 1 if token == arg(0x99) else arg(0x9f)
            elif token == arg(0xaa):
                at += 1
                continue
            else:
                kind = arg(0x135)
            if kind < 2:
                return at,first,2,kind,0,0
            line,col = position(data[:at+1])
            return close(data,at)[0],first,3,kind,line,col
    return step


if __name__ == "__main__":
    rows = bytearray()
    count = 0
    for args in [(0x1f7e100,0x1f7e2c8,0x1f7ef86,0x1f7fda9),
                 (0x4112920,0x4112ae8,0x4113783,0x4114529)]:
        step = scan(*args)
        for first,prefix in enumerate([b'{"chn":"Local"',b'{']):
            for lead in [b'',b' \n\t\r',b',',b' \n,\t\r ']:
                for token in [b'']+[bytes([n]) for n in range(256)]:
                    data = prefix+lead+token
                    rows.extend([len(data),len(prefix),first,*step(data,len(prefix),first)])
                    rows.extend(data)
                    count += 1
    subprocess.run(["work/map-next"],input=rows,check=True)
    print("matched",count,hashlib.sha256(rows).hexdigest())
    for offset in range(3,9):
        bad = rows.copy()
        bad[offset] ^= 1
        assert subprocess.run(["work/map-next"],input=bad,stderr=subprocess.PIPE).returncode == 101
        print("rejected",offset)
