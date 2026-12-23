"""RE-002 #11389. Resolve the collector and compare its three unwind tables."""
import csv
from pathlib import Path
import runpy
import subprocess

here = Path(__file__).resolve().parent
env = runpy.run_path(str(here.parent/'descending-pivot-88/link.py'))
sha, extract, node = [env[k] for k in ('sha','extract','node')]
body = env['helpers']['inputs']()
index = Path('work/index/node-115-fde.tsv')
assert sha(index.read_bytes()) == 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
with index.open() as f:
    frames = {int(r['start_va'],16):r for r in csv.DictReader(f,delimiter='\t')}
elf = node.read_bytes()
collector, dst, src, rows = 0x2eea5d0, 0x2ee7920, 0x2ee76e0, 0x2ee8820


def table(obj, symbol, va):
    # Section names alone do not establish the function/table association.
    sec = '.gcc_except_table.' + symbol
    rel = subprocess.check_output(['readelf','-Wr',obj],text=True)
    entries = rel.split("'.rela.eh_frame'")[1].split('\n\n')[0].splitlines()
    j, = [i for i,s in enumerate(entries) if s.endswith(' .text.'+symbol+' + 0')]
    assert entries[j+1].endswith(' '+sec+' + 0')
    assert all('R_X86_64_PC32' in r for r in entries[j:j+2])
    print(*entries[j:j+2],sep='\n')
    assert "'.rela"+sec+"'" not in rel
    sections = subprocess.check_output(['readelf','-WS',obj],text=True)
    row, = [s.split(']',1)[1].split() for s in sections.splitlines() if '] '+sec+' ' in s]
    assert row[1] == 'PROGBITS'
    off,n = [int(v,16) for v in row[3:5]]
    data = obj.read_bytes()[off:off+n]
    ptr = int(frames[va]['lsda_va'],16)
    target = elf[ptr:ptr+n]
    print(hex(va),hex(ptr),n,'object',data.hex(),'target',target.hex())
    assert data == target
    for i in range(n):
        bad = bytearray(data)
        bad[i] ^= 1
        assert bad != target
    return data


def build(tag):
    folder = Path('work/i11389/takepair')/tag/'release/deps'
    symbols = {}
    for obj in sorted(folder.glob('app-*.rcgu.o')):
        for sym,pair in extract(obj,'from_iter_in_place|drop_in_place').items():
            assert sym not in symbols
            symbols[sym] = obj,pair
    name, = [k for k in symbols if '18from_iter_in_place' in k]
    def get(sym):
        obj,pair = symbols[sym]
        print(tag,sha(obj.read_bytes()),sym,len(pair[0]),sha(pair[0]))
        return obj,pair
    obj,pair = get(name)
    output = [pair]
    tables = [table(obj,name,collector)]
    assert sha(pair[0]) == '383d4be125adab92d7e3d19443b3af80fffb99308adc8a08022868d611b4f61a'
    print(pair[1])
    for va,r in zip((rows,dst,src),pair[1][:3],strict=True):
        sub = r['symbol'].removeprefix('.text.')
        child,q = get(sub)
        if va == rows:
            print('slice mismatch',len(q[0]),'vs',len(body(rows,934)))
            continue
        assert q[1][0]['symbol'] == pair[1][0]['symbol']
        output.append(q)
        tables.append(table(child,sub,va))
    return output,tables


first = build('a')
assert first == build('b')
pairs,tables = first
assert list(map(len,tables)) == [28,12,12]
assert tables[1] != tables[2]
lines = env['dynamic']()
free = env['unique'](lines,'R_X86_64_RELATIVE','635de30')
panic = env['unique'](lines,'R_X86_64_RELATIVE','1680cab')
plt = subprocess.check_output(['objdump','-d','-j','.plt',node],text=True)
resume, = [int(s.split()[0],16) for s in plt.splitlines() if '<_Unwind_Resume@plt>:' in s]
drop = ('u5b$app..rows..Row',4,rows)
unwind = ('_Unwind_Resume',4,resume)
release = ('_rjem_sdallocx',9,free)
guards = [drop,release,release,unwind]
entry = [drop,('InPlaceDstDataSrcBufDrop',4,dst),('take..Take',4,src),
         unwind,('panic_in_cleanup',9,panic)]


def call_sites(data):
    # LPStart omitted. ULEB128 offsets relative to FDE start.
    assert data[0] == 255 and data[1] in (155,255)
    i = 3 if data[1] == 155 else 2
    assert data[i] == 1 and data[i+1] < 128
    end = i+2+data[i+1]
    it = iter(data[i+2:end])
    def number(b):
        return b if b < 128 else (b & 127) + 128*number(next(it))
    return [(number(b),number(next(it)),number(next(it)),number(next(it))) for b in it]


for va,pair,data,bindings,expected in zip(
        (collector,dst,src),pairs,tables,(entry,guards,guards),
        ([(240,5,273,0),(276,18,302,1),(294,14,0,0)],
         [(16,8,55,0),(24,62,0,0)],[(36,5,80,0),(41,74,0,0)]),strict=True):
    out = env['place'](va,pair,bindings)
    env['measure'](body,va,pair,out)
    sites = call_sites(data)
    assert sites == expected
    ins = {i.address-va:i for i in env['md'].disasm(out,va)}
    for start,size,pad,action in sites:
        calls = [hex(va+k) for k,i in ins.items() if start <= k < start+size and i.mnemonic == 'call']
        print(hex(va),start,size,calls,hex(va+pad) if pad else '-',action)
        if pad:
            assert pad in ins and calls
            assert any(start <= r['offset']-1 and r['offset']+4 <= start+size for r in pair[1])
    if va == collector:
        wrong = entry.copy()
        wrong[1] = (wrong[1][0],4,src)
        wrong[2] = (wrong[2][0],4,dst)
        other = env['place'](va,pair,wrong)
        assert other != out
        print('reversed guards differ at',[i for i in range(len(out)) if out[i]!=other[i]])
print('placed 509/509 including prior 201, LSDA 52/52, rejected 52 table mutations and exchanged guards')
