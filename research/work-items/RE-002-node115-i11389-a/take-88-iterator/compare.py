"""Follow the row's dying_next call and its two failure paths."""
import csv
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/'take-88-slice/replay.py'))
e = r['e']
index = Path('work/index/node-115-fde.tsv')
assert e['sha'](index.read_bytes()) == 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
with index.open() as f:
    frames = {int(x['start_va'],16):x for x in csv.DictReader(f,delimiter='\t')}


def sites(data):
    assert data[:2] in (b'\xff\xff',b'\xff\x9b')
    pos = 3 if data[1] == 155 else 2
    assert data[pos] == 1 and data[pos+1] < 128
    it = iter(data[pos+2:pos+2+data[pos+1]])
    def number(b):
        return b if b < 128 else b-128 + 128*number(next(it))
    return [(number(b),number(next(it)),number(next(it)),number(next(it))) for b in it]


def unwind(item,va):
    obj,name,pair = item
    sym, = [s.split() for s in r['read'](obj,'-Ws').splitlines() if s.endswith(' '+name)]
    assert sym[3] == 'FUNC' and int(sym[2]) == len(pair[0]) and int(sym[1],16) == 0
    sections = r['read'](obj,'-WS').splitlines()
    text, = [s.split(']')[1].split()[0] for s in sections if s.strip().startswith('['+sym[6].rjust(2)+']')]
    assert ('.text.'+name).startswith(text) and r['section'](obj,text) == pair[0]
    sec, = [s.split(']')[1].split()[0] for s in sections if '] .gcc_except_table.' in s
            and ('.gcc_except_table.'+name).startswith(s.split(']')[1].split()[0])]
    rel = r['read'](obj,'-Wr')
    entries = rel.split("'.rela.eh_frame'")[1].split('\n\n')[0].splitlines()
    j, = [i for i,s in enumerate(entries) if s.endswith(' '+text+' + 0')]
    assert entries[j+1].endswith(' '+sec+' + 0')
    assert all('R_X86_64_PC32' in row for row in entries[j:j+2])
    assert int(entries[j+1].split()[0],16)-int(entries[j].split()[0],16) == 9
    print(*entries[j:j+2],sep='\n')
    assert "'.rela"+sec+"'" not in rel
    raw = r['section'](obj,sec)
    at = int(frames[va]['lsda_va'],16)
    target = r['elf'][at:at+len(raw)]
    print(hex(va),hex(at),len(raw),raw.hex(),target.hex())
    assert raw == target
    code = r['body'](va,len(pair[0]))
    ins = {i.address-va:i for i in e['md'].disasm(code,va)}
    assert sum(i.size for i in ins.values()) == len(code)
    for k,i in ins.items():
        if k >= (858 if va == r['slice_va'] else 908):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    decoded = sites(raw)
    for start,size,pad,action in decoded:
        calls = [hex(i.address) for k,i in ins.items() if start <= k < start+size and i.mnemonic == 'call']
        print(start,size,pad,action,calls)
        assert start in ins and start+size in set(ins)|{len(code)}
        if pad:
            assert pad in ins and len(calls) == 1
    for k in range(len(raw)):
        bad = bytearray(raw)
        bad[k] ^= 1
        assert bad != target
    print('rejected table mutations',len(raw))
    return decoded


def run(tmp):
    root,_,element,iterator,spots = r['compile_probe'](tmp)
    va = r['slice_va']
    code = r['body'](va,934)
    refs = [i.address+i.size+i.disp for i in e['md'].disasm(code,va)
            if i.mnemonic == 'lea' and 'rip' in i.op_str]
    assert refs == [x[2] for x in spots]
    assert [iterator[2][1][j]['symbol'] for j in (4,6)] == [x[0] for x in spots]
    direct = r['body'](r['row'],155)
    call, = [i for i in e['md'].disasm(direct,r['row']) if i.address == 0x2ee7fb6]
    assert call.mnemonic == 'call' and call.operands[0].imm == r['dying']
    print(hex(call.address),call.bytes.hex(),call.op_str)
    bindings = [r['release']]*4
    for (_,kind,_),address,j in zip(spots,refs,(4,6),strict=True):
        bindings.extend([(iterator[2][1][j]['symbol'],kind,address),r['unwrap']])
    out = r['check'](iterator,r['dying'],bindings)
    assert unwind(iterator,r['dying']) == [(0,908,0,0),(908,13,936,0),(921,17,0,0)]
    assert unwind(root,va) == [(0,469,0,0),(469,13,888,0),(482,376,0,0),
                               (858,13,932,0),(873,13,890,0),(901,12,926,1),(913,21,0,0)]
    return out


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    assert run(a) == run(b)
