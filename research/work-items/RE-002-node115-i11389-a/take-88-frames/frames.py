"""Compare compiler FDEs from both existing probes and rebuild header pairs."""
from pathlib import Path
import runpy
import struct
import tempfile

here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/'take-88-slice/replay.py'))
c = runpy.run_path(str(here.parent/'take-88-collector/place.py'))
elf = r['elf']
header = 0xb9ea40
assert elf[header:header+4] == bytes.fromhex('011b033b')
assert struct.unpack_from('<iI',elf,header+4) == (0xca6ed8-header-4,135313)


def word(data,off):
    return struct.unpack_from('<I',data,off)[0]


def compare(at,raw,changes):
    out = bytearray(raw)
    for off,value in changes:
        struct.pack_into('<i',out,off,value)
    target = elf[at:at+len(raw)]
    print(hex(at),len(raw),'raw',raw.hex(),'placed',out.hex(),'target',target.hex())
    assert out == target
    for off,_ in changes:
        assert out[off:off+4] != raw[off:off+4]
    for i in range(len(out)):
        out[i] ^= 1
        assert out != target
        out[i] ^= 1
    print('omissions',len(changes),'mutations',len(out))
    return bytes(out)


def check(item,va):
    obj,name,pair = item
    f = c['frames'][va]
    print(hex(va),name,r['sha'](obj.read_bytes()),r['sha'](pair[0]))
    assert int(f['size']) == len(pair[0])
    fv,cv = [int(f[k],16) for k in ('fde_va','cie_va')]
    rec, = [s.split(']')[1].split() for s in r['read'](obj,'-WS').splitlines() if '] .eh_frame ' in s]
    assert rec[1] in ('X86_64_UNWIND','PROGBITS')
    start,size = [int(x,16) for x in rec[3:5]]
    data = obj.read_bytes()[start:start+size]
    rows = r['read'](obj,'-Wr').split("'.rela.eh_frame'")[1].split('\n\n')[0].splitlines()[2:]
    rel = {int(s.split()[0],16):s.split()[2:] for s in rows}
    sym, = [s.split() for s in r['read'](obj,'-Ws').splitlines() if s.endswith(' '+name)]
    section, = [s.split("]")[1].split() for s in r["read"](obj,"-WS").splitlines()
                if s.strip().startswith("["+sym[6].rjust(2)+"]")]
    off,n = [int(x,16) for x in section[3:5]]
    assert obj.read_bytes()[off:off+n] == pair[0]
    idx, = [int(s.split()[0][:-1]) for s in r["read"](obj,"-Ws").splitlines()
            if " SECTION " in s and s.split()[6] == sym[6]]
    pos, = [int(s.split()[0],16)-8 for s in rows if int(s.split()[1],16)>>32 == idx]
    end = pos+4+word(data,pos)
    cie = pos+4-word(data,pos+4)
    assert word(data,cie+4) == 0 and word(data,pos+12) == len(pair[0])
    assert {i-pos for i in rel if pos <= i < end} == ({8,17} if f['lsda_va'] else {8})
    common = data[cie:cie+4+word(data,cie)]
    changes = []
    if f['lsda_va']:
        assert rel[cie+19][2:] == ['DW.ref.rust_eh_personality','+','0']
        assert rel[cie+19][0] == 'R_X86_64_PC32'
        assert any(int(x.split()[0],16) == 0x64efa28 and x.split()[-1] == '5cad7b0'
                   for x in r['lines'] if 'R_X86_64_RELATIVE' in x)
        changes = [(19,0x64efa28-cv-19)]
    compare(cv,common,changes)
    fields = [(4,fv+4-cv),(8,va-fv-8)]
    assert data[pos+16] == (4 if f['lsda_va'] else 0)
    if f['lsda_va']:
        lsda = int(f['lsda_va'],16)
        sec = rel[pos+17][2]
        assert sec.startswith('.gcc_except_table.') and ('.gcc_except_table.'+name).startswith(sec)
        table = r['section'](obj,sec)
        assert table == elf[lsda:lsda+len(table)]
        fields.append((17,lsda-fv-17))
    for off,_ in fields[1:]:
        x = rel[pos+off]
        print(off,x)
        assert x[0] == 'R_X86_64_PC32' and x[-2:] == ['+','0'] and not word(data,pos+off)
    raw = data[pos:end]
    print('extent',len(raw),word(elf,fv)+4)
    # Some final object records have extra DW_CFA_nop alignment.
    if end == len(data) and raw.endswith(bytes(4)):
        print('terminal alignment control',raw.hex())
        assert raw[-7:-4] == bytes.fromhex('410e40')
        raw = raw[:-4]
        fields.append((0,len(raw)-4))
    assert len(raw) == word(elf,fv)+4
    frame = compare(fv,raw,fields)
    slot = header+12+8*int(f['unwind_index'])
    return frame,compare(slot,bytes(8),[(0,va-header),(4,fv-header)])


def run(tag,tmp):
    objects = {}
    for obj in sorted(Path('work/i11389/takepair',tag,'release/deps').glob('app-*.rcgu.o')):
        for name,pair in c['extract'](obj,'from_iter_in_place|drop_in_place').items():
            assert name not in objects
            objects[name] = obj,name,pair
    root, = [v for k,v in objects.items() if '18from_iter_in_place' in k]
    group = [root]+[objects[x['symbol'].removeprefix('.text.')] for x in root[2][1][1:3]]
    assert [x[2] for x in group] == c['pairs']
    a,b,d,e,_ = r['compile_probe'](tmp)
    return [check(item,va) for item,va in zip(group+[a,b,d,e],
            [c['collector'],c['dst'],c['src'],r['slice_va'],r['nav'],r['row'],r['dying']],strict=True)]


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    results = run('a',a)
    assert results == run('b',b)
    print('FDE and header bytes',*[sum(map(len,x)) for x in zip(*results)])
