"""RE-012 #3911. Follow the two error projections through all trait slots."""
from pathlib import Path
from struct import pack, unpack
import runpy

g = runpy.run_path(str(Path(__file__).resolve().parents[1]/'rpc-error-dispatch/check.py'))
node = g['node']
# ELF VAs by slot, including the preceding Display supertrait.
borrowed = [0,0,0,0x4753c10, 0,0,0,0x4775890,0x4753c10,0x6496718,
            0x47752f0,0x4775330,0x47752d0,0x47752f0,0x4775300]
boxed = [0x47752b0,0,0,0x477ab90, 0x47752b0,0,0,0x477ab70,0x477ab90,0x64968f8,
         0x477ab80,0x4775350,0x47752e0,0x477a8e0,0x4775310]


def tables(src, starts):
    seen = {}
    targets = {}
    before = after = data = reloc = jumps = prior = 0
    names = {s['st_value']:s.name for s in src.section('.symtab').iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC'}
    for index,offset,slots,size in [(1,7,borrowed,24),(2,6,boxed,80)]:
        base = src.dest(starts[index]+offset)-32
        target = node.dest(g['addresses'][index]+offset)-32
        assert target == slots[9]
        original = src.read(base,120,'.data.rel.ro')
        actual = node.read(target,120,'.data.rel.ro')
        assert original == actual and original[:32] == original[32:56]+original[24:32]
        assert unpack('<QQ',original[8:24]) == (size,8)
        print('tables',hex(base),hex(target),original.hex())
        data += len(original)
        for i,b in enumerate(slots):
            x,y = base+i*8,target+i*8
            if not b:
                assert x not in src.rel and y not in node.rel
                continue
            a = src.rel[x][0]
            _,va,raw = node.rel[y]
            prior += sum(u == v for u,v in zip(src.rel[x][2],raw))
            assert raw == pack('<QQq',y,8,b)
            assert raw != pack('<QQq',y,8,b+1)
            print('slot',i,hex(x),hex(a),hex(va),raw.hex(),names.get(a,'Display table'))
            reloc += 24
            if i == 9:
                assert a == base
                continue
            assert seen.setdefault(a,b) == b
            fixes = {r-a:node.dest(b+r-a) for r in src.fields if a <= r < a+len(src.body(a))}
            if i == 11:
                sid = src.read(src.dest(a+6),16,'.rodata')
                tid = node.read(fixes[6],16,'.rodata')
                print('type_id',sid.hex(),tid.hex())
                assert sid != tid
                if size == 24:
                    assert fixes[6] == g['fields'][3][8]
                    assert src.dest(a+6) == src.dest(starts[3]+8)
            if i == 12:
                msg = src.read(src.dest(a+3),40,'.rodata')
                assert msg == node.read(fixes[3],40,'.rodata')
                print('description',hex(fixes[3]),msg.hex())
            if b in targets:
                assert src.body(targets[b]) == src.body(a)
                continue
            targets[b] = a
            eq,n = g['compare'](src,a,b,fixes)
            before += eq
            after += n
            if b in [0x4753c10,0x4775890]:
                p = src.dest(a+6)
                q = fixes[6]
                offsets = [p+d-a for d in unpack('<5i',src.read(p,20,'.rodata'))]
                assert len(set(offsets)) == 5 and all(0 <= d < n for d in offsets)
                rebuilt = pack('<5i',*(b+d-q for d in offsets))
                assert rebuilt == node.read(q,20,'.rodata')
                assert rebuilt[4:]+rebuilt[:4] != node.read(q,20,'.rodata')
                print('jump',hex(p),hex(q),offsets,rebuilt.hex())
                jumps += 20
    print("RELA raw equality before placement",prior)
    print('unique FDEs, raw, placed, tables, RELA, jumps',
          len(targets),before,after,data,reloc,jumps)
    assert (data,reloc,jumps) == (240,480,40)
    return targets


assert tables(g['first'],g['starts']) == tables(g['second'],g['other'])
