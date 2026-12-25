"""Bind BookUserState::deserialize to both calls via external row readers."""
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
REL = str(ITEMS/HERE.name)
PREFIX = 'node115-re006-book-wrapper-'
sys.path.insert(0, str(ITEMS/'RE-006-twap-duration-391ac90'))
from writers import Target, SHA, census, instructions, sha, frame
sys.path.insert(0, str(ITEMS/'RE-006-book-user-state-194c500'))
from paths import SPOT, PERP

# Four tuple readers and their in-lane wrapper FDEs.
ROWS = {0x1925700:0x23fade0, 0x191f8e0:0x23faf80,
        0x30cfe00:0x38d03a0, 0x32823e0:0x38d0540}


def objects(run):
    deps = Path('work/i88/convert-'+run)/'target/x86_64-unknown-linux-gnu/release/deps'
    paths = sorted(deps.glob('*.alt_state_decode-*.rcgu.o.rcgu.o'))
    assert len(paths)==16
    result = {}
    for path in paths:
        if b'16alt_state_decode4booksl_1__INtB5_13BookUserState' not in path.read_bytes():
            continue
        obj = census.Obj(path)
        for fn in obj.funcs:
            name,body,fields,_,_ = fn
            if len(body)!=84 or 'BookUserState' not in name or '11deserialize' not in name:
                continue
            assert '11deserialize' in name and 'ReadRefReader' in name
            market, = [x for x in ('SpotMarket','PerpMarket') if x in name]
            assert market not in result
            assert [(i,k,add) for i,k,_,add in fields]==[(19,4,-4),(69,4,-4)]
            names = [s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
                     for _,_,s,_ in fields]
            assert all(market in n and 'UserStateSerde' in n for n in names)
            assert 'any_inner' in names[0] and '4from' in names[1]
            result[market] = (obj,fn,names)
    assert len(result)==2
    return result


def call(t, a, at, op_expected='call'):
    op,d = instructions(t,a)[at]
    assert op==op_expected and d.startswith('0x')
    child = int(d,16)
    assert child in t.frames
    return child


def select(t, row):
    drop = call(t,row,0xa9f)
    assert call(t,row,0xc0b)==drop and len(t.code(drop))==204
    untriggered = call(t,drop,0xb9)
    assert len(t.code(untriggered))==108
    # The reader's U map cleanup and the tuple's state cleanup drop the
    # same untriggered order. No wrapper operand participates in selection.
    reader, = [r for r in SPOT|PERP if call(t,call(t,r,0x3f8),0x1a2)==untriggered]
    assert call(t,drop,0xc)==call(t,reader,0x4ed)
    assert call(t,drop,0x42,'jmp')==call(t,reader,0xc14)
    assert call(t,drop,0x4b)==call(t,reader,0xcdc)
    site = (SPOT|PERP)[reader][-1]
    visitor = site-0x194
    assert len(t.code(visitor))==1434 and call(t,visitor,0x194)==reader
    convert = call(t,visitor,0x1e0)
    assert len(t.code(convert))==317 and call(t,convert,0x12a)==call(t,drop,0xc)
    print('row drop order visitor reader From',*map(hex,(row,drop,untriggered,visitor,reader,convert)))
    return reader, convert


def main():
    t = Target()
    print(SHA)
    runs = [objects(run) for run in sys.argv[1:3]]
    assert len(runs)==2 and sys.argv[1]!=sys.argv[2]
    raw = runs[0]['SpotMarket'][1][1]
    blob = bytearray()
    windows,records = [],[]
    for row, a in ROWS.items():
        assert len(t.code(row))==3667 and call(t,row,0x514)==a
        reader,convert = select(t,row)
        market = 'SpotMarket' if reader in SPOT else 'PerpMarket'
        target = t.code(a)
        assert len(target)==len(raw)==84
        _,model,names = runs[0][market]
        for built in runs:
            obj,fn,symbols = built[market]
            assert fn[1]==raw and fn[0]==model[0] and symbols==names
            frame(t,obj,fn,a)
        out = bytearray(raw)
        fields = []
        for i,d,s in zip((19,69),(reader,convert),names,strict=True):
            fields.append(dict(offset=i,type=4,addend=-4,symbol=s,destination=d))
            struct.pack_into('<i',out,i,d-a-i-4)
        assert out==target and instructions(t,a)[27]==('jno',hex(a+62))
        for i in (0,19,69,83):
            bad = out.copy()
            bad[i]^=1
            assert bad!=target
        for wrong in (out[:-1],out+b'\0'):
            try:
                census.byte_progress.compare(wrong,target,[])
            except ValueError as e:
                assert 'extent' in str(e)
            else:
                raise AssertionError('bad extent')
        assert all(out!=t.code(other) for other in ROWS.values() if other!=a)
        before = census.byte_progress.compare(raw,target,fields)
        assert before['relocation_qualified']
        print(hex(a),hex(a+84),market,before['raw_equal_bytes'],84)
        records.append(dict(start=a,end=a+84,source_offset=len(blob),source_body_sha256=sha(out),
                            symbol=model[0],fields=fields,raw=before['raw_equal_bytes'],placed=84))
        windows.append(dict(id=PREFIX+f'{a:x}',component='orderbook',target='node115',start=a,end=a+84,
                            label=f'BookUserState<{market}> RMP deserialize ({a:#x})',target_body_sha256=sha(target),
                            source_kind='first-party clean-room rebuild',
                            boundary_basis='Full #115 FDE, ThinLTO STT_FUNC and CFI, row and visitor call pairs',
                            evidence=REL+'/README.md',relocations=None,
                            source=dict(path=REL+'/bodies.bin',encoding='binary',offset=len(blob),body_sha256=sha(out))))
        blob.extend(out)
    print('raw',sum(r['raw'] for r in records),'placed',len(blob),'rejected 16 flips, 8 lengths, 12 swaps')
    dump = lambda doc:(json.dumps(doc,indent=1)+'\n').encode()
    for file,data in [('raw.bin',raw),('bodies.bin',blob),('records.json',dump(dict(target_sha256=SHA,records=records))),
                      ('windows.json',dump(dict(target=dict(sha256=SHA),windows=windows)))]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes()==data
    if '--register' in sys.argv:
        register = runpy.run_path(str(ITEMS/'RE-006-node115-orderbook-hyperliquidity-points/register.py'))['main']
        register.__globals__.update(PACKET=REL,PREFIX=PREFIX)
        register()


if __name__=='__main__':
    main()
