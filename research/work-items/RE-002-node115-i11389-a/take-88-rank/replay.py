"""RE-002 #11389. Connect row ownership and ordering in one Rust probe."""
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).resolve().parent
e = runpy.run_path(str(here.parent/'descending-pivot-88/link.py'))
take = (here.parent/'take-88-guards/take.rs').read_text(encoding="utf-8")
owners = (here.parent/'take-88-slice/owners.rs').read_text(encoding="utf-8")
rank = (here/'rank.rs').read_text(encoding="utf-8")
source = take.split('type Row =')[0] + 'type Prefix =' + take.split('type Prefix =')[1] + owners + rank
small, pivot = 0x2eda1b0, e['pivot']


def build(tmp, units, src=source):
    Path(tmp,'k.rs').write_text(src, encoding="utf-8")
    cmd = f'rustc +1.95.0 -O -Coverflow-checks=yes -Ccodegen-units={units} --crate-type=lib --emit=obj k.rs'
    print(cmd,e['sha'](src.encode()))
    subprocess.run(cmd.split(),cwd=tmp,check=True)
    return list(e['build'](Path(tmp),''))


def get(items,part):
    item, = [x for x in items if part in x[1]]
    f,s,(b,r) = item
    print(f.name,e['sha'](f.read_bytes()),s,len(b),e['sha'](b))
    return item


def main():
    body = e['helpers']['inputs']()
    va = 0x2f10640
    ins = {i.address:i for i in e['md'].disasm(body(va,1127),va)}
    for a,i in ins.items():
        if 0x2f10930<=a<0x2f1094e or 0x2f10a28<=a<0x2f10a48:
            print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str)
    assert [ins[a].op_str for a in (0x2f10944,0x2f10a28,0x2f10a33,0x2f10a3e)] == [
        'r14, 2','r14, 0x15','edx, 1',hex(small)]
    for units in (8,16):
        with tempfile.TemporaryDirectory() as tmp:
            items = build(tmp,units)
            _,_,(code,rel) = get(items,'select')
            print(code.hex(),rel)
            _,name,pair = get(items,'insertion_sort_shift_left')
            assert rel[1]['symbol']==name and rel[1]['kind']==4
            assert 'from_iter_in_place' in rel[0]['symbol'] and 'driftsort_main' in rel[2]['symbol']
            assert not pair[1]
            e['measure'](body,small,pair,pair[0])
            _,s,p = get(items,'median3_rec')
            placed = e['place'](pivot,p,[(s,4,pivot)]*3)
            e['measure'](body,pivot,p,placed)
    for i in e['md'].disasm(pair[0],small):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    with tempfile.TemporaryDirectory() as tmp:
        alt = source.replace('std::cmp::Reverse(Rank(x.2))','Rank(x.2)')
        assert alt != source
        wrong = get(build(tmp,8,alt),'insertion_sort_shift_left')[2][0]
        print('ascending',len(wrong),[i for i,(a,b) in enumerate(zip(wrong,pair[0])) if a!=b])
        assert wrong != pair[0]
        tests = 'use std::collections::{BTreeMap,VecDeque};\n'+owners.split('#[no_mangle]')[0]+rank
        Path(tmp,'tests.rs').write_text(tests, encoding="utf-8")
        cmd = 'rustc +1.95.0 -O -Coverflow-checks=yes --test tests.rs'
        print(cmd,e['sha'](tests.encode()))
        subprocess.run(cmd.split(),cwd=tmp,check=True)
        out = subprocess.check_output(['./tests'],cwd=tmp,text=True)
        assert 'test prefixes ... ok' in out
        print('test prefixes ... ok',sum(n+2 for n in range(65)),'prefixes')


if __name__ == '__main__':
    main()
