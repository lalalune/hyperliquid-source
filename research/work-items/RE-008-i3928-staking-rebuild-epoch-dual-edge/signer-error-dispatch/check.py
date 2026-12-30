"""MIT. Read only the captured ELF and compiler-produced archive members."""
import io, json, re, runpy, struct, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile

base = Path('research/work-items')
dual = base / 'RE-008-i3928-staking-rebuild-epoch-dual-edge'
glue = base / 'RE-005-node115-error-drop-glue'
old = runpy.run_path(str(dual/'replay.py'))
sha = old['sha']
ranges = old['RANGES']
ranges['drop'] = (0x36dae30,842)
node = old['Image'](Path('artifacts/node/115/hl-node'))
print('RE-008 #3928 Linux x86-64 #115', old['DIGEST'])
print(node.fdes())
archive = Path('work/i3928/direct160.a')
defs = {}
for item in subprocess.check_output(['ar','t',archive],text=True).splitlines():
    if '.node115_error_drop.' not in item:
        continue
    elf = ELFFile(io.BytesIO(subprocess.check_output(['ar','p',archive,item])))
    for sym in elf.get_section_by_name('.symtab').iter_symbols():
        if sym['st_size'] and sym['st_info']['type']=='STT_FUNC':
            defs.setdefault(sym.name,[]).append((elf,sym))

def body(name):
    (elf,sym), = defs[name]
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_value']==0 and sym['st_size']==sec['sh_size']
    return sec.data(), relocs(elf,sec.name), elf, sec.name

def relocs(elf,section):
    rs = elf.get_section_by_name('.rela'+section)
    if rs is None:
        return []
    out = []
    for r in rs.iter_relocations():
        s = elf.get_section(rs['sh_link']).get_symbol(r['r_info_sym'])
        name = s.name or elf.get_section(s['st_shndx']).name.removeprefix('.text.')
        out.append((r['r_offset'],r['r_info_type'],r['r_addend'],name))
    return sorted(out)

caller = body('is_active_validator')
names = ['is_active_validator']+[r[3] for r in caller[1]]
for label,name in zip(ranges,names,strict=True):
    start,n = ranges[label]
    code,rs,elf,sec = body(name)
    target = node.read(start,n)
    if label=="drop":
        assert elf is caller[2] and sec==".text."+name
    if label in ("search","iterator"):
        assert defs[name][0][1]["st_info"]["bind"]=="STB_GLOBAL"
    skip = {i for p,*_ in rs for i in range(p,p+4)}
    def matches(candidate):
        return len(candidate)==n and all(candidate[i]==target[i] for i in range(n) if i not in skip)
    assert matches(code)
    for i in set(range(n))-skip:
        bad = bytearray(code)
        bad[i] ^= 1
        assert not matches(bad)
    print(label,hex(start),n,'raw',sum(a==b for a,b in zip(code,target)),
          'outside RELA and bit flips rejected',n-len(skip))
    print('source',sha(code),code.hex())
    print('target',sha(target),target.hex())
    print('RELA',rs)
    if label=='search':
        assert not rs
        continue
    if label=='caller':
        plan = [(190,4,0x4551810,'binary_search_by17'),(580,4,0x37c5530,'Iterator$GT$4next17'),
                (679,4,0x36dae30,'drop_in_place$LT$node115_error_drop..Error$GT$')]
    if label=='iterator':
        plan = [(526,2,0x646ebd8,'anon.'),(532,9,0x64df830,'unwrap_failed'),
                (541,2,0x646aa60,'anon.'),(547,9,0x64df830,'unwrap_failed')]
        assert node.relative(0x64df830)==0x1680c10
    if label=='drop':
        record = json.loads((glue/'records.json').read_text(encoding="utf-8"))['records'][0]
        assert record['start']==start and record['target_body_sha256']==sha(target)
        plan = [(d['offset'],r['type'],int(d['target'],16),d['symbol'].removeprefix('GOT slot for '))
                for d,r in zip(record['destinations'],record['relocations'],strict=True)]
        cells = relocs(elf,'.rodata.'+name)
        assert len(cells)==225 and [c[0] for c in cells]==list(range(0,900,4))
        seen = set()
    for (at,kind,add,symbol),(offset,typ,dest,part) in zip(rs,plan,strict=True):
        assert (at,kind)==(offset,typ)
        def reaches(data):
            return start+at+4+struct.unpack_from('<i',data,at)[0]==dest
        bad = bytearray(target)
        bad[at] ^= 1
        assert reaches(target) and not reaches(bad)
        print('field',at,hex(dest),part)
        if label=='caller':
            assert target[at-1]==0xe8
        if not part.startswith('jump table'):
            assert part in symbol and add==-4
            continue
        assert symbol=='.rodata.'+name
        count = int(part.split()[2][1:])
        offsets = []
        for i in range(count):
            p,k,a,s = cells[(add+4)//4+i]
            assert p==add+4+i*4 and k==2 and s==name and p not in seen
            seen.add(p)
            delta = struct.unpack('<i',node.read(dest+4*i,4))[0]
            block = a-4*i
            assert 0<=block<n and dest+delta==start+block and dest+(delta^1)!=start+block
            offsets.append(block)
        print('block offsets',offsets)
        if dest==0x79b9c0:
            assert offsets[155-61]==0x36dafea-start
    if label=='drop':
        assert len(seen)==225
for va,size in [(0x36c855e,20),(0x36c86cd,16),(0x36dae30,45),(0x79bb38,4),(0x36dafea,6)]:
    print(hex(va),node.read(va,size).hex())
print('PASS four FDEs, 23 fields, 225 table cells')
