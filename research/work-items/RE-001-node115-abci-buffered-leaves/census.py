"""ABCI buffered leaf comparisons. Run at repository root."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REL = 'research/work-items/' + HERE.name + '/'
WINDOW_PREFIX = 'node115-abci-buffered-leaf-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '98827506961288d8db81c904c03a5038cb9adc07'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    evidence = REL + 'census.json'
    body = REL + 'bodies.bin'
    windows = []
    for i, r in enumerate(records):
        start = r['start']
        if start != 0x4305850:
            continue  # Existing upstream comparisons or the shared selector.
        w = dict(id=WINDOW_PREFIX + f'{start:x}', component='abci', target='node115',
                 label=f"ABCI buffered state hash leaf {r['symbol']} ({start:#x})",
                 start=start, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='first-party clean-room rebuild',
                 boundary_basis='Complete #115 .text FDE and rustc 1.95.0 symbol, ABCI caller or descriptor +24',
                 evidence=evidence, source=dict(path=body, encoding='binary', offset=r['source_offset'],
                 length=r['end']-start, body_sha256=r['source_body_sha256']))
        if r['relocations']:
            w['relocations'] = dict(path=evidence, pointer=['records', i, 'relocations'])
        windows.append(w)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, body: bodies_sha})


def register():
    # Use the normal overlap checker with all shards and inline rows. Split
    # only the receiving component in a scratch registry to avoid moving rows.
    import shutil
    import register_census_delta as delta
    from shard_byte_windows import shard_registry
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve()
        index = Path('research/byte-windows.json')
        shard = Path('research/byte-windows/fp-abci.json')
        (root / shard.parent).mkdir(parents=True)
        for f in [index, *map(Path, json.loads(index.read_bytes())['shards'])]:
            shutil.copyfile(f, root / f)
        packet = root / REL
        packet.mkdir(parents=True)
        for f in ['census.py', 'census.json', 'bodies.bin']:
            shutil.copyfile(HERE / f, packet / f)
        delta.ROOT = root
        delta.register(packet)
        data = json.loads((root / index).read_bytes())
        added = [w for w in data['windows'] if w['id'].startswith(WINDOW_PREFIX)]
        if not (len(added) == 1 and shard.as_posix() in data['shards']):
            raise AssertionError()
        data['windows'] = [w for w in data['windows'] if w not in added]
        view = root / 'view'
        (view / index.parent).mkdir(parents=True)
        old = json.loads((root / shard).read_bytes())['windows']
        (view / index).write_text(json.dumps(dict(schema_version=1, windows=added)))
        if not (shard_registry(view)['shards'] == [shard.as_posix()]):
            raise AssertionError()
        generated = json.loads((view / shard).read_bytes())
        generated['windows'] = old + generated['windows']
        shard.write_text(json.dumps(generated, separators=(',', ':'))+'\n')
        upstream = json.loads(index.read_bytes())
        upstream['evidence_sha256'].update(data['evidence_sha256'])
        if not (upstream == data):
            raise AssertionError()
        pretty = index.read_bytes().startswith(b'{\n')
        index.write_text(json.dumps(upstream, indent=2 if pretty else None,
                                    separators=None if pretty else (',', ':'))+'\n')


ITEMS = Path('research/work-items')
sys.path[:0] = ['tools', str(ITEMS/'RE-001-node115-fde-component-ownership')]
LIBS = {
    'blake3': 'RE-010-node115-l1-shared-hash-byte-matches/harness',
    'chrono': 'RE-002-node115-iso-calendar-date/reference',
}
# These are slots or direct destinations observed in #115. They never enter
# the source or linker. The symbol and relocation type select the expectation.
OPERANDS = {
    'write_all_cold': (9, 0x64df4a8),
    'Display': (9, 0x64df4b0),
    '__eprint': (9, 0x64df4b8),
    'panic_in_cleanup': (9, 0x64df4c0),
    'drop_in_place': (4, 0x141ab00),
    '_Unwind_Resume': (4, 0x63f0a50),
    'memcpy': (9, 0x64df508),
    'initialize': (4, 0x43ccd70),
    'resolve': (4, 0x3ef3bd0),
    'format': (2, 0x44a79d),
}
SLOTS = {0x64df4a8:0x141adb0, 0x64df4b0:0x5ca84b0, 0x64df4b8:0x5c9b900,
         0x64df4c0:0x1680cab, 0x64df510:0x160b3a0}
CACHE = Path('work/eight-refs.jsonl')


def build(tmp):
    import os
    flags = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '--emit=obj',
             '-Copt-level=3', '-Coverflow-checks=yes']
    for lib, path in LIBS.items():
        directory = tmp/lib
        subprocess.run(['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release',
                        '-j', '3', '--manifest-path', ITEMS/path/'Cargo.toml', '-p', lib,
                        '--target-dir', directory], check=True,
                       env={**os.environ, 'CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS':'true'})
        dest = directory/'release'
        flags.extend(['-L',f'dependency={dest}/deps','--extern', f'{lib}={dest}/lib{lib}.rlib'])
    obj = tmp/'leaves.o'
    subprocess.run([*flags, HERE/'leaves.rs', '-o', obj], check=True)
    return obj.read_bytes()


def graph(img, ends):
    from collections import defaultdict, deque
    shard = 'research/byte-windows/fp-abci.json'
    prior = json.loads(subprocess.check_output(['git','show',BASE+':'+shard]))['windows']
    roots = {w['start'] for w in prior if not w.get('dependency') and ends.get(w['start'])==w['end']}
    visitors = ITEMS/'RE-001-node115-abci-leaf-visitors/census.json'
    roots.update(x['start'] for x in json.loads(visitors.read_bytes())['records'])
    edges = defaultdict(list)
    sites = defaultdict(list)
    if not (digest(CACHE.read_bytes()) == '90f6ab9ce04dfd9361fbd1aa3316416f9b48bbbc47bf4f7ddabb6233c29de40e'):
        raise AssertionError()
    with CACHE.open() as cache:
        if not (json.loads(next(cache)) == [SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,b) in zip(cache,ends.items(),strict=True):
            start,end,_,refs = json.loads(line)
            if not ((a,b)==(start,end)):
                raise AssertionError()
            for pos,k,p in refs:
                if k=='lea' and p==0x44a79d:
                    sites[a].append(a+pos)
                if k in ('jump','call'):
                    dst = p
                elif k=='branch_slot':
                    dst = img.relative.get(p)
                elif k=='lea' and img.within(p,'.data.rel.ro') and img.relative.get(p+32) in ends:
                    n,align = struct.unpack_from('<QQ',img.data,img.offset(p)+8)
                    if n>1<<22 or align not in (1,2,4,8,16,32,64) or n%align:
                        continue
                    dst = img.relative.get(p+24)
                else:
                    continue
                if dst in ends and dst!=a:
                    edges[dst].append((a,a+pos,k,p,dst))
    def path(a):
        queue = deque([(a,[])])
        seen = {a}
        while queue:
            q,r = queue.popleft()
            if q in roots:
                return r
            if len(r)>=6:
                continue
            for edge in edges[q]:
                if edge[0] not in seen:
                    queue.append((edge[0],[edge]+r))
                    seen.add(edge[0])
        raise ValueError(hex(a))
    if not (len(sites)==22):
        raise AssertionError()
    return sites, edges, path


def source(elf, name, literal):
    symbols = elf.get_section_by_name('.symtab')
    symbol, = symbols.get_symbol_by_name(name)
    section = elf.get_section(symbol['st_shndx'])
    body = section.data()
    if not (section.name=='.text.'+name and symbol['st_size']==len(body) and not symbol['st_value']):
        raise AssertionError()
    fields, bindings = [], []
    for r in elf.get_section_by_name('.rela'+section.name).iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        label = sym.name
        if sym['st_info']['type']=='STT_SECTION':
            label = elf.get_section(sym['st_shndx']).name
        if r['r_info_type']==2:
            data = elf.get_section(sym['st_shndx']).data()
            if not (data[sym['st_value']:][:len(literal)]==literal):
                raise AssertionError()
            key = 'format'
        else:
            key, = [key for key in OPERANDS if key in label]
        if key in ('Display','drop_in_place'):
            if not ('error' in label and 'Error' in label):
                raise AssertionError()
        typ, expected = OPERANDS[key]
        if not ((r['r_info_type'],r['r_addend'])==(typ,-4)):
            raise AssertionError()
        off = r['r_offset']
        fields.append(dict(offset=off, type=typ, size=4, addend=-4))
        bindings.append([off,key,hex(expected)])
    return body, fields, bindings


def accepted(a, body, target, bindings, destinations=True):
    if len(body)!=len(target):
        return False
    mask = set()
    for off,_,expect in bindings:
        mask.update(range(off,off+4))
        actual = a+off+4+struct.unpack_from('<i',target,off)[0]
        if destinations and actual!=int(expect,16):
            return False
    return all(i in mask or x==y for i,(x,y) in enumerate(zip(body,target)))


def unwind(elf, img, row, name):
    frame = elf.get_section_by_name('.eh_frame').data()
    syms = elf.get_section_by_name('.symtab')
    places = {}
    for rel in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
        sym = syms.get_symbol(rel['r_info_sym'])
        places[elf.get_section(sym['st_shndx']).name] = rel['r_offset']
    def record(data,pos):
        return data[pos:pos+4+struct.unpack_from('<I',data,pos)[0]]
    off = places['.text.'+name]-8
    if not (places['.gcc_except_table.'+name]==off+17):
        raise AssertionError()
    cie = record(frame,off+4-struct.unpack_from('<I',frame,off+4)[0])
    target_cie = record(img.data,img.offset(row['cie']))
    if not (cie[:19]+cie[23:]==target_cie[:19]+target_cie[23:]):
        raise AssertionError()
    fde = record(frame,off)
    other = record(img.data,img.offset(row['fde']))
    def fixed(f):
        return f[:4]+f[12:17]+f[21:]
    lsda = elf.get_section_by_name('.gcc_except_table.'+name).data()
    pos = img.offset(row['lsda'])
    if not (lsda==img.data[pos:pos+len(lsda)]):
        raise AssertionError()
    return dict(fde=hex(row['fde']),cie=hex(row['cie']),lsda=hex(row['lsda']),
                lsda_hex=lsda.hex(),source_fde=fde.hex(),target_fde=other.hex(),
                fde_fixed_equal=fixed(fde)==fixed(other))


def selector(elf, img, ends, fdes):
    """Bind each arm by tag and call offset. Do not pool the five OnceLock instances."""
    symbols = elf.get_section_by_name('.symtab')
    symbol, = [s for s in symbols.iter_symbols() if '7resolve17h' in s.name]
    text = elf.get_section(symbol['st_shndx'])
    if not (symbol['st_size']==text.data_size and not symbol['st_value']):
        raise AssertionError()
    def relocs(s):
        return list(elf.get_section_by_name('.rela'+s.name).iter_relocations())
    def target(r):
        sym = symbols.get_symbol(r['r_info_sym'])
        if not (sym['st_value']==0):
            raise AssertionError()
        return elf.get_section(sym['st_shndx'])
    def raw(va,n):
        p = img.offset(va)
        return img.data[p:p+n]
    def fixed_frame(s,a):
        row = fdes[a]
        if not (row['lsda'] is None):
            raise AssertionError()
        frame = elf.get_section_by_name('.eh_frame')
        fix, = [r for r in relocs(frame) if target(r).name==s.name]
        pos = fix['r_offset']-8
        def record(data,o):
            return data[o:o+4+struct.unpack_from('<I',data,o)[0]]
        source = record(frame.data(),pos)
        cie = record(frame.data(),pos+4-struct.unpack_from('<I',source,4)[0])
        if not (cie==record(img.data,img.offset(row['cie']))):
            raise AssertionError()
        other = record(img.data,img.offset(row['fde']))
        if not (source[:4]+source[12:]==other[:4]+other[12:]):
            raise AssertionError()
        return dict(fde=hex(row['fde']),cie=hex(row['cie']),source_fde=source.hex(),
                    target_fde=other.hex(),fde_fixed_equal=True,lsda=None)

    # In tag order: resolver call displacement, OnceLock initialize, closure vtable.
    arms = [(226,0x43504c1,0x6487610),(202,0x43503e6,0x64874d0),
            (116,0x435042f,0x64874f8),(157,0x4350553,0x6487638),
            (75,0x435050a,0x6487660)]
    address, table = 0x3ef3bd0, 0x7bec2c
    fields = []
    bindings = []
    calls = {}
    for r in relocs(text):
        off, typ = r['r_offset'], r['r_info_type']
        if not (r['r_addend']==-4):
            raise AssertionError()
        fields.append(dict(offset=off,type=typ,size=4,addend=-4))
        if off==7:
            if not (typ==2):
                raise AssertionError()
            jump = target(r)
            if not (jump.name=='.rodata.'+symbol.name and jump.data_size==20):
                raise AssertionError()
            bindings.append([off,'jump table',hex(table)])
        else:
            if not (typ==4 and 'OnceLock' in target(r).name):
                raise AssertionError()
            calls[off] = target(r)
            dest, = [addr for p,addr,_ in arms if p==off]
            bindings.append([off,'OnceLock initialize',hex(dest)])
    if not (len(fields)==6 and len({s.name for s in calls.values()})==5):
        raise AssertionError()
    detail = []
    for tag,(r,(off,addr,vt)) in enumerate(zip(relocs(jump),arms,strict=True)):
        if not (r['r_offset']==tag*4 and r['r_info_type']==2 and target(r).name==text.name):
            raise AssertionError()
        arm = address+r['r_addend']-tag*4
        if not (arm==table+struct.unpack('<i',raw(table+4*tag,4))[0]):
            raise AssertionError()
        section = calls[off]
        init = section.data()
        t = raw(addr,ends[addr]-addr)
        slots = [[48,'vtable',hex(vt)],[55,'location','0x64874b8'],[64,'once','0x64df9f0']]
        if not (len(init)==73 and accepted(addr,init,t,slots)):
            raise AssertionError()
        vr,lr,gr = relocs(section)
        if not ([(x['r_offset'],x['r_info_type'],x['r_addend']) for x in (vr,lr,gr)]==[(48,2,-4),(55,2,-4),(64,9,-4)]):
            raise AssertionError()
        if not ('Once4call' in symbols.get_symbol(gr['r_info_sym']).name):
            raise AssertionError()
        if not (img.relative[0x64df9f0]==0x5c87d50 and 0x5c87d50 in ends):
            raise AssertionError()
        loc = target(lr)
        filename, = relocs(loc)
        if not ((filename['r_offset'],filename['r_info_type'],filename['r_addend'])==(0,1,0)):
            raise AssertionError()
        path = target(filename).data()[:struct.unpack_from('<Q',loc.data(),8)[0]]
        if not (path.endswith(b'/library/std/src/sync/once.rs')):
            raise AssertionError()
        if not (path==raw(img.relative[0x64874b8],len(path))):
            raise AssertionError()
        if not (loc.data()[8:]==raw(0x64874c0,16)):
            raise AssertionError()
        vtable = target(vr)
        if not (vtable.data()[:24]==raw(vt,24)==struct.pack('<QQQ',0,8,8)):
            raise AssertionError()
        methods = []
        for rel,pos,role in zip(relocs(vtable),(24,32),('vtable.shim','call_once_force'),strict=True):
            if not ((rel['r_offset'],rel['r_info_type'],rel['r_addend'])==(pos,1,0)):
                raise AssertionError()
            method = target(rel)
            if not (role in method.name):
                raise AssertionError()
            dst = img.relative[vt+pos]
            # Per-method target and call binding, including two separate
            # placements per tag. A changed callee cannot inherit credit.
            cr,pr,ur = relocs(method)
            helper = [0x64df970,0x432a100,0x4329d90,0x43296b0,0x4329a20][tag]
            expect = [[43 if tag else 41,'compute',hex(helper)],
                      [72 if tag else 70,'once.rs','0x64876d8'],
                      [78 if tag else 76,'unwrap','0x64df830']]
            if not ([(x['r_offset'],x['r_info_type'],x['r_addend']) for x in (cr,pr,ur)]==[
                (expect[0][0],4 if tag else 9,-4),(expect[1][0],2,-4),(expect[2][0],9,-4)]):
                raise AssertionError()
            label = target(cr).name if tag else symbols.get_symbol(cr['r_info_sym']).name
            if not (f'compute_{tag}' in label):
                raise AssertionError()
            if not ('unwrap_failed' in symbols.get_symbol(ur['r_info_sym']).name):
                raise AssertionError()
            if not (img.relative[0x64df830]==0x1680c10 and img.relative[0x64df970]==0x14326a0):
                raise AssertionError()
            callee = helper if tag else img.relative[helper]
            if not (callee in ends):
                raise AssertionError()
            panic = target(pr)
            name, = relocs(panic)
            if not ((name['r_offset'],name['r_addend'],name['r_info_type'])==(0,0,1)):
                raise AssertionError()
            if not (target(name).data()[:len(path)]==raw(img.relative[0x64876d8],len(path))==path):
                raise AssertionError()
            if not (panic.data()[8:]==raw(0x64876e0,16)==struct.pack('<QII',len(path),219,49)):
                raise AssertionError()
            actual = raw(dst,ends[dst]-dst)
            if not (accepted(dst,method.data(),actual,expect)):
                raise AssertionError()
            for pos,_,_ in expect:
                wrong = bytearray(actual)
                wrong[pos] ^= 1
                if not (not accepted(dst,method.data(),wrong,expect)):
                    raise AssertionError()
            methods.append(dict(role=role,start=hex(dst),end=hex(ends[dst]),bindings=expect,
                                callee=hex(callee),callee_end=hex(ends[callee]),
                                target=actual.hex(),source=method.data().hex(),frame=fixed_frame(method,dst)))
        detail.append(dict(tag=tag,arm=hex(arm),call_offset=off,initializer=hex(addr),
                           source=init.hex(),target=t.hex(),bindings=slots,methods=methods,
                           frame=fixed_frame(section,addr)))
    return text.data(),fields,bindings,detail,fixed_frame(text,address)


def cache_paths(img, ends, edges, initializers):
    """Follow the two caches past the descriptor consumers to source Locations."""
    locations = img.locations()
    def body(va, size):
        start = img.offset(va)
        return img.data[start:start + size]

    refs = {}
    targets = [int(x['methods'][0]['callee'], 16) for x in initializers]
    if not (targets == [0x14326a0, 0x432a100, 0x4329d90, 0x43296b0, 0x4329a20]):
        raise AssertionError()
    with CACHE.open() as cache:
        next(cache)
        for line in cache:
            a, b, _, sites = json.loads(line)
            if a in targets or a in (0x43ccd70, 0x1426dc0):
                refs[a] = [(a+off,kind,p) for off,kind,p in sites]
    if not ((0x43ccda0,'lea',0x6487df8) in refs[0x43ccd70]):
        raise AssertionError()
    if not ((0x43ccdac,'branch_slot',0x64e2260) in refs[0x43ccd70]):
        raise AssertionError()
    if not (img.relative[0x64e2260] == 0x5baafe0 in ends):
        raise AssertionError()
    if not (struct.unpack('<3Q', body(0x6487df8,24)) == (0,24,8)):
        raise AssertionError()
    if not (0x6487df8 not in img.relative):
        raise AssertionError()
    chain = []
    for slot, method, pc in [(0x6487e10,0x4354360,0x4354379),(0x6487e18,0x43ccdc0,0x43ccdd8)]:
        if not (img.relative[slot] == method):
            raise AssertionError()
        if not ((method,pc,'branch_slot',0x64df880,0x1426dc0) in edges[0x1426dc0]):
            raise AssertionError()
        chain.append([hex(slot),hex(method),hex(ends[method]),hex(pc),'0x64df880','0x1426dc0'])
    paths = {}
    for a in [0x1426dc0] + targets:
        uses = []
        for pc, kind, p in refs[a]:
            if p not in locations:
                continue
            if not (kind == 'lea'):
                raise AssertionError()
            path = locations[p].split('z_vendor/')[-1]
            line, col = struct.unpack('<II',body(p+16,8))
            uses.append([hex(pc),hex(p),path,line,col])
        expected = ['keccak-asm/src/state.rs']
        if a in targets[1:]:
            expected.extend(['alloy-consensus/src/transaction/rlp.rs','alloy-rlp/src/header.rs',
                             'alloy-consensus/src/transaction/rlp.rs'])
        if not ([u[2] for u in uses] == expected):
            raise AssertionError()
        paths[hex(a)] = dict(end=hex(ends[a]), locations=uses)
    return dict(cache_methods=chain, computation=paths)


def inventory_delta(rows, sites):
    """Join to the pinned eight-component inventory, counting each interval once."""
    import csv
    import gzip
    raw = gzip.decompress((ITEMS/'RE-001-node115-eight-way-closure/inventory.tsv.gzip').read_bytes())
    if not (digest(raw) == '05bbdcc34c509d221f176e94604633aa5129e34621b74516b0b9f4022bb6ba69'):
        raise AssertionError()
    baseline = {int(r['start'],16): r for r in csv.DictReader(raw.decode().splitlines(),delimiter='\t')}
    members = {a for a,r in baseline.items() if r['member']=='abci'}
    qualified = {a for a in members if baseline[a]['comparison'] in ('raw','reloc')}
    if not ((len(members),len(qualified))==(2046,2026)):
        raise AssertionError()
    delta = set(sites)-members
    if not (delta == {0x141b1e0,0x4305850,0x43087c0}):
        raise AssertionError()
    if not (set(sites)-delta <= qualified):
        raise AssertionError()
    if not (baseline[0x4305850]['caller_components']=='abci,storage'):
        raise AssertionError()
    if not (0x3ef3bd0 not in members):
        raise AssertionError()
    for row in rows:
        a = row['start']
        if not (int(baseline[a]['end'],16)==row['end']):
            raise AssertionError()
        if a in delta:
            if not (baseline[a]['member']=='-' and baseline[a]['comparison']=='open'):
                raise AssertionError()
    return dict(added=sorted(map(hex,delta)), candidates=len(members|delta),
                qualifying=len(qualified|delta), open=len(members-qualified),
                held_shared=['0x3ef3bd0'])


def compare():
    from elftools.elf.elffile import ELFFile
    from ownership import Image, TARGET, load_fdes
    from fde_extents import eh_frame_records
    img = Image(TARGET.read_bytes())
    ends = dict(load_fdes(img.data))
    sites, edges, path = graph(img,ends)
    def read(va,size):
        off = img.offset(va)
        return img.data[off:off+size]
    literal = b'\x0chash error: \xc0\x01\n\0'
    if not (read(0x44a79d,len(literal))==literal):
        raise AssertionError()
    for slot,dest in SLOTS.items():
        if not (img.relative[slot]==dest and dest in ends):
            raise AssertionError()
    if not (read(0x63f0a50,2)==b'\xff\x25'):
        raise AssertionError()
    if not (0x63f0a56+struct.unpack('<i',read(0x63f0a52,4))[0]==0x64ee178):
        raise AssertionError()
    target = ELFFile(io.BytesIO(img.data))
    for section,slot,typ,label in [('.rela.dyn',0x64df508,6,'memcpy'),
                                   ('.rela.plt',0x64ee178,7,'_Unwind_Resume')]:
        rel, = [r for r in target.get_section_by_name(section).iter_relocations() if r['r_offset']==slot]
        if not (rel['r_info_type']==typ and target.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name==label):
            raise AssertionError()
    if not (0x141adb0 in ends and 0x141ab00 in ends):
        raise AssertionError()
    if not (read(0x141adf1,3)==b'\x4c\x8b\x35'):
        raise AssertionError()
    if not (0x141adf8+struct.unpack('<i',read(0x141adf4,4))[0]==0x64df510):
        raise AssertionError()
    if not (read(0x141ae1d,3)==b'\x41\xff\xd6'):
        raise AssertionError()
    # Validate the variant helper's signed relative jump table and cache
    # selection independently of the caller comparison.
    if not (ends[0x43ccd70]==0x43ccdb7 and ends[0x3ef3bd0]==0x3ef3cbb):
        raise AssertionError()
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    if not (read(0x3ef3bd4,3)==b'\x48\x8d\x0d'):
        raise AssertionError()
    table = 0x3ef3bdb+struct.unpack('<i',read(0x3ef3bd7,4))[0]
    if not (table==0x7bec2c):
        raise AssertionError()
    if not (table+struct.unpack('<i',read(table+20,4))[0]>=ends[0x3ef3bd0]):
        raise AssertionError()
    arms = []
    for delta, offset in zip(struct.unpack('<5i',read(table,20)),[232,248,264,296,280]):
        arm = table+delta
        if not (0x3ef3bd0 < arm < ends[0x3ef3bd0]):
            raise AssertionError()
        code = list(decoder.disasm_lite(read(arm,14),arm))
        if not (code[0][2:]==('lea',f'rax, [rdi + {offset:#x}]')):
            raise AssertionError()
        if not (code[1][2:]==('mov',f'ecx, dword ptr [rdi + {offset+32:#x}]')):
            raise AssertionError()
        arms.append([hex(arm),offset,read(arm,14).hex()])
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj = build(Path(tmp)/'one')
        second = build(Path(tmp)/'two')
        if not (obj==second):
            raise AssertionError()
    elf = ELFFile(io.BytesIO(obj))
    fdes = {r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in sites or r['start'] in {0x3ef3bd0,0x43504c1,0x43503e6,0x435042f,0x4350553,0x435050a,0x4354310,0x434fd80,0x4354480,0x434fc70,0x4354420,0x434fdd0,0x4354220,0x434fd20,0x43543c0,0x4350270}}
    rows, blob, controls = [], b'', []
    for name in 'byte word wide real fixed16 fixed20 fixed32 store date cached from_variant packed_time resolve'.split():
        if name=='resolve':
            body,fields,bindings,initializers,frame = selector(elf,img,ends,fdes)
        else:
            body,fields,bindings = source(elf,name,literal)
        matched = []
        for a in ([0x3ef3bd0] if name=='resolve' else sites):
            t = read(a,ends[a]-a)
            if not accepted(a,body,t,bindings):
                continue
            if not (not accepted(a,body,t[:-1],bindings)):
                raise AssertionError()
            if not (not accepted(a,body,bytes([t[0]^1])+t[1:],bindings)):
                raise AssertionError()
            for off,_,_ in bindings:
                wrong = bytearray(t)
                wrong[off] ^= 1
                if not (accepted(a,body,wrong,bindings,False) and not accepted(a,body,wrong,bindings)):
                    raise AssertionError()
            matched.append(a)
            rows.append(dict(start=a,end=ends[a],symbol=name,source_offset=len(blob),
                             target_body_sha256=digest(t),source_body_sha256=digest(body),
                             target_hex=t.hex(),raw_diff=[i for i,(x,y) in enumerate(zip(t,body)) if x!=y],
                             relocations=fields,bindings=bindings,format_leas=sites.get(a,[]),
                             abci_path=path(a),incoming=edges[a],unwind=frame if name=='resolve' else unwind(elf,img,fdes[a],name)))
        if not (matched):
            raise AssertionError(name)
        print(name,len(body),*(hex(a) for a in matched))
        blob += body
    starts = {r['start'] for r in rows}
    if not (len(rows)==len(starts)==22):
        raise AssertionError()
    padded = [r for r in rows if not r['unwind']['fde_fixed_equal']]
    if not ([r['symbol'] for r in padded]==['word']*3):
        raise AssertionError()
    for row in padded:
        u = row['unwind']
        src, dst = bytes.fromhex(u['source_fde']), bytes.fromhex(u['target_fde'])
        if not (len(src)==len(dst)+4 and src[12:17]==dst[12:17]):
            raise AssertionError()
        if not (src[21:]==dst[21:]+bytes(4)):
            raise AssertionError()
    print('word: three FDEs differ in length and four final DW_CFA_nop bytes')
    print('five OnceLock initializers and ten methods matched separately outside the ABCI count')
    if not (all(r['abci_path'] for r in rows)):
        raise AssertionError()
    if not (all(r['bindings']==s['bindings'] for r in rows for s in rows if r['symbol']==s['symbol'])):
        raise AssertionError()
    for a,name in [(0x141b1e0,'time'),(0x141b8a0,'pair')]:
        t = read(a,ends[a]-a)
        item = dict(start=a,end=ends[a],abci_path=path(a),target_body_sha256=digest(t),format_leas=sites[a])
        if name:
            body = elf.get_section_by_name('.text.'+name).data()
            if not (len(body)!=len(t)):
                raise AssertionError()
            item.update(symbol=name,source_hex=body.hex(),source_length=len(body))
        controls.append(item)
        print('extent control',hex(a),len(t),item.get('source_length','unbuilt'))
    if not (starts==(set(sites)-{0x141b8a0})|{0x3ef3bd0}):
        raise AssertionError()
    total = sum(r['end']-r['start'] for r in rows)
    changes = sum(len(r['raw_diff']) for r in rows)
    masks = sum(len(r['bindings']) for r in rows)
    print('22 relocation-qualified',total,'bytes,',total-changes,'raw equal,',masks,'fields,',total-4*masks,'fixed')
    print(sum(r['unwind']['fde_fixed_equal'] for r in rows),'fixed FDE matches, 21 LSDA matches')
    print(sum(len(r['incoming']) for r in rows),'incoming sites')
    paths = cache_paths(img,ends,edges,initializers)
    fresh = [r for r in rows if r['start'] in (0x141b1e0,0x4305850,0x43087c0)]
    if not (len(fresh)==3 and all(r['unwind']['fde_fixed_equal'] for r in fresh)):
        raise AssertionError()
    if not (sum(r['end']-r['start'] for r in fresh)==914):
        raise AssertionError()
    if not (sum(len(r['bindings']) for r in fresh)==33):
        raise AssertionError()
    if not (sum(len(r['raw_diff']) for r in fresh)==131):
        raise AssertionError()
    print('3 new leaf windows, 914 bytes, 783 raw equal, 33 fields, 782 fixed')
    return blob,dict(sha256=SHA,base=BASE,inventory=inventory_delta(rows,sites),cache_paths=paths,variant_arms=arms,initializers=initializers,slots={hex(k):hex(v) for k,v in SLOTS.items()},
                     records=rows,extent_controls=controls)


if __name__=='__main__':
    if sys.argv[1:]==['--register']:
        register()
    else:
        blob,result = compare()
        for name,data in [('bodies.bin',blob),('census.json',(json.dumps(result,separators=(',',':'))+'\n').encode())]:
            if sys.argv[1:]==['--write']:
                (HERE/name).write_bytes(data)
            else:
                if not ((HERE/name).read_bytes()==data):
                    raise AssertionError()
