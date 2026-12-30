"""RE-010 #3925. Vault and SubAccountTracker StrRead placement with the target erased."""
import argparse
import bisect
import io
import json
import re
import runpy
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-010-i3925-vaults-tracker-json'
BASE = Path('research/work-items/RE-001-node115-l1-vault-json')
sys.path.insert(0, str(BASE.resolve()))
import readers as rd
# The two packet libraries have separate modules named verify.
sys.modules.pop("verify", None)
lib = runpy.run_path('research/work-items/RE-010-i3925-vaults-borrowed-parents/check.py')
v, reg = lib['v'], lib['reg']
TRACKER, VAULT = 0x1f368f0, 0x1ec1710


def build(A):
    rebuilt = []
    dirs = set()
    for run in ('first', 'second'):
        directory = Path((rd.WORK/(run+'.path')).read_text(encoding="utf-8").strip())
        dirs.add(directory.resolve())
        found, defs = rd.find(directory/'build/release/deps')
        obj, sym, path = found[A]
        body, slots = rd.extract(obj, sym)
        frame = rd.uw.Object(path.read_bytes()).frame(sym['st_shndx'], 0)
        helpers = {}
        for rel, (_,y) in zip(slots, rd.refs(obj,rd.section(obj,sym)), strict=True):
            i = rel['offset']
            if A == VAULT and i == 536:
                o,z = rd.resolve(obj,y,defs)
                assert rd.data(o,z) == bytes(56)
                arms = []
                for r,t in rd.refs(o,rd.section(o,z)):
                    j = len(arms)*4
                    assert r['r_offset'] == j and r['r_info_type'] == 2
                    assert o is obj and t['st_shndx'] == sym['st_shndx']
                    arms.append(A+r['r_addend']-j)
                assert len(arms)==14
                helpers[i] = arms
                continue
            offsets = ((962,1085,2736,3488,3498,5266,5319,5399,5638) if A == TRACKER else
                       (513,1905,2134,2935,3023,5687,5741,5780,5879,6352,6886,10157,10281,11300))
            if i not in offsets:
                continue
            o,z = rd.resolve(obj,y,defs)
            if z['st_info']['type']=='STT_SECTION':
                z, = [f for f in rd.symbols(o).iter_symbols() if f['st_shndx']==z['st_shndx']
                      and f['st_info']['type']=='STT_FUNC' and f['st_size']]
            helpers[rel['offset']] = rd.extract(o,z)
        rebuilt.append((body, slots, frame, helpers))
    assert len(dirs) == 2
    assert rebuilt[0] == rebuilt[1]
    return (*rebuilt[0], found[A], defs)


def predict(A, N, blank, fs, helpers):
    assert v.va_bytes(blank, A, N) == bytes(N)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    def instructions(x):
        assert x not in (VAULT,TRACKER)
        yield from cs.disasm(v.va_bytes(blank, x, fs[x]['end']-x), x)

    def edges(x):
        for i in instructions(x):
            if 'rip' in i.op_str:
                yield i.address+i.size+i.disp
            elif i.mnemonic == 'call' and i.operands[0].type == 2:
                yield i.operands[0].imm

    def unique(values):
        x, = values
        return x

    dest = {}
    for site in ((0x1d6de35, 0x1d82213) if A == TRACKER else (0x1dba7e1, 0x1de66a3)):
        op = v.va_bytes(blank,site,5)
        assert op[0]==0xe8 and site+5+struct.unpack_from('<i',op,1)[0]==A
    row = list(dict.fromkeys(edges(0x1f70680)))
    assert len(row) == 35
    # Use only object sections and masks from the audited helper builds.
    def hits(i):
        body, masks = helpers[i]
        return [x for x in v.masked_hits(blank, body, masks)
                if x in fs and fs[x]['end']-x == len(body)]

    elf = ELFFile(io.BytesIO(blank))
    rel = {x:t for x,k,t in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if k == 8}
    ro = elf.get_section_by_name('.rodata')
    def literals(raw):
        return {ro['sh_addr']+m.start() for m in re.finditer(re.escape(raw), ro.data())}

    if A == TRACKER:
        shared = {141:0, 390:1, 474:2, 827:5, 1260:8, 1466:19, 1545:20,
                  2063:12, 2078:13, 2094:14, 2203:9, 2604:10, 3556:17,
                  3566:18, 4516:25, 4530:22, 4663:26, 5061:27, 5070:28,
                  5095:29, 5101:30, 5108:31, 5327:34, 5383:33}
        for i, j in shared.items():
            dest[i] = row[j]
        # The RMP sibling supplies the vector constant, memcpy and both drops.
        sibling = list(dict.fromkeys(edges(0x18c1e80)))
        for i, j in [(557,16), (1496,34), (3488,29), (3498,30)]:
            dest[i] = sibling[j]
        assert v.va_bytes(blank, dest[557], 16) == b'unts'+bytes(12)

        dest[962] = unique(hits(962))
        vector = list(dict.fromkeys(edges(dest[962])))
        dest[5151], dest[5160], dest[5319] = vector[12], vector[13], vector[16]
        assert dest[5319] in hits(5319)
        for i in (2736, 5266):
            dest[i] = unique(x for x in hits(i) if dest[5319] in set(edges(x)))
        dest[5638] = unique(set(hits(5638)) & set(edges(dest[2736])))
        assert all(dest[i] in hits(i) for i in (3488, 3498))

        choices = {1085:hits(1085), 5399:hits(5399)}
        assert [len(c) for c in choices.values()] == [4, 43]
        title = b'struct SubAccountTracker'
        keys = b'user_to_sub_accountssub_account_to_master'
        strings = {p+len(keys) for p in literals(keys+title+b' with 2 elements')}
        descriptions = [x for x,t in rel.items() if t in strings]
        nameset = literals(title)
        methods = [x-24 for x,t in rel.items() if t in fs and fs[t]['end']-t == 25
                   and nameset.intersection(edges(t)) and v.va_bytes(blank,x-24,24) == struct.pack('<QQQ',0,0,1)]
        assert len(methods) == len(descriptions) == 5
        dest[3549] = min(descriptions, key=lambda x: abs(x-row[16]))
        dest[2020] = rel[dest[3549]]-len(keys)
        dest[3370] = dest[2020]+20
        dest[4503] = min(methods, key=lambda x: abs(x-row[24]))
        assert rel[dest[4503]+24] in fs
        print('description', hex(dest[3549]), 'vtable', hex(dest[4503]), 'method', hex(rel[dest[4503]+24]))
    else:
        shared = {119:0, 401:1, 479:2, 1855:5, 2016:7, 2574:6, 2894:9, 3389:8,
                  3532:19, 3605:20, 3902:12, 3914:13, 3934:14, 4040:17, 4050:18,
                  5360:15, 6773:10, 7514:25, 7528:22, 8146:26, 8649:21, 10055:27,
                  10061:28, 10068:29, 10074:30, 10081:31, 11014:33, 11577:34}
        dest.update({i:row[j] for i,j in shared.items()})
        dest[3524] = list(dict.fromkeys(edges(0x1de63f0)))[3]
        sibling = list(dict.fromkeys(edges(0x1aec430)))
        dest[3276], dest[3871], dest[10339] = sibling[17], sibling[9], sibling[53]
        dest[3023] = unique(hits(3023))
        dest[6535] = list(dict.fromkeys(edges(dest[3023])))[7]
        dest[6886] = unique(set(hits(6886)) & set(edges(0x1de63f0)))
        for i in (1905,2935):
            dest[i] = unique(x for x in hits(i) if dest[119] in set(edges(x)))
        # DateTime and L1Map have unequal compiled extents. Use the observed
        # target sizes and shared calls as constraints, without matching code.
        for i,n,need in [(2254,316,[119,479,7514]),(2779,1736,[119,3276])]:
            dest[i] = unique(x for x,f in fs.items() if f['end']==x+n and
                             {dest[k] for k in need}.issubset(edges(x)))
        for i,j in [(5687,2935),(5741,1905),(5780,2935),(10157,3023)]:
            dest[i] = unique(x for x in hits(i) if {dest[3389],dest[j]}.issubset(edges(x)))
        duration = set(edges(dest[5780]))
        dest[6342] = unique(duration & literals(b'invalid Duration'))
        dest[6352] = unique(duration & set(hits(6352)))
        choices = {i:hits(i) for i in (513,5879,10281,11300)}
        assert [len(c) for c in choices.values()] == [2,32,6,3]

        # The shared one-byte s is the final key of the pooled run.
        keys = [(4124,b'description'),(5961,b'create_time'),(6029,b'vault_user'),
                (7001,b'leader'),(5181,b'user_states'),(7283,b'leader_commission'),
                (7221,b'is_closed'),(7554,b'lockup_duration'),(8285,b'allow_deposits'),
                (7433,b'relationship'),(8558,b'always_close_on_withdraw'),(8649,b's')]
        cursor = dest[8649]+1
        descriptions = [x for x,t in rel.items() if t == cursor]
        dest[4033] = unique(descriptions)
        title = b'struct Vault with 13 elements'
        assert v.va_bytes(blank,cursor,len(title)) == title
        for i,word in reversed(keys):
            cursor -= len(word)
            assert v.va_bytes(blank,cursor,len(word)) == word
            dest[i] = cursor
        nameset = literals(b'struct Vaultstruct ')
        methods = [x-24 for x,t in rel.items() if t in fs and fs[t]['end']-t == 25
                   and nameset.intersection(edges(t)) and v.va_bytes(blank,x-24,24) == struct.pack('<QQQ',0,0,1)]
        assert len(methods) == 5
        dest[7498] = min(methods, key=lambda x: abs(x-row[24]))
        print('description', hex(dest[4033]), 'vtable', hex(dest[7498]), 'method', hex(rel[dest[7498]+24]))
        # The first relative word determines the candidate base. Check all 14.
        pool = ro.data()
        origin = ro['sh_addr']
        arms = helpers[536]
        def tables():
            for j in range(0,len(pool)-55,4):
                if origin+j+struct.unpack_from('<i',pool,j)[0] == arms[0]:
                    offsets = struct.unpack_from('<14i',pool,j)
                    if [origin+j+w for w in offsets] == arms:
                        yield origin+j
        dest[536] = unique(tables())
        print('dispatch',hex(dest[536]),'14 relative arms')
    incoming = {x:set() for group in choices.values() for x in group}
    starts = sorted(fs)
    text = v.TextView(blank)
    for m in re.finditer(b'\xe8', text.blob):
        j = m.start()
        if j+5 > len(text.blob):
            continue
        site = text.va+j
        target = site+5+struct.unpack_from('<i', text.blob, j+1)[0]
        if target in incoming:
            caller = starts[bisect.bisect_right(starts, site)-1]
            if any(i.address == site and i.mnemonic == 'call' and i.size == 5
                   and i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm == target
                   for i in instructions(caller)):
                incoming[target].add(caller)
    for i, group in choices.items():
        dest[i] = unique(x for x in group if not incoming[x])
        print(i, len(group), 'masked candidates, sole residual', hex(dest[i]))

    if A == VAULT:
        dest[2134] = unique(set(hits(2134)) & set(edges(dest[10281])))
    assert len(dest) == len(set(dest.values())) == (41 if A == TRACKER else 64)
    return dict(bindings=dest, descriptions=descriptions, methods=methods,
                incoming={x:sorted(y) for x,y in incoming.items()}, shared=shared,
                choices=choices, arms=helpers.get(536))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    fs = lib['extents'](data)
    print(v.TARGET_SHA256)
    check_reader(args, data, fs, TRACKER, 5679, 101, 39, '')
    check_reader(args, data, fs, VAULT, 11587, 249, 68, 'vault-')
    first = Path((rd.WORK/'first.path').read_text(encoding="utf-8").strip())
    controls = rd.rebuild(first/'control',True)
    print('controls',[(hex(r['start']),len(r['source_hex'])//2,r.get('wrong_key')) for r in controls])


def check_reader(args, data, fs, A, N, count, sites, prefix):
    assert fs[A]['end'] == A+N and fs[A]['section'] == '.text'
    body, slots, frame, helpers, entry, defs = build(A)
    assert len(body) == N and len(slots) == count
    view = v.TextView(data)
    off = data.index(view.blob)-view.va+A
    blank = bytearray(data)
    for x in (TRACKER, VAULT):
        j = off+x-A
        n = fs[x]['end']-x
        blank[j:j+n] = bytes(n)
        assert v.va_bytes(blank,x,n) == bytes(n)
    proof = predict(A, N, bytes(blank), fs, helpers)
    names = {s['offset']:s['symbol'] for s in slots}
    bound = {names[i]:x for i,x in proof['bindings'].items()}
    assert set(bound) == set(names.values())
    placed = bytearray(body)
    for s in slots:
        i = s['offset']
        assert s['width']==4 and s['addend']==-4 and s['type'] in (2,4,9) and body[i:i+4]==bytes(4)
        struct.pack_into('<i', placed, i, bound[s['symbol']]-A-i-4)
    placed = bytes(placed)
    raw = data[off:off+N]
    assert placed == raw, [i for i in range(N) if placed[i]!=raw[i]]
    assert v.masked_hits(data, placed, []) == [A]
    assert v.masked_hits(data, body, slots) == [A]
    want = rd.uw.load_target().frame(A)
    assert not rd.uw.differences(frame,want) and frame['sites']==want['sites'] and len(want['sites'])==sites
    print(hex(A), hex(A+N), v.sha(body), sum(x==y for x,y in zip(raw,body)), '->', N, v.sha(placed))
    print(count, 'fields,', len(bound), 'bindings,', sites, 'LSDA sites')
    for i in range(N):
        assert placed[:i]+bytes([placed[i]^1])+placed[i+1:] != raw
    assert placed != data[off+1:off+N+1] and placed[:-1] != raw
    for i in proof['choices']:
        for candidate in proof['incoming']:
            bad = bytearray(placed)
            struct.pack_into('<i',bad,i,candidate-A-i-4)
            assert (bad == raw) == (candidate == proof['bindings'][i])
    for s in slots:
        bad = bytearray(placed)
        bad[s['offset']] ^= 1
        assert bad != raw
    print(len(proof['incoming']), 'cross-candidates per residual field and', count, 'wrong operands checked')
    print('unique hits, all single-bit low flips, shift and truncation checked')
    record = dict(sha256=v.TARGET_SHA256, start=A, end=A+N, proof=proof,
                  fields=[dict(offset=i,dest=bound[s]) for i,s in names.items()],
                  object_sha256=v.sha(body), placed_sha256=v.sha(placed))
    for k,b in [('placed.bin',placed),('records.json',(json.dumps(record,indent=1)+'\n').encode())]:
        k = prefix+k
        if args.write:
            (HERE/k).write_bytes(b)
        assert (HERE/k).read_bytes()==b
    prior_doc = json.loads((BASE/'comparison.json').read_bytes())
    prior, = [x for x in prior_doc['records'] if x['start']==A]
    numeric = lambda rs: [(q['offset'], q['width'], q['type'], q['addend']) for q in rs]
    assert numeric(slots)==numeric(prior['relocations'])
    assert prior['source_hex']==body.hex() and prior['target_hex']==placed.hex()
    assert prior['unwind']['sites']==json.loads(json.dumps(want['sites']))
    # Only after placement, replay the prior data checks against this build.
    rd.im = rd.own.Image(data)
    rd.ends = {k:f['end'] for k,f in fs.items() if f['section']=='.text'}
    rd.frames = rd.uw.load_target()
    current = rd.run(A,entry,defs,prior['source_offset'])
    assert current['sites'] == prior['sites']
    assert json.loads(json.dumps(current['unwind'])) == prior['unwind']
    for address, record in current['destinations'].items():
        saved = prior['destinations'][address]
        if 'method' in record:
            def method(s):
                return re.sub(r'Cs[a-zA-Z0-9]+_', '<crate>', s)
            assert method(record['method']) == method(saved['method'])
            record = dict(record,method=saved['method'])
        if 'file' in record:
            x,y = bytes.fromhex(record['source']),bytes.fromhex(saved['source'])
            assert len(x)==len(y)==24 and x[:8]+x[16:]==y[:8]+y[16:]
            record = dict(record,source=saved['source'])
        assert record == saved
    print('prior sites, unwind, literal, location, import and method checks passed')
    old, = [w for w in reg.load()['windows'] if w['target']=='node115' and w['start']<A+N and w['end']>A]
    if old.get('placement_evidence')==PACKET+'/'+prefix+'records.json':
        old = old['prior_candidate']
    assert old['id']==f'node115-l1-vault-json-{A:x}' and old['component']=='vaults'
    assert old['source']['body_sha256']==v.sha(body) and old['target_body_sha256']==v.sha(placed)
    if args.register:
        source = dict(path=PACKET+'/'+prefix+'placed.bin', encoding='binary', offset=0, length=N, body_sha256=v.sha(placed))
        row = dict(old, source=source, prior_candidate=old, placement_evidence=PACKET+'/'+prefix+'records.json',
                   boundary_basis='Complete .text FDE, two compiled STT_FUNC builds, erased-body placement and CFI/LSDA replay')
        del row['relocations']
        reg.replace_windows([row], evidence={PACKET+'/'+prefix+k:v.sha((HERE/(prefix+k)).read_bytes()) for k in ('placed.bin','records.json')})


if __name__ == '__main__':
    main()
