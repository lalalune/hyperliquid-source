"""RE-009 #3923. Rebuild the ABCI error destruction path and its dispatch tables."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-012-info-error-cleanup-115')
spec = importlib.util.spec_from_file_location('error_cleanup', BASE/'census.py')
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
import unwind_compare_115 as unwind
q, sha, require = e.Q, e.sha, e.require
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OUTER, NESTED, IO = 0x5951270, 0x5957380, 0x5951a20
e.ROLES = {OUTER: ('node115_error_drop..Error', 815),
           NESTED: ('node115_error_drop..tm..T', 224),
           IO: ('std..io..error..Error', 206)}
e.TABLES = {OUTER: (0x9371d8, [156, 26, 36, 7])}


def build(root, control):
    crate = root/'probe'
    (crate/'src').mkdir(parents=True, exist_ok=True)
    for name in ('Cargo.toml','Cargo.lock'):
        (crate/name).write_bytes((BASE/name).read_bytes())
    model = e.TAGS.read_text(encoding="utf-8")
    require(model.count('E0([u64; 11])') == 1, 'layout')
    model = '#[repr(align(16))]\n' + model.replace('E0([u64; 11])','E0([u64; 13])')
    source = (HERE/'main.rs').read_text(encoding="utf-8")
    units = 8 if control else 1
    (crate/'src/model.rs').write_text(model, encoding="utf-8")
    (crate/'src/main.rs').write_text(source, encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','rustc','--manifest-path',str(crate/'Cargo.toml'),
                    '--target-dir',str(root),'--locked','--offline','--release','-j','4',
                    '--',*([] if control else ['-Csave-temps']),f'-Ccodegen-units={units}',
                    '-Cllvm-args=-inline-cold-callsite-threshold=80'],check=True)
    return dict(units=units, source=sha(source.encode()),model=sha(model.encode()))


def incoming(node):
    refs = []
    for worker, check, result in [(0x5b3c230,0x5921e20,0x4d90ba0),
                                  (0x5b35f80,0x5921480,0x4d90d40)]:
        for a, off, dest in [(worker,0x260,check), (check,0x403,result),
                             (check,0x412,check+0x446), (check,0x44e,OUTER)]:
            ins, = [i for i in node.instructions(a) if i.address == a+off]
            require(ins.mnemonic == ('jne' if off == 0x412 else 'call')
                    and ins.operands[0].type == q['capstone'].CS_OP_IMM
                    and ins.operands[0].imm == dest, 'dispatch')
            refs.append(dict(start=hex(a), site=hex(ins.address), op=ins.mnemonic,
                             raw=ins.bytes.hex(), target=hex(dest)))
            print(hex(ins.address), ins.mnemonic, hex(dest))
        cmp = node.code(check)[0x408:0x412]
        arg = node.code(check)[0x446:0x44e]
        require(cmp == bytes.fromhex('6681bc2480000000a201')
                and arg == bytes.fromhex('488dbc2480000000'), 'result slot')
        refs.append(dict(check=hex(check), test=cmp.hex(), input=arg.hex()))
    return refs


def tables(node, elf, symbol, fields):
    # Order of the two inner dispatch sites is reversed in .rodata.
    pc = [f for f in fields if f['kind'] == 2]
    require([(f['offset'], f['addend']+4) for f in pc] ==
            [(0x20,0), (0x53,624), (0x102,872), (0x1ac,728)], pc)
    result = e.jump_tables(node, OUTER, elf, symbol, sorted(pc,key=lambda f:f['addend']))
    data = bytes.fromhex(result['placed_hex'])
    routes = []
    for table, index, off in [(0, 192-61, 0xf1), (624, 261-240, 0x60),
                              (728, 15, 0x1e7), (728, 34, 0x233)]:
        target = int(result['base'],16) + table + struct.unpack_from('<i',data,table+4*index)[0]
        require(target == OUTER+off, (table,index,hex(target)))
        routes.append(dict(table=table,index=index,dest=hex(target)))
    result['routes'] = routes
    print('dispatch',routes)
    return result


def replay(root):
    node = e.Image(q['NODE'])
    require(sha(node.data) == SHA, 'node')
    inputs = build(root,False)
    model = e.Image(root/'release/node115_error_drop')
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name('.symtab')
    linked = {s.name:s['st_value'] for s in syms.iter_symbols()}
    target_frames = unwind.Image(node.data)
    source_frames = unwind.Image(model.data)
    objs = e.objects(root)
    refs = {'.text.' + obj[1]:(4,va) for va,obj in objs.items()}
    refs.update(_rjem_sdallocx=(9,0x64df4a0), _Unwind_Resume=(4,0x63f0a50))
    rows = []
    for a,(role,size) in e.ROLES.items():
        elf, symbol, section = objs[a]
        src = linked[symbol]
        raw = section.data()
        require(len(node.code(a)) == size == len(model.code(src)), 'FDE')
        node.instructions(a)
        fields = list(e.relocations(elf, section))
        mapping = refs.copy()
        if a in e.TABLES:
            mapping['.rodata.' + symbol] = (2,e.TABLES[a][0])
        bases = []
        for f in fields:
            kind, va = mapping[f['symbol']]
            require(f['kind'] == kind and (kind == 2 or f['addend'] == -4), f)
            bases.append(va)
        placed = e.verify_section(node,section,a,'.text',fields,bases)
        r = e.compare(raw,node.code(a),fields)
        require(r['relocation_qualified'],r)
        cfi, obj = node.cfi(a), model.cfi(src)
        require(cfi.rstrip(b'\0') == obj.rstrip(b'\0'), 'CFI')
        sites, lsda = node.sites(a)
        require((sites,lsda) == model.sites(src), 'LSDA')
        ref, native = source_frames.frame(src), target_frames.frame(a)
        require((ref['personality'],native['personality']) == ('rust_eh_personality','0x5cad7b0'),
                (ref['personality'],native['personality']))
        cause = unwind.cause(dict(ref,personality=native['personality']),native)
        print('CFI', hex(a), cause)
        require(cause == ('padding' if a == NESTED else 'equal'), cause)
        require(ref['lsda'] == native['lsda'], 'full LSDA')
        row = dict(unwind=cause,cie_hex=ref['cie'].hex(),lsda_hex=ref['lsda'].hex(),
                   personality=native['personality'],start=a,end=a+size,frame=node.frame(a),symbol=symbol,
                   target_body_sha256=sha(node.code(a)),source_body_sha256=sha(raw),
                   comparison=r,relocations=fields,bases=list(map(hex,bases)),
                   cfi_hex=cfi.hex(),reference_cfi=obj.hex(),sites=sites,table_hex=lsda)
        if a in e.TABLES:
            row['switch'] = tables(node,elf,symbol,fields)
        if a == OUTER:
            outer_raw, outer_fields, outer_bases = raw, fields, bases
            blob = raw
            row['source_offset'] = 0
            for target, offsets in [(IO, [0x119,0x16e,0x1c4]), (NESTED,[0x1f1,0x2e5])]:
                require([f['offset'] for f,b in zip(fields,bases) if b == target] == offsets, 'calls')
        elif a == NESTED:
            row['source_offset'] = len(blob)
            blob += raw
            # Prior sibling has the same external references. Only this copy has both tails.
            e.verify_section(node,section,0x2311590,'.text',fields,bases)
            rerouted = [0x2311590 if x == NESTED else x for x in outer_bases]
            bad = e.apply(outer_raw, OUTER, outer_fields, rerouted)
            require(e.compare(outer_raw,bad,outer_fields)['relocation_qualified']
                    and bad != node.code(OUTER), 'sibling redirect')
            row['sibling_redirect_sha256'] = sha(bad)
            print('same external destinations, sibling redirect rejected')
        else:
            row['compiler_hex'] = raw.hex()
        hits = sorted(x for x,frames in node.frames.items() if len(frames) == 1
                      and frames[0]['end']-x == size
                      and e.compare(raw,node.code(x),fields)['relocation_qualified'])
        print('hits',len(hits) if a == IO else list(map(hex,hits)))
        row['hits'] = hits
        if a != IO:
            require(hits == ([OUTER] if a == OUTER else [0x2311590,NESTED]), hits)
        else:
            require(IO in hits, 'io hit')
        rows.append(row)
        print(hex(a),role,'raw',r['raw_equal_bytes'],'/',size,'outside',
              r['equal_non_relocation_bytes'],'fields',len(fields),'placed',len(placed),
              'CFI lengths',len(obj),len(cfi),'LSDA sites',len(sites))
    control = build(root,True)
    e.ROLES[OUTER] = ('node115_error_drop..Error',842)
    e.ROLES[NESTED] = ('node115_error_drop..tm..T',226)
    symtab = ELFFile(io.BytesIO((root/'release/node115_error_drop').read_bytes())).get_section_by_name('.symtab')
    lengths = {}
    for a,(role,size) in e.ROLES.items():
        sym, = [s for s in symtab.iter_symbols() if 'drop_in_place$LT$'+role+'$GT$' in s.name]
        require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == size, role)
        lengths[hex(a)] = size
    print('eight CGUs',lengths)
    return blob,dict(target_sha256=SHA,records=rows[:2],context=rows[2:],
                     sources=inputs,control_sources=control,control=lengths,xrefs=incoming(node),
                     external=e.external_edges(node),
                     inputs={p.name:sha(p.read_bytes()) for p in
                             [BASE/'Cargo.lock',BASE/'Cargo.toml',BASE/'census.py',e.TAGS]},
                     reader_sha256=sha(e.READER.read_bytes()))


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('root',type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    print('RE-009 #3923',SHA)
    print('python3 -Bu research/work-items/RE-009-abci-check-drop/verify.py work/check29a')
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    code, report = replay(args.root.resolve())
    for name, raw in [('bodies.bin',code), ('census.json',(json.dumps(report,indent=2)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw,name)
