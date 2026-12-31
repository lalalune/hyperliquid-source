"""RE-009 #3923. Rebuild the ABCI error destruction path and its dispatch tables."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-012-info-error-cleanup-115')
spec = importlib.util.spec_from_file_location('error_cleanup', BASE/'census.py')
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
import unwind_compare_115 as unwind
q, sha, require = e.Q, e.sha, e.require
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OUTER, INNER, IO, NESTED = 0x5b1b250, 0x5b20920, 0x5b1c0b0, 0x5b25820
e.ROLES = {OUTER: ('node115_error_drop..Error', 488),
           INNER: ('node115_error_drop..Inner', 388),
           IO: ('std..io..error..Error', 206),
           NESTED: ('node115_error_drop..tm..T', 226)}
e.TABLES = {OUTER: (0x93d3b0,[156,26,7]), INNER: (0x93da00,[36])}


def build(root, control):
    crate = root/'probe'
    (crate/'src').mkdir(parents=True, exist_ok=True)
    for name in ('Cargo.toml','Cargo.lock'):
        (crate/name).write_bytes((BASE/name).read_bytes())
    model = e.TAGS.read_text()
    require(model.count('E0([u64; 11])') == 1, 'layout')
    model = '#[repr(align(16))]\n' + model.replace('E0([u64; 11])','E0([u64; 13])')
    source = (HERE/'main.rs').read_text()
    if control:
        source = source.replace('keep::<T>();','keep::<T>();\n    keep::<std::io::Error>();')
    (crate/'src/model.rs').write_text(model)
    (crate/'src/main.rs').write_text(source)
    subprocess.run(['cargo','+1.95.0','rustc','--manifest-path',str(crate/'Cargo.toml'),
                    '--target-dir',str(root),'--locked','--offline','--release','-j','4',
                    '--','-C','save-temps'],check=True)
    return dict(source=sha(source.encode()),model=sha(model.encode()))


def incoming(node):
    refs = {}
    for caller,count in [(0x565d890,2),(0x56608b0,2),(0x5b16ef0,2),(0x5b54f40,2),
                         (0x5b3c230,3),(0x5b35f80,3)]:
        calls = {hex(i.address):i.bytes.hex() for i in node.instructions(caller)
                 if i.mnemonic == 'call' and i.operands[0].type == q['capstone'].CS_OP_IMM
                 and q['direct'](i) == OUTER}
        require(len(calls) == count, 'ABCI xrefs')
        refs[hex(caller)] = calls
        print(hex(caller),list(calls))
    return refs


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
        require(cause == ('padding' if a == NESTED else 'equal'), cause)
        require(ref['lsda'] == native['lsda'], 'full LSDA')
        row = dict(unwind=cause,cie_hex=ref['cie'].hex(),lsda_hex=ref['lsda'].hex(),
                   personality=native['personality'],start=a,end=a+size,frame=node.frame(a),symbol=symbol,
                   target_body_sha256=sha(node.code(a)),source_body_sha256=sha(raw),
                   comparison=r,relocations=fields,bases=list(map(hex,bases)),
                   cfi_hex=cfi.hex(),reference_cfi=obj.hex(),sites=sites,table_hex=lsda)
        if a in e.TABLES:
            row['switch'] = e.jump_tables(node,a,elf,symbol,fields)
        if a == OUTER:
            blob = raw
            row["source_offset"] = 0
            require(bases.count(IO) == 3 and bases.count(INNER) == 1, 'drop calls')
            require([f['offset'] for f,b in zip(fields,bases) if b == IO] == [310,393,444], 'IO')
        else:
            row['compiler_hex'] = raw.hex()
        rows.append(row)
        print(hex(a),role,'raw',r['raw_equal_bytes'],'/',size,'outside',
              r['equal_non_relocation_bytes'],'fields',len(fields),'placed',len(placed),
              'CFI lengths',len(obj),len(cfi),'LSDA sites',len(sites))
    hits = sorted(a for a,frames in node.frames.items() if len(frames) == 1
                  and frames[0]['end']-a == 488
                  and e.compare(blob,node.code(a),rows[0]['relocations'])['relocation_qualified'])
    require(hits == [OUTER], hits)
    print('hits',list(map(hex,hits)))
    control = build(root,True)
    e.ROLES[IO] = ('std..io..error..Error',209)
    elf, _, sec = e.objects(root)[OUTER]
    r = e.compare(sec.data(),node.code(OUTER),list(e.relocations(elf,sec)))
    require(r['non_relocation_difference_offsets'] == [299,300,382,383,440], r)
    print('address-taken IO differences',r['non_relocation_difference_offsets'])
    return blob,dict(target_sha256=SHA,records=rows[:1],context=rows[1:],hits=hits,
                     sources=inputs,control_sources=control,control=r,xrefs=incoming(node),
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
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    code, report = replay(args.root.resolve())
    for name, raw in [('bodies.bin',code), ('census.json',(json.dumps(report,indent=2, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw,name)
