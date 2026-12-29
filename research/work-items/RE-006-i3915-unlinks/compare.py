"""Bind the two cancel bodies and reciprocal link removers to all four #115 FDEs."""
import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import struct
import tempfile
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

from target import EXTENTS, HERE, PERP, ROOT, SHA, SPOT, _decode_lsda, r, x
from fde_extents import eh_frame_records
from byte_progress import compare

SOURCE = HERE.relative_to(ROOT)
SHARD = ROOT / "research/byte-windows/ob-unlinks.json"
SITES = {
    PERP: (0x23cdf16, 'cancel_perp'),
    SPOT: (0x23ce383, 'cancel_spot'),
    0x23d4140: (0x23ce773, 'detach_core'),
    0x23d3af0: (0x23d09a7, 'detach_core'),
}
LOCS = {0x642f840, 0x642f858, 0x642f870, 0x642f9c8, 0x648b990, 0x644ac08, 0x642faf0}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def raw(image, addr, n):
    pos = image.offset(addr)
    return bytes(image.blob[pos:pos+n])


def disassemble(data, base):
    instructions = list(MD.disasm(data, base))
    assert sum(i.size for i in instructions) == len(data)
    boundaries = {i.address for i in instructions}
    for i in instructions:
        if i.group(cs.CS_GRP_JUMP):
            dst, = i.operands
            assert dst.type == X86_OP_IMM and dst.imm in boundaries, (hex(i.address), i.op_str)
    return instructions


def rip(i, operand):
    assert operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP
    return i.address + i.size + operand.mem.disp


def encode(i):
    return [hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]


def sites(image, instructions, imports, hits, helpers):
    defs = {}
    rows = []
    for i in instructions:
        ops = i.operands
        if (i.mnemonic == 'mov' and ops[0].type == X86_OP_REG
                and ops[1].type == X86_OP_MEM and ops[1].mem.base == X86_REG_RIP):
            defs[ops[0].reg] = (i, rip(i, ops[1]))
        if i.mnemonic != 'call':
            continue
        row = dict(instruction=encode(i), observed=hex(i.address) in hits)
        op, = i.operands
        if op.type == X86_OP_IMM:
            dest = op.imm
        else:
            if op.type == X86_OP_REG:
                load, slot = defs[op.reg]
                row['load'] = encode(load)
                assert slot in (0x64dfb50, 0x64df508)
            else:
                slot = rip(i, op)
            row['slot'] = hex(slot)
            if slot in imports:
                # The interpreter dispatches imported libc symbols by slot address.
                dest = slot
                row['import'] = imports[slot]
            else:
                dest = image.relative()[slot]
        if dest == 0x63f0a50:
            plt = next(MD.disasm(raw(image, dest, 16), dest))
            row['import'] = imports[rip(plt, plt.operands[0])]
            assert row['import'] == '_Unwind_Resume'
        if row['observed']:
            assert hits[hex(i.address)] == hex(dest)
        if 'import' not in row and hex(dest) not in helpers:
            start, end = image.exact_fde(dest)
            helpers[hex(start)] = dict(end=hex(end), length=end-start, sha256=sha(raw(image, start, end-start)))
        row['destination'] = hex(dest)
        rows.append(row)
    return rows


def analyze(image):
    execution = json.loads((HERE / 'execution.json').read_text(encoding="utf-8"))
    assert execution['target'] == SHA
    hits = execution['observed_calls']
    imports = r.imports(image)
    _, fdes = eh_frame_records(image.blob)
    fdes = {v['start']: v for v in fdes if v['start'] in EXTENTS}
    functions, helpers = {}, {}
    addresses = set()
    for start, (end, lsda) in EXTENTS.items():
        assert image.exact_fde(start) == (start, end)
        fde = fdes[start]
        assert fde['end'] == end and (fde['lsda'] or 0) == lsda
        caller, symbol = SITES[start]
        parent = image.fde(caller)
        caller_ins, = [i for i in x.decode_range(image, *parent) if i.va == caller]
        assert caller_ins.op == 'call' and caller_ins.target == start
        body = raw(image, start, end - start)
        ins = disassemble(body, start)
        seen = set(execution['instruction_coverage'][hex(start)])
        assert seen <= {hex(i.address) for i in ins}
        assert [i.address for i in ins] == [i.va for i in x.decode_range(image, start, end)]
        calls = sites(image, ins, imports, hits, helpers)
        addresses.update(row['instruction'][0] for row in calls)
        fn = functions[hex(start)] = dict(
            start=hex(start), end=hex(end), offset=hex(image.offset(start)), sha256=sha(body),
            length=len(body), instructions=len(ins), reached=len(seen), calls=calls,
            caller=dict(fde=[hex(i) for i in parent], site=hex(caller), encoding=caller_ins.data.hex()),
            unwind={k: hex(v) if v else None for k, v in fde.items()}, symbol=symbol,
            unvisited=[hex(i.address) for i in ins if hex(i.address) not in seen],
        )
        if lsda:
            _, pads = _decode_lsda(lambda a,n: (image.offset(a),raw(image,a,n)), lsda, start)
            boundaries = {i.address for i in ins}
            assert all(not pad or pad in boundaries for _,_,pad,_ in pads)
            fn['lsda_rows'] = [[hex(a), n, hex(pad), action] for a,n,pad,action in pads]
    assert set(hits) <= addresses
    locations = {}
    for a in sorted(LOCS):
        path, line, col = image.location(a, image.relative())
        locations[hex(a)] = ['/'.join(path.split('/')[-3:]), line, col]
    return dict(functions=functions, helpers=helpers, locations=locations,
                call_sites=len(addresses), observed_sites=len(hits))

VENDOR = Path('src/node115-risk-spot-hold-release/vendor')
SUPPORT = [
    VENDOR / 'equivalent-1.0.2',
    Path('src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2')
]
RUSTC = ['rustc', '+1.95.0']
OPT = ['-O', '-Coverflow-checks=yes', '-Crelocation-model=pie']
PEER = 'detach_core'


def read_objects(folder):
    functions, data = {}, {}
    for path in sorted(folder.glob('*.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        table = obj.get_section_by_name('.symtab')
        for sym in table.iter_symbols():
            section = sym['st_shndx']
            if not isinstance(section, int) or not sym['st_size']:
                continue
            start = sym['st_value']
            end = start + sym['st_size']
            sec = obj.get_section(section)
            raw_bytes = sec.data()[start:end]
            assert len(raw_bytes) == sym['st_size']
            rows = []
            rel = obj.get_section_by_name('.rela' + sec.name)
            if rel:
                assert rel['sh_info'] == section
                for item in rel.iter_relocations():
                    pos = item['r_offset']
                    if start <= pos < end:
                        ref = table.get_symbol(item['r_info_sym'])
                        name = ref.name or obj.get_section(ref['st_shndx']).name
                        rows.append(dict(offset=pos-start, kind=item['r_info_type'],
                                         addend=item['r_addend'], name=name))
            if sym['st_info']['type'] == 'STT_FUNC':
                functions[sym.name] = (raw_bytes, rows)
            elif sym['st_info']['type'] == 'STT_OBJECT':
                data[sym.name] = (raw_bytes, rows)
    return functions, data


def cargo_source_hashes():
    files = list(HERE.glob('*.rs')) + [HERE/'Cargo.toml', HERE/'Cargo.lock',
        ROOT/'src/node115-base/src/l1_map.rs', ROOT/'tools/x86_115.py',
        ROOT/'tools/grow_family_panic_static.py', ROOT/'tools/fde_extents.py',
        HERE.parent/'RE-010-node115-spot-whole-call/spot_replay.py',
        HERE.parent/'RE-006-node115-whole-match-call/replay.py']
    out = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files}
    for path in SUPPORT + [VENDOR / 'indexmap-2.10.0']:
        parts = sorted((path / 'src').rglob('*.rs'))
        out[str(path / 'src')] = sha(''.join(f'{sha(f.read_bytes())}  {f}\n' for f in parts).encode())
    return out


def compile_crate(folder, threshold=400, tune=True):
    # The test build always uses the checked-in path dependencies verbatim.
    # For the object experiment explicitly keep the same helper call boundaries
    # that are visible in the node. Only the temporary copy has inlining hints.
    folder.mkdir()
    for path in SUPPORT:
        name = path.name.split('-')[0]
        subprocess.run([*RUSTC, str(path/'src/lib.rs'), '--edition=2021',
            '--crate-name', name, '--crate-type=rlib', '-Awarnings', *OPT, '-Ccodegen-units=1',
            '--remap-path-prefix='+str(path)+'='+path.name, '--out-dir', str(folder)], check=True)
    dep = folder / 'indexmap'
    shutil.copytree(VENDOR/'indexmap-2.10.0/src', dep / 'src')
    core = dep/'src/map/core.rs'
    if tune:
        lines = core.read_text(encoding="utf-8").splitlines(keepends=True)
        for needle in ('get_index_of<', 'swap_remove_full<', 'pop('):
            pos, = [n for n,line in enumerate(lines) if 'pub(crate) fn '+needle in line]
            lines[pos] = '    #[inline(never)] ' + lines[pos].lstrip()
        core.write_text(''.join(lines), encoding="utf-8")
    subprocess.run([*RUSTC, str(dep/'src/lib.rs'), '--edition=2021', '--crate-name', 'indexmap',
        '--crate-type=rlib', '-Awarnings', *OPT, '-Ccodegen-units=1', '--cfg', 'feature="std"',
        '-L', 'dependency='+str(folder), '--extern', 'hashbrown='+str(folder/'libhashbrown.rlib'),
        '--extern', 'equivalent='+str(folder/'libequivalent.rlib'),
        '--remap-path-prefix='+str(dep)+'=indexmap', '--out-dir', str(folder)], check=True)
    flags = ['--edition=2024','--crate-type=lib',*OPT,'-Ccodegen-units=8',
        '-Cllvm-args=-inline-cold-callsite-threshold=900','-Cllvm-args=-import-instr-limit=1500',
        f'-Cllvm-args=-inline-threshold={threshold}', '--emit=obj','--crate-name', 'book_unlink']
    subprocess.run([*RUSTC,str(SOURCE/'lib.rs'),*flags,'-L','dependency='+str(folder),
        '--extern','indexmap='+str(folder/'libindexmap.rlib'),'--out-dir',str(folder)],check=True)
    functions, data = read_objects(folder)
    symbol, = [s for s in functions if '11detach_core17h' in s]
    selected = [symbol, 'cancel_perp','cancel_spot']
    for name in selected:
        print(name,len(functions[name][0]),sha(functions[name][0]))
    return functions, data, symbol, dict(flags=flags, tuned=tune, core_sha256=sha(core.read_bytes()))

def bind_outside(image):
    # Both finalizers contain independent copies of the initial lookup before
    # they call detach_core. Obtain all six destinations outside either peer.
    choices = [
        (PERP, (0x23ce497,0x23ce566,0x23ce61a,0x23ce701,0x23d0459,0x23d0469)),
        (SPOT, (0x23d06c9,0x23d0798,0x23d084a,0x23d0932,0x23d25fc,0x23d260c)),
    ]
    roles = ('oid','memcmp','owners','triggers','location','bounds')
    refs = {}
    for start, sites in choices:
        ins = disassemble(raw(image,start,EXTENTS[start][0]-start),start)
        idx = {i.address:i for i in ins}
        for role, ip in zip(roles,sites):
            i = idx[ip]
            if role in ('oid','owners','triggers'):
                assert i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM
                address = i.operands[0].imm
            else:
                assert i.mnemonic == dict(memcmp='mov',location='lea',bounds='call')[role]
                address = rip(i,i.operands[-1])
            ref = refs.setdefault(role, dict(address=address,instructions=[]))
            assert ref['address'] == address
            ref['instructions'].append(encode(i))
    assert r.imports(image)[refs['memcmp']['address']] == 'memcmp'
    assert image.relative()[refs['bounds']['address']] == 0x1680cbf
    assert image.location(refs['location']['address'],image.relative())[1:] == (762,26)
    return refs


def role(field, data):
    name = field['name']
    if '12get_index_of' in name: return 'oid'
    if '10ring_calls6owners' in name: return 'owners'
    if '10ring_index' in name: return 'triggers'
    if name=='memcmp': return name
    if name.endswith('18panic_bounds_check'): return 'bounds'
    # A compiled Location is a pointer to a UTF-8 file path, a length and
    # two u32 coordinates. Keep the independently compiled suffix and coordinates.
    blob,rows = data[name]
    [row] = rows
    assert (row['offset'],row['kind'],row['addend']) == (0,1,0)
    pointer,n,line,col = struct.unpack('<QQII',blob)
    assert (pointer,line,col) == (0,762,26)
    assert data[row['name']][0][:n] == b'indexmap/src/map.rs'
    return 'location'


def relocate(body, address, fixups):
    out = bytearray(body)
    for row in fixups:
        pos = row['offset']
        assert row['addend'] == -4 and out[pos:pos+4] == bytes(4)
        struct.pack_into('<i',out,pos,row['destination']+row['addend']-(address+pos))
    return bytes(out)


def helper_checks(image, functions, data, fields, refs):
    # Keep wrapper and actual search bodies separate. Monomorphized copies of
    # VecDeque::binary_search_by are also emitted in an alloc CGU.
    out = {}
    for key in ('oid','owners','triggers'):
        symbol, = {f['name'] for f in fields if role(f,data)==key}
        addr = refs[key]['address']
        lo,hi = image.exact_fde(addr)
        expected = raw(image,addr,hi-lo)
        blob,rows = functions[symbol]
        rec = out[key] = dict(direct_symbol=symbol,direct_length=len(blob),direct_sha256=sha(blob),
            address=hex(addr),length=hi-lo,sha256=sha(expected),direct_relocations=rows)
        if key=='oid':
            assert len(rows)==8 and len(blob)==hi-lo
            assert compare(blob,expected,rows)['relocation_qualified']
            evidence = HERE.parent / 'RE-002-node115-indexmap-wave4-link'
            previous = json.loads((evidence/'linked-comparison.json').read_text(encoding="utf-8"))
            assert previous['target_sha256']==SHA
            p, = [a for a in previous['records'] if a['id'].endswith(f'{lo:x}')]
            assert p['target_body_sha256']==sha(expected)
            assert all((a['kind'],a['offset'],a['addend']) == (b['kind'],b['offset'],b['addend'])
                       for a,b in zip(rows,p['fields'],strict=True))
            assert relocate(blob,addr,p['fields']) == expected
            rec['previous_binding'] = str(evidence.relative_to(ROOT))
        else:
            # Some inline thresholds leave the owner helper as a tail call,
            # others compile the loop directly. Neither is counted as another
            # matched function. Verify an actual emitted binary-search body.
            bodies = {}
            for name, (code,fixups) in functions.items():
                if '16binary_search_by' not in name or len(code)!=len(expected):
                    continue
                if not all(r['name']=='memcmp' and r['kind']==9 for r in fixups):
                    continue
                rel = [dict(f,destination=refs['memcmp']['address']) for f in fixups]
                if relocate(code,addr,rel) == expected:
                    bodies[name] = dict(source_sha256=sha(code),relocations=rel)
            assert bodies
            if len(blob)==5 and blob[0]==0xe9:
                assert rows[0]['name'] in bodies
            rec['binary_search_bodies'] = bodies
    return out


def link_peer(body, fields, base, data, refs):
    fixed = []
    for item in fields:
        label = role(item,data)
        kind = dict(oid=4,memcmp=9,owners=4,triggers=4,location=2,bounds=9)[label]
        assert item['kind']==kind
        fixed.append(dict(item,role=label,destination=refs[label]['address']))
    assert len(fixed)==12 and all(sum(f['role']==k for f in fixed)==2 for k in refs)
    return relocate(body,base,fixed), fixed


def qualify(image, addr, original, linked, fields):
    expected = raw(image,addr,EXTENTS[addr][0]-addr)
    before = compare(original,expected,fields)
    assert before['relocation_qualified'] and not before['raw_equal']
    assert linked==expected
    damaged=[]
    for i,f in enumerate(fields):
        changed = fields.copy()
        changed[i] = dict(f,destination=f['destination']+1)
        wrong = relocate(original,addr,changed)
        assert wrong!=expected
        damaged.append(f['offset'])
    # A bit flip in *every* non-relocation byte must survive normalization.
    mask = {f['offset']+b for f in fields for b in range(4)}
    comparable = set(range(len(original)))-mask
    for i in comparable:
        corrupt = bytearray(original)
        corrupt[i] ^= 1
        assert compare(corrupt,expected,fields)['non_relocation_difference_offsets']==[i]
    return dict(unlinked=before,linked=compare(linked,expected,[]),
                bad_destinations_detected=damaged,body_controls=len(comparable))

def inventory(functions, symbol):
    result = {}
    for s in ('cancel_perp', 'cancel_spot', symbol):
        code, relocs = functions[s]
        dis = disassemble(code, 0)
        result[s] = dict(length=len(code),sha256=sha(code),instructions=len(dis),
            calls=sum(i.mnemonic=='call' for i in dis),relocations=len(relocs))
    return result


def rebuild(image,work):
    untuned,_,un_name,before=compile_crate(work/'baseline',tune=False)
    before['symbols']=inventory(untuned,un_name)
    functions,data,symbol,info = compile_crate(work/'first')
    second,other,other_name,other_info = compile_crate(work/'second')
    assert (symbol,info)==(other_name,other_info)
    assert functions==second and data==other
    info['symbols']=inventory(functions,symbol)
    inputs = cargo_source_hashes()
    body,fields = functions[symbol]
    refs = bind_outside(image)
    verified = helper_checks(image,functions,data,fields,refs)
    analysis = analyze(image)
    compilation = dict(rustc=subprocess.check_output([*RUSTC,'-vV'],text=True).splitlines(),
        source_inputs=inputs,untuned=before,selected=info,identical_builds=2)
    record = dict(issue=3915,task='RE-006',target_sha256=SHA,build=compilation,
        placement_inputs=refs,helper_checks=verified,analysis=analysis,comparisons={})
    raw_bodies = bytearray()
    placed = bytearray()
    windows, replacements = [], []
    for start, (end,_) in EXTENTS.items():
        target = analysis['functions'][hex(start)]
        name = target['symbol']
        peer = name==PEER
        compiled_name = symbol if peer else name
        code, relocs = functions[compiled_name]
        raw_rec = dict(offset=len(raw_bodies),length=len(code),sha256=sha(code),
            symbol=compiled_name,relocations=relocs)
        raw_bodies.extend(code)
        entry = record['comparisons'][hex(start)] = dict(target_length=end-start,
            target_sha256=target['sha256'],object=raw_rec)
        if peer:
            linked,fixed = link_peer(code,relocs,start,data,refs)
            entry.update(qualify(image,start,code,linked,fixed))
            entry.update(mode='raw-equal after placement',placement=fixed,placed_offset=len(placed),
                         placed_sha256=sha(linked))
            selected = linked
            offset = len(placed)
            placed.extend(selected)
            print(hex(start),'raw placed',len(linked),'unlinked',entry['unlinked']['raw_equal_bytes'],
                  'fields',len(fixed),'body controls',entry['body_controls'])
        else:
            assert len(code) != end-start
            assert sum(r['name']==symbol for r in relocs)==1
            entry.update(mode='extent-mismatch',raw_equal=False,aligned_byte_comparison=None)
            selected,offset=code,raw_rec['offset']
            print(hex(start),'extent-mismatch',len(code),end-start,'relocations',len(relocs))
        market = 'Perpetual' if start in (PERP,0x23d4140) else 'Spot'
        description = 'reciprocal peer unlink' if peer else 'cancellation finalizer'
        note = 'all 12 RELA destinations checked outside the peer windows' if peer else 'unmatched complete symbol'
        window = dict(id=f'node115-i3915-orderbook-{name.replace("_","-")}-{start:x}',
            label=f'{market} {description} ({start:#x})',component='orderbook',target='node115',
            start=start,end=end,target_body_sha256=target['sha256'],
            source_kind='first-party clean-room rebuild',
            source=dict(path=str(SOURCE/('placed.bin' if peer else 'bodies.bin')),
                encoding='binary',offset=offset,length=len(selected),body_sha256=sha(selected)),
            evidence=str(SOURCE/'comparison.json'),
            boundary_basis=f'Complete #115 .eh_frame FDE reached by direct E8 at {target["caller"]["site"]}, Rust 1.95.0 {compiled_name}, {note}.')
        if peer:
            # The registry already compares an unlinked body at each peer FDE.
            # Keep their canonical IDs in the packet, outside the new shard.
            window['id'] = f'node115-node115-book-links-exchange-copy-{start:x}'
            replacements.append(window)
        else:
            window['comparison_mode'] = 'extent-mismatch'
            windows.append(window)
    replacements.sort(key=lambda w: w['start'])
    assert {w['start'] for w in windows} == {PERP, SPOT}
    assert {w['start'] for w in replacements} == {0x23d3af0, 0x23d4140}
    record['totals']=dict(target_fdes=4,raw_placed=2,normalized_only=0,extent_mismatch=2,
        raw_placed_bytes=len(placed),unaligned_target_bytes=sum(EXTENTS[a][0]-a for a in (PERP,SPOT)),
        observed_calls=analysis['observed_sites'],all_calls=analysis['call_sites'])
    dump=lambda obj:(json.dumps(obj,indent=2,sort_keys=True)+'\n').encode()
    output = {SHARD:dump(dict(schema_version=1,windows=windows)),
              HERE/'replacements.json':dump(dict(schema_version=1,windows=replacements)),
              HERE/'comparison.json':dump(record),HERE/'bodies.bin':raw_bodies,HERE/'placed.bin':placed}
    print('Two clean object builds agree, including helper bodies and relocation records')
    print(record['totals'])
    return output


def check_registered(output):
    """Compare prior work only after the object build and peer placement."""
    folder = HERE.parent / 'RE-006-node115-book-links-exchange-copy'
    registry = ROOT / 'research/byte-windows/re-006-node115-book-links-exchange-copy.json'
    registered = json.loads(registry.read_bytes())['windows']
    old = json.loads((folder/'records.json').read_bytes())
    assert old['target_sha256'] == SHA
    bodies = (folder/'bodies.bin').read_bytes()
    report = json.loads(output[HERE/'comparison.json'])
    raw = output[HERE/'bodies.bin']
    peers = json.loads(output[HERE/'replacements.json'])['windows']
    assert len(peers) == 2
    for candidate in peers:
        active, = [w for w in registered if w['id'] == candidate['id']]
        for key in ('component', 'target', 'start', 'end', 'target_body_sha256'):
            assert active[key] == candidate[key]
        location = hex(candidate['start'])
        previous, = [row for row in old['models'] if row['address'] == location]
        linked = report['comparisons'][location]
        obj = linked['object']
        assert previous['target_body_sha256'] == linked['placed_sha256']
        assert previous['bytes'] == obj['length'] == linked['target_length']
        assert previous['body_sha256'] == obj['sha256']
        assert previous['raw_equal'] == linked['unlinked']['raw_equal_bytes']
        src, dst = previous['source_offset'], obj['offset']
        assert bodies[src:src+obj['length']] == raw[dst:dst+obj['length']]
        for prior, field in zip(previous['fields'], linked['placement'], strict=True):
            assert all(prior[k] == field[k] for k in ('kind', 'offset', 'addend'))
            assert int(prior.get('slot', prior['target']), 16) == field['destination']
        print(candidate['id'], 'canonical bounds, object and', len(previous['fields']),
              'relocation destinations agree')


def main():
    args=argparse.ArgumentParser()
    args.add_argument('--capture',action='store_true')
    args.add_argument('--check-registered', action='store_true')
    options = args.parse_args()
    capture = options.capture
    os.chdir(ROOT)
    image=x.load_image(expected=SHA)
    home=Path(os.environ.get('WORK',ROOT/'work'))
    home.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=home,prefix='book-unlinks-') as d:
        output=rebuild(image,Path(d))
    if options.check_registered:
        check_registered(output)
    for file,content in output.items():
        if capture:
            file.write_bytes(content)
        else:
            assert file.read_bytes()==content,file
        print(sha(content),file.relative_to(ROOT))


if __name__=='__main__':
    main()
