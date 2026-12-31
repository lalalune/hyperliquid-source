"""Static RE-009 #3923 checks. Compile only the probe with rebuild.py."""
from pathlib import Path
import json
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-009-i3923-abci-priority-tracker-field'))
from verify_pt import SHA, Target, functions, UNITS, inspect, frame, sha, operands, require, compare

# Length, external references, direct literals, delegated fields, complete census.
SPECS = {
    'pt': (1442, 45, 'pt gpa GossipPriorityGasAuctions gpc gm pgp prp PriorityRateDelayParams d D r b a A mdb',
           'A', [0x2ce7b40, 0x5676590]),
    'blp': (1886, 54, 'blp dp du o os pmmt pmmu e pma p n bog pmdl pml ubgl ubul bwo mbs',
            'pmmu bool pmv pma r f64 f64 b bog limits limits uobc limits limits bool mbs u', [0x5674790]),
    'msc': (978, 26, 'msc apw ape tse mts nts scri', 'uts bool', [0x5677a50]),
}
LOW = dict(write_str=0x25e8750, write_map_len=0x25e7670, write_array_len=0x25e7940,
           serialize_newtype_struct=0x226f620, write_uint=0x25e9c70, collect_seq=0x22283f0,
           serialize_struct=0x226ab90, write_f64=0x25e85a0, finish_grow=0x231dc90,
           do_reserve_and_handle=0x231e050, serialize_none=0x226a420, serialize_bool=0x226a240, A=0x2ce85b0)
HIGH = dict(write_str=0x57cf860, write_map_len=0x57ce100, write_array_len=0x57ceba0,
            serialize_newtype_struct=0x52fd150, write_uint=0x57d00b0, collect_seq=0x5290590,
            serialize_struct=0x52f06e0, write_f64=0x4e380c0, finish_grow=0x5963650,
            do_reserve_and_handle=0x5963a10, serialize_none=0x52f0080, serialize_bool=0x52eff10,
            A=0x5678670, to_u8=0x57d0b20, pmmu=0x56736b0, bool=0x56783a0, pmv=0x5679530,
            pma=0x5678310, r=0x5678e40, f64=0x5678170, b=0x5678fb0, bog=0x56781f0,
            limits=0x56737a0, uobc=0x5677190, mbs=0x5673c40, u=0x5677e30, uts=0x5679bf0)
CALLERS = {
    0x2ce7b40: [(0x2c6bee0, 0x2c6c704, 0x3858)],
    0x5676590: [(0x5480950, 0x5481596, 0x3858), (0x5481900, 0x5482546, 0x43c8)],
    0x5674790: [(0x5480950, 0x5480c3b, 0x670), (0x5481900, 0x5481beb, 0x670)],
    0x5677a50: [(0x5480950, 0x5480d2d, 0xa38), (0x5481900, 0x5481cdd, 0x15a8)],
}
FOLDED = dict(pmv=0x57d00b0, r=0x5a0a380, b=0x537f140, uobc=0x5184a30, u=0x52ce4c0, uts=0x528b320)
LABELS = dict(pt='PriorityTracker', blp='BolePool', msc='LocusMisc')


def token(s):
    return s.removeprefix('.text.').split('.llvm.')[0]


def literals(paths, names):
    """Whole .rodata sections and symbols in merged fixed-width data."""
    values = {}
    for path in paths:
        raw = path.read_bytes()
        if not any(s.encode() in raw for s in names):
            continue
        with path.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                idx = sym['st_shndx']
                if not isinstance(idx, int):
                    continue
                label = sym.name
                if not label and sym['st_info']['type'] == 'STT_SECTION':
                    label = elf.get_section(idx).name
                if label not in names:
                    continue
                data = elf.get_section(idx).data()
                a = sym['st_value']
                n = sym['st_size'] or len(data)
                require(0 < n and a+n <= len(data), 'rodata extent')
                value = data[a:a+n].decode('ascii')
                require(values.setdefault(label, value) == value, 'ambiguous literal')
    require(values.keys() == names, 'missing literal')
    return values


def fields(paths, variant=''):
    result = {}
    for sym, code, refs in functions(paths, UNITS[0][2]):
        if 'rmp_serde' not in sym or len(code) < 500 or refs[0][0]['kind'] != 2:
            continue
        key = literals(paths, {refs[0][1]})[refs[0][1]]
        if key not in SPECS:
            continue
        require(key not in result, 'duplicate field')
        data = literals(paths, {n for r, n in refs if r['kind'] == 2})
        keys = [data[n] for r, n in refs if r['kind'] == 2]
        item = dict(code=code, keys=keys, slots=[r for r, _ in refs])
        result[key] = item
        if variant:
            continue
        size, count, expected, delegates, _ = SPECS[key]
        require(len(code) == size and len(refs) == count and keys == expected.split(), key)
        _, (cie, fde) = inspect(paths, sym, set())
        names = iter(delegates.split())
        roles = []
        symbols = {}
        for r, name in refs:
            if r['kind'] == 2:
                roles.append(data[name])
                continue
            if 'serialize_field17h' in name:
                role = next(names)
            else:
                role, = [x for x in (LOW.keys() | {'to_u8'}) if x+'17h' in name]
            require(symbols.setdefault(role, token(name)) == token(name), 'inconsistent helper')
            roles.append(role)
        require(next(names, None) is None, 'missing helper')
        item.update(symbol=token(sym), roles=roles, symbols=symbols, cie=cie, fde=fde)
    require(result.keys() == SPECS.keys(), f'fields {variant} {list(result)}')
    return result


def build(root):
    release = root/'target/release'
    # cargo test in the same tree also saves test-harness codegen units.
    exe, = [x for x in (release/'deps').glob('app-????????????????')
            if x.samefile(release/'app') or x.read_bytes() == (release/'app').read_bytes()]
    paths = sorted(exe.parent.glob(exe.name+'.*.rcgu.o'))
    result = fields(paths)
    helpers = {}
    for field in result.values():
        for role, stem in field['symbols'].items():
            if role in helpers:
                require(helpers[role]['symbol'] == stem, role)
                continue
            (sym, code, refs), = functions(paths, stem)
            require(token(sym) == stem, role)
            item = dict(symbol=stem, code=code.hex(), relocations=[r for r, _ in refs])
            if role in FOLDED:
                values = literals(paths, {name for r, name in refs if r['kind'] == 2})
                require(list(values.values()) == [role], 'child literal '+role)
                item['literal'] = role
            helpers[role] = item
    require(helpers.keys() == HIGH.keys(), 'helper coverage')
    inputs = {}
    for path in sorted((HERE/'probe').rglob('*')):
        if path.is_file() and 'target' not in path.relative_to(HERE).parts:
            rel = str(path.relative_to(HERE))
            expected = path.read_bytes()
            require((root/rel).read_bytes() == expected, 'different input '+rel)
            inputs[rel] = sha(expected)
    return result, helpers, inputs


def check_callers(t, addr):
    witnesses = []
    for parent, arg, offset in CALLERS[addr]:
        insns = t.disassemble(parent, t.body(parent))
        lea, = [i for i in insns if i.address == arg]
        reg = 'r14' if parent == 0x2c6bee0 else 'r15'
        require(lea.mnemonic == 'lea' and lea.op_str == f'rdx, [{reg} + {offset:#x}]', 'caller field')
        site = arg + 13
        calls = operands(insns, parent, t.fdes[parent]['end'])
        require(any(i.address == site and i.mnemonic == 'call' and d == addr for i, d in calls.values()), 'caller')
        witnesses.append(dict(parent=parent, argument=arg, field_offset=offset, site=site,
                              bytes=t.read(arg, site+5-arg).hex()))
    return witnesses


def verify_frame(t, addr, cie, fde):
    row = t.fdes[addr]
    adjusted = bytearray(fde)
    struct.pack_into('<Ii', adjusted, 4, row['fde']+4-row['cie'], addr-row['fde']-8)
    require(cie == frame(t.read, row['cie']) and fde[8:12] == bytes(4)
            and adjusted == frame(t.read, row['fde']) and row['lsda'] is None, 'CIE/FDE')
    return adjusted.hex()


def child(t, role, dest, obj):
    native = t.body(dest)
    src = bytes.fromhex(obj['code'])
    rel = obj['relocations']
    cmp = compare(src, native, rel) if len(src) == len(native) else None
    row = dict(role=role, start=dest, length=len(native), source_length=len(src),
               native_sha256=sha(native), comparison=cmp)
    if 'serialize_field17h' in obj['symbol']:
        require(cmp and cmp['relocation_qualified'], 'delegated field '+role)
    if role in FOLDED:
        ext = operands(t.disassemble(dest, native), dest, dest+len(native))
        require(list(ext) == [r['offset'] for r in rel], 'child slots')
        (lea, literal), (call, writer), (jump, inner) = ext.values()
        require(lea.mnemonic == 'lea' and t.read(literal, len(role)) == role.encode() and
                call.mnemonic == 'call' and writer == HIGH['write_str'] and
                jump.mnemonic in ('call', 'jmp') and inner == FOLDED[role], 'folded field '+role)
        row.update(literal=literal, writer=writer, inner=inner)
    return row


def bind(t, addr, obj, native, helpers, children):
    code, slots = obj['code'], obj['slots']
    end = addr + len(code)
    edges = operands(t.disassemble(addr, native), addr, end)
    require(list(edges) == [r['offset'] for r in slots], 'external fields')
    result = []
    for r, role in zip(slots, obj['roles'], strict=True):
        off = r['offset']
        i, dest = edges[off]
        require(r['width'] == 4 and r['addend'] == -4 and code[off:off+4] == bytes(4)
                and struct.unpack_from('<i', native, off)[0] == dest-addr-off-4, 'PC relative field')
        if r['kind'] == 2:
            require(i.mnemonic == 'lea' and t.section(dest)['name'] == '.rodata'
                    and t.read(dest, len(role)) == role.encode(), 'data '+role)
        else:
            require(r['kind'] == 4 and i.mnemonic == 'call' and
                    (LOW if addr == 0x2ce7b40 else HIGH)[role] == dest, 'call '+role)
            if dest not in children:
                children[dest] = child(t, role, dest, helpers[role])
            require(children[dest]['role'] == role, 'aliased helper')
        result.append(dict(offset=off, site=i.address, destination=dest, role=role))
        altered = bytearray(native)
        altered[off] ^= 1
        require(compare(code, altered, slots)['relocation_qualified'] and
                operands(t.disassemble(addr, bytes(altered)), addr, end)[off][1] != dest, 'operand control')
    return result


def controls(t, root, objects):
    results = {}
    changed = dict(mdb='bad', scri='flag', pma='amt')
    for variant in ('keys', 'shape'):
        items = fields(sorted((root/variant).glob('app-*.rcgu.o')), variant)
        for key, obj in items.items():
            orig = objects[key]
            code = obj['code']
            actual = t.body(SPECS[key][4][0])
            ok = len(code) == len(actual) and compare(code, actual, obj['slots'])['relocation_qualified']
            if variant == 'keys':
                require(ok and obj['slots'] == orig['slots'] and obj['keys'] != orig['keys'] and
                        obj['keys'] == [changed.get(k, k) for k in orig['keys']], 'wrong key control')
            else:
                require(not ok, 'structural control')
            print(variant, key, len(code), 'mask passes', ok)
            results[variant+'_'+key] = dict(code=code.hex(), keys=obj['keys'], relocations=obj['slots'], mask_passes=ok)
    return results


def mutations(code, native, slots):
    masked = {r['offset']+j for r in slots for j in range(4)}
    for pos in range(len(native)):
        if pos in masked:
            continue
        bad = bytearray(native)
        bad[pos] ^= 1
        require(not compare(code, bad, slots)['relocation_qualified'], 'fixed bit control')
    for bad in (native[:-1], native+b'\0'):
        try:
            compare(code, bad, slots)
        except ValueError as e:
            require('extent' in str(e), 'wrong exception')
        else:
            raise ValueError('extent control')


def registration(records):
    prefix = str(HERE.relative_to(ROOT))+'/'
    path = prefix+'records.json'
    windows = []
    for i, rec in enumerate(records):
        key, a = rec['key'], rec['start']
        source = dict(path=prefix+'bodies.bin', encoding='binary', offset=rec['source_offset'],
                      length=rec['end']-a, body_sha256=rec['source_body_sha256'])
        windows.append(dict(id=f'node115-abci-checkpoint-{key}-{a:x}', target='node115', component='abci',
                            label=f'ABCI rmp_serde checkpoint {key} field for {LABELS[key]} ({a:#x})',
                            start=a, end=rec['end'], target_body_sha256=rec['target_body_sha256'],
                            source=source, source_kind='first-party clean-room rebuild',
                            boundary_basis='Complete #115 FDE, matching CIE and CFI, whole post-ThinLTO STT_FUNC, caller and field key',
                            evidence=path, relocations=dict(path=path, pointer=['records', i, 'relocations'])))
    return dict(schema_version=1, windows=windows)


def run(out, save=False):
    print('RE-009 #3923 node #115', SHA)
    t = Target()
    require((out/'first').resolve() != (out/'second').resolve(), 'same root')
    objects, helpers, inputs = build(out/'first')
    other, others, inputs2 = build(out/'second')
    require(helpers == others and inputs == inputs2, 'build drift')
    records, blob, children = [], b'', {}
    for key, (size, count, _, _, targets) in SPECS.items():
        obj = objects[key]
        code, slots = obj['code'], obj['slots']
        require(dict(other[key], fde=obj['fde']) == obj, 'field drift '+key)
        hits = sorted(a for a, row in t.fdes.items() if row['end'] == a+size and
                      compare(code, t.body(a), slots)['relocation_qualified'])
        require(hits == targets, 'same-length FDE census '+key)
        print(key, sha(code), 'census', [hex(x) for x in hits])
        for a in targets:
            native = t.body(a)
            result = compare(code, native, slots)
            mutations(code, native, slots)
            verify_frame(t, a, other[key]['cie'], other[key]['fde'])
            actual = verify_frame(t, a, obj['cie'], obj['fde'])
            bindings = bind(t, a, obj, native, helpers, children)
            result_row = dict(key=key, start=a, end=a+size, symbol=obj['symbol'], source_offset=len(blob),
                              source_body_sha256=sha(code), target_body_sha256=sha(native), target=native.hex(),
                              comparison=result, relocations=slots, bindings=bindings, callers=check_callers(t, a),
                              frame=t.fdes[a], cie=obj['cie'].hex(), object_fde=obj['fde'].hex(), target_fde=actual)
            records.append(result_row)
            print(hex(a), size, 'raw', result['raw_equal_bytes'], 'fixed', result['non_relocation_bytes'],
                  'operands', count, 'CIE/FDE', len(obj['cie']), len(obj['fde']), 'all controls passed')
        blob += code
    require(children.keys() == set(LOW.values()) | set(HIGH.values()), 'child coverage')
    for a, x in sorted(children.items()):
        c = x['comparison']
        print(hex(a), x['role'], x['source_length'], x['length'], 'match' if c and c['relocation_qualified'] else 'different')
    doc = dict(node115=SHA, inputs=inputs, records=records, helpers=helpers,
               children=list(children.values()), controls=controls(t, out/'first', objects))
    file = HERE/'records.json'
    shard = ROOT/'research/byte-windows/abci-checkpoint-fields.json'
    outputs = [(HERE/'bodies.bin', blob), (file, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()),
               (shard, (json.dumps(registration(records), indent=2, sort_keys=True)+'\n').encode())]
    for path, content in outputs:
        if save:
            path.write_bytes(content)
        saved = path.read_bytes()
        if path == file:
            captured = json.loads(saved)
            for before, new in zip(captured['records'], records, strict=True):
                # The CIE pointer depends on the enclosing object section.
                verify_frame(t, before['start'], bytes.fromhex(before['cie']), bytes.fromhex(before['object_fde']))
                before['object_fde'] = new['object_fde']
            require(captured == doc, 'replay')
        else:
            require(saved == content, path.name)
        print(sha(saved), path.name)


if __name__ == '__main__':
    run(Path(sys.argv[1]), sys.argv[2:] == ['--save'])
