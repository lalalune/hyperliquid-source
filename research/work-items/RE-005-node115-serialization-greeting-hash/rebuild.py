"""Static #115 GreetingHash replay. No target execution."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
WI = HERE.parent
ROOT = WI.parents[1]
bundle = runpy.run_path(str(WI/'RE-005-node115-serialization-signed-bundle/rebuild.py'))
frame, compare, check, sha, TARGET, SHA, rpc, section = (bundle[k] for k in
    ('frame', 'compare', 'check', 'sha', 'TARGET', 'SHA', 'rpc', 'section'))
VA = 0x582b520
VECTOR = (4, '3VecNt', 0x58253f0)
DROP = (4, '7Vectors', 0x57e26b0)
FREE = (9, '_rjem_sdallocx', 0x64df4a0)
RESUME = (4, '_Unwind_Resume', 0x63f0a50)
EDGES = {VA: [
    (4, '12bincode_forkmNt', 0x5821150), (4, '5fixed', 0x4e05c10),
    (4, '4MapsNt', 0x5ad0aa0), (2, 'anon.', 0x936686), (2, 'anon.', 0x456bb0),
    (4, '4MapsE', 0x57e5b20), VECTOR, VECTOR, FREE,
    (4, '4LastNt', 0x5434b30), DROP, DROP, RESUME, FREE, RESUME,
]}
DATA = {0x936686: b'GreetingHash', 0x456bb0: struct.pack('<QII', 0, 0, 2)}


LOW = 0x2ce1dc0
RECORD = (4, '6RecordNt', 0x2cd9710)
COPY = (9, 'memcpy', 0x64df508)
PAIR = [(2, '9SignatureNt', 0x2e3c0f0), (4, '13decode_vec_fn', 0x232cfe0)]
DROP_LOW = (4, '7Vectors', 0x2c9cbb0)
EDGES[LOW] = [
    (4, '12bincode_forkmNt', 0x2cd79c0), RECORD, (4, '4MapsNt', 0x27392f0),
    (2, 'anon.', 0x60f7b7), (2, 'anon.', 0x456bb0), (4, '4MapsE', 0x2cabdf0),
    COPY, RECORD, *PAIR, *PAIR, COPY, RECORD, COPY, (9, 'malloc', 0x64df480),
    COPY, FREE, (4, '4LastNt', 0x2941350), DROP_LOW,
    (9, 'handle_alloc_error', 0x64df490), DROP_LOW, RESUME, FREE, RESUME,
]
DATA[0x60f7b7] = b'GreetingHash'


def compile_one(a, inline=False, max_tag=2, unwrap=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        fork = rpc['fork']().replace('let mut out = [0u8; 32];',
                                     'decoder.claim_bytes_read(32)?;let mut out = [0u8; 32];')
        if not inline:
            fork = fork.replace('impl Decode for [u8; 32] {\n    #[inline]', 'impl Decode for [u8; 32] {')
        (out/'bincode_fork.rs').write_text(fork+'\n'+(HERE/'last.rs').read_text(encoding="utf-8"), encoding="utf-8")
        name = 'greeting.rs' if a == VA else 'lower.rs'
        code = (HERE/name).read_text(encoding="utf-8").replace('max: 2', f'max: {max_tag}')
        if unwrap:
            code = code.replace('        triple(d)', '        Ok(triple(d)?)')
        (out/'probe.rs').write_text(code, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Csymbol-mangling-version=v0']
        libs = []
        for name in ('jem_shim', 'bincode_fork'):
            edition = '2024' if name == 'jem_shim' else '2021'
            source = (rpc['W6'] if name == 'jem_shim' else out)/(name+'.rs')
            subprocess.run(flags+['--edition='+edition, '--crate-type=rlib', '-Cembed-bitcode=yes',
                                  '-Ccodegen-units=1', *libs[2:4], source], check=True, cwd=out)
            libs += ['--extern', f'{name}=lib{name}.rlib']
        subprocess.run(flags+['--edition=2021', '--emit=obj', '--crate-name=node', '-Clto=thin',
                              '-Ccodegen-units=16', *libs, 'probe.rs'], cwd=out, check=True)
        return list(frame['collect_objs'](out))


def build(max_tag=2):
    return {a: compile_one(a, max_tag=max_tag) for a in EDGES}


def select(funcs, a):
    key = '12GreetingHashNt'
    match, = [f for f in funcs if key in f[2] and '6Decode6decode' in f[2]]
    return match


def validate(a, b, target, rels):
    check(len(b) == len(target), 'extent')
    for r, (kind, key, dest) in zip(rels, EDGES[a], strict=True):
        off = r['offset']
        check((r['type'], r['addend'], r['width']) == (kind, -4, 4) and key in r['symbol'], 'role')
        check(b[off:off+4] == bytes(4), 'nonzero relocation')
        check(a+off+4+struct.unpack_from('<i', target, off)[0] == dest, 'binding')
    result = compare(b, target, rels)
    check(result['relocation_qualified'], 'text')
    return result


def exceptions(t, a, raw, header):
    pos = t.fdes[a]['fde']+frame['LSDA_OFF']
    addr = pos+struct.unpack_from('<i', section(t, '.eh_frame'), pos-t.secs['.eh_frame']['address'])[0]
    off = addr-t.secs['.gcc_except_table']['address']
    expected, size = (0x3d1434, 28) if a == VA else (0x278170, 36)
    check(addr == expected and len(raw) == size and raw.startswith(bytes.fromhex(header)) and
          section(t, '.gcc_except_table')[off:off+size] == raw, 'LSDA specification')
    return hex(addr)


def measure(t, builds):
    rows, blob, helpers = [], bytearray(), {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    callers = {}
    for a, funcs in builds.items():
        caller, site = (0x5821aa0, 0x5821dd9) if a == VA else (0x2ceaf00, 0x2ceaf98)
        call, = [i for i in md.disasm(t.body(caller, t.fdes[caller]['range']), caller)
                 if i.address == site]
        check(call.bytes[0] == 0xe8 and call.operands[0].imm == a, 'greeting edge')
        callers[hex(site)] = call.bytes.hex()
        obj, idx, name = select(funcs, a)
        b = obj.section(idx)
        f = t.fdes[a]
        check(len(b) == f['range'] and t.table[a] == f['fde'], 'extent')
        target = t.body(a, len(b))
        ins = list(md.disasm(target, a))
        check(sum(i.size for i in ins) == len(target), 'decode')
        refs = [i for i in ins if (i.mnemonic == 'call' and i.bytes[0] == 0xe8)
                or any(op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                       for op in i.operands)]
        rels = list(bundle['relocations'](obj, idx))
        metrics = validate(a, b, target, rels)
        for r, i, (kind, token, dest) in zip(rels, refs, EDGES[a], strict=True):
            check(i.address+i.size == a+r['offset']+4 and i.mnemonic in
                  {2: ['lea'], 4: ['call'], 9: ['call', 'mov']}[kind], 'operand location')
            r['destination'] = hex(dest)
            if dest in DATA:
                _, _, j, pos, size = obj.syms[next(ref for loc, _, _, ref in obj.rel[idx] if loc == r['offset'])]
                check(j > 0, 'missing object data')
                raw = obj.section(j)[pos:pos+size] if size else obj.section(j)[pos:]
                sec = t.secs['.rodata']
                off = dest - sec['address']
                check(0 <= off and section(t, '.rodata')[off:off+len(raw)] == raw == DATA[dest],
                      'literal')
                r['literal_hex'] = raw.hex()
            if (kind == 4 and token != '_Unwind_Resume') or dest == 0x2e3c0f0:
                h = bundle['helper'](t, funcs, r['symbol'], dest)
                if 'relocations' in h:
                    expected = {0x5434b30: [0x5821430], 0x57e26b0: [0x64df4a0]*2,
                                0x2941350: [0x2cd7ca0], 0x2c9cbb0: [0x64df4a0]*2}
                    check([int(x['destination'], 16) for x in h['relocations']] == expected[dest],
                          'nested destination')
                check(helpers.setdefault(hex(dest), h) == h, 'shared helper drift')
        array_va = 0x5821430 if a == VA else 0x2cd7ca0
        last = helpers['0x5434b30' if a == VA else '0x2941350']['relocations'][0]
        check('9read_last' in last['symbol'], 'last reader')
        array = bundle['helper'](t, funcs, last['symbol'], array_va)
        check(array.get('raw_equal') and not array['relocations'], 'array helper')
        helpers[hex(array_va)] = array
        indirect = [(i.address-a, i.op_str) for i in ins if i.mnemonic == 'call'
                    and i.operands[0].type == capstone.CS_OP_REG]
        expected = [(x, 'r14') for x in (0x788, 0x7dd, 0x815)]
        expected += [(x, 'r15') for x in (0x8a8, 0x8f3, 0x94b)]
        check(indirect == ([] if a == VA else expected), 'memcpy register calls')
        unwind = frame['extract_frame'](obj, idx)
        raw, = [obj.section(j) for j in range(len(obj.sh))
                if obj.section_name(j) == '.gcc_except_table.'+name]
        addr = exceptions(t, a, raw, unwind['lsda'])
        matches = [hex(v) for v, g in t.fdes.items() if g['range'] == len(b) and
                   compare(b, t.body(v, len(b)), rels)['relocation_qualified']]
        check(matches == [hex(a)], 'twin')
        rows.append(dict(start=hex(a), size=len(b), offset=len(blob), symbol=name, matches=matches,
                         source_sha256=sha(b), target_sha256=sha(target), relocations=rels,
                         fde=hex(f['fde']), cie_va=hex(f['cie']), lsda_va=addr, full_lsda=raw.hex(),
                         asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                              for i in ins], **unwind, **metrics))
        blob.extend(b)
    alloc = {0x64df480: (8, 0x6355830), 0x64df490: (8, 0x141e251)}
    check({p: (k, v) for p, k, v in struct.iter_unpack('<QQq', section(t, '.rela.dyn'))
           if p in alloc} == alloc, 'allocation slots')
    got = bundle['bindings'](t)
    got.update({hex(p): [k, hex(v)] for p, (k, v) in alloc.items()})
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=2, rows=rows, helpers=helpers,
               got=got, caller=callers)
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def controls(t, rec, b):
    check(measure(t, build()) == (rec, b), 'build drift')
    obj, idx, _ = select(compile_one(VA, inline=True), VA)
    size = len(obj.section(idx))
    check(size == 2038, 'inline control')
    print('inline array control', size)
    obj, idx, _ = select(compile_one(LOW, unwrap=True), LOW)
    size = len(obj.section(idx))
    check(size != 3186 or obj.section(idx) != b[1992:], 'record forwarding control')
    print('unpack and repack triple control', size)
    wrong = build(max_tag=1)
    for a, row in zip(EDGES, rec['rows'], strict=True):
        obj, idx, _ = select(wrong[a], a)
        off = row['offset']
        check(obj.section(idx) == b[off:off+row['size']], 'control text changed')
    try:
        measure(t, wrong)
    except ValueError as e:
        check(str(e) == 'literal', 'unexpected control failure '+str(e))
    else:
        raise AssertionError('accepted incorrect allowed range')
    print('identical text with wrong maximum rejected by literal check')
    for row in rec['rows']:
        a, n, off = int(row['start'], 16), row['size'], row['offset']
        target, body = t.body(a, n), b[off:off+n]
        rels = row['relocations']
        for pos in range(n+1):
            bad = bytearray(target)
            if pos == n:
                bad.pop()
            else:
                bad[pos] ^= 1
            try:
                validate(a, body, bytes(bad), rels)
            except ValueError:
                continue
            raise AssertionError('accepted mutation')
        for key in ('cie', 'program', 'lsda', 'full_lsda'):
            item = dict(row)
            raw = bytearray.fromhex(item[key])
            raw[-1 if key == 'full_lsda' else 0] ^= 1
            item[key] = raw.hex()
            try:
                if key == 'full_lsda':
                    exceptions(t, a, raw, item['lsda'])
                else:
                    frame['verify_records'](dict(rec, rows=[item]), t)
            except ValueError:
                continue
            raise AssertionError('accepted '+key)
    print('two identical builds, 5178 bit flips, two truncations, eight unwind mutations rejected')


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence = path + '/records.json'
    source = path + '/bodies.bin'
    entries = []
    old = load()['windows']
    for i, row in enumerate(rec['rows']):
        a = int(row['start'], 16)
        b = a + row['size']
        key = f'node115-re005-greeting-hash-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = ('GreetingHash Decode with outlined boxed records' if a == VA else
                 'GreetingHash Decode with inline boxed records')
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork {label} ({a:#x})",
                            source_kind='first-party clean-room rebuild',
                            toolchain_condition='ThinLTO 16 CGUs, metered 32-byte hash reader',
                            boundary_basis='Complete #115 .eh_frame FDE, CIE, CFA and LSDA verified, rustc 1.95.0 unlinked',
                            target_body_sha256=row['target_sha256'], evidence=evidence,
                            source=dict(path=source, encoding='binary', offset=row['offset'],
                                        length=row['size'], body_sha256=row['source_sha256']),
                            relocations=dict(path=evidence, pointer=['rows', i, 'relocations'])))
    print('replaced, added', upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                                           {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/TARGET).read_bytes()
    check(sha(data) == SHA, 'wrong node')
    print('RE-005 node #115', SHA, 'capstone', capstone.__version__)
    tgt = frame['Target'](data)
    rec, code = measure(tgt, build())
    for a, v in rec['helpers'].items():
        print('callee', a, 'source', v['source_size'], 'target', v['target_size'],
              'raw', v.get('raw_equal_bytes'), 'outside', v.get('equal_non_relocation_bytes'))
    for r in rec['rows']:
        print(r['start'], 'raw', r['raw_equal_bytes'], 'of', r['size'], 'unique',
              r['matches'], 'non-reloc', r['equal_non_relocation_bytes'])
    print(rec['unwind'])
    if args.controls:
        controls(tgt, rec, code)
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(code)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          code == (HERE/'bodies.bin').read_bytes(), 'committed evidence differs')
    if args.register:
        register(rec, code)


if __name__ == '__main__':
    main()
