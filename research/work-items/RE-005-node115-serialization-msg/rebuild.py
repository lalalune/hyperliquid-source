"""RE-005, #115 Msg reader. Static object and exception table comparison."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
WI = HERE.parent
ROOT = WI.parents[1]
SIGNED = WI/'RE-005-node115-serialization-signed-rows'
sys.path.insert(0, str(SIGNED))
signed = runpy.run_path(str(SIGNED/'rebuild.py'))
sys.path.pop(0)
bundle = signed['bundle']
frame, compare, check, sha, TARGET, SHA, rpc, section = (bundle[k] for k in
    ('frame', 'compare', 'check', 'sha', 'TARGET', 'SHA', 'rpc', 'section'))
VA, TABLE = 0x2b6aea0, 0x604ba4
SIG = (4, '12RawSignature', 0x2cd7830)
EDGES = [
    (4, '12bincode_forkAhj14_', 0x2cd7d20), (4, '12bincode_forkmNt', 0x2cd79c0),
    (2, '.rodata._R', TABLE), (2, '12bincode_forkhNt', 0x232b1b0),
    (4, '12decode_bytes', 0x232bd60), (9, 'malloc', 0x64df480),
    SIG, (4, '5OuterNt', 0x2e41ae0), SIG, (4, '6HeaderNt', 0x2cdc130), SIG,
    (2, 'anon.', 0x606c77), (2, 'anon.', 0x451c60), (4, '7TimeoutNt', 0x2e3c6c0),
    (4, '5PulseNt', 0x2706b60), (4, '3TwoNt', 0x2706fa0), (4, '10RecordHashNt', 0x2e41660),
    (9, 'handle_alloc_error', 0x64df490), (9, '_rjem_sdallocx', 0x64df4a0),
    (4, '_Unwind_Resume', 0x63f0a50),
]
DATA = {0x606c77: b'Msg', 0x451c60: struct.pack('<QII', 0, 0, 6)}
CASES = [0x2b6af4a, 0x2b6b20c, 0x2b6b104, 0x2b6b1b2, 0x2b6b06d, 0x2b6b2c9, 0x2b6b30f]


def library():
    # Specialize the existing #115 byte-vector probe, retaining its callback ABI.
    fork = signed['library']().replace('pub trait Reader {',
        'pub trait Reader {fn remaining_len(&self)->usize;')
    impl = "Reader for SliceReader<'storage> {"
    fork = fork.replace(impl, impl+'fn remaining_len(&self)->usize{self.slice.len()}')
    return fork[:fork.index('pub fn decode_vec_fn')] + """
pub fn decode_bytes<D: Decoder>(d: &mut D, _element: fn(&mut D) -> Result<u8, DecodeError>)
    -> Result<Vec<u8>, DecodeError> {
    let n = decode_slice_len(d)?;
    d.claim_container_read::<u8>(n)?;
    if n > d.reader().remaining_len() {
        return Err(DecodeError::InvalidBytesLength);
    }
    let mut buf = vec![0; n];
    d.reader().read(&mut buf)?;
    Ok(buf)
}
""" + fork[fork.index('impl Decode for u8 {'):]


def build(control=None, *, source=None, fork=None):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        (out/'bincode_fork.rs').write_text(library() if fork is None else fork, encoding="utf-8")
        src = (HERE/'msg.rs').read_text(encoding="utf-8") if source is None else source
        if control == 'range':
            src = src.replace('max: 6', 'max: 5')
        elif control == 'signature':
            start = src.index('let x = match RawSignature')
            src = src[:start] + 'let x = RawSignature::decode(d)?;\n' + src[src.index('        Ok(Self {', start):]
        elif control == 'order':
            src = src.replace('5 => Ok(Self::Beat', '6 => Ok(Self::Beat').replace('6 => Ok(Self::Two', '5 => Ok(Self::Two')
        (out/'probe.rs').write_text(src, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Csymbol-mangling-version=v0']
        libs = []
        for name in ('jem_shim', 'bincode_fork', 'signed_wrap'):
            edition = '2024' if name == 'jem_shim' else '2021'
            source = (out if name == 'bincode_fork' else rpc['W6'])/(name+'.rs')
            subprocess.run(flags+['--edition='+edition, '--crate-type=rlib', '-Cembed-bitcode=yes',
                                  '-Ccodegen-units=1', *libs[2:4], source], check=True, cwd=out)
            libs += ['--extern', f'{name}=lib{name}.rlib']
        subprocess.run(flags+['--edition=2021', '--emit=obj', '--crate-name=node', '-Clto=thin',
                              '-Ccodegen-units=16', '-Adead_code', *libs, 'probe.rs'], cwd=out, check=True)
        funcs = list(frame['collect_objs'](out))
        (o, i, name), = [f for f in funcs if '6Packet' in f[2] and '6Decode6decode' in f[2]]
        return funcs, o, i, name


def validate(b, target, rels, edges=EDGES):
    check(len(b) == len(target) == 3145, 'extent')
    for r, (kind, key, dest) in zip(rels, edges, strict=True):
        off = r['offset']
        check((r['type'], r['addend']) == (kind, -4) and key in r['symbol'], 'role')
        check(b[off:off+4] == bytes(4), 'nonzero relocation')
        check(VA+off+4+struct.unpack_from('<i', target, off)[0] == dest, 'binding')
    result = compare(b, target, rels)
    check(result['relocation_qualified'], 'text')
    return result


def signed_payload(md, funcs, symbol, dest, target_ins):
    # Link the Msg call symbol to a concrete body and follow each result,
    # including every early return, in that same compilation.
    obj, idx, _ = next(f for f in funcs if f[2] == symbol.removeprefix('.text.'))
    raw = obj.section(idx)
    code = {i.address: i for i in md.disasm(raw, 0)}
    check(sum(i.size for i in code.values()) == len(raw), 'signed coverage')
    seq = signed['PARENTS'][dest][1]
    symbols = {**{a: spec[0] for a, spec in signed['SPECS'].items()},
               signed['SIGNED']: '17varint_decode_i64', signed['OPTION']: '6OptionNt'}
    rels = list(bundle['relocations'](obj, idx))
    local = [i for i in code.values() if i.mnemonic == 'call']
    calls = [i for i in target_ins.values() if i.mnemonic == 'call']
    for r, i, j, role in zip(rels, calls, local, seq, strict=True):
        a = signed['ROLES'][role]
        check(i.bytes[0] == 0xe8 and i.operands[0].imm == a, 'signed destination')
        check(j.bytes == bytes.fromhex('e800000000') and r['offset'] == j.address+1
              and (r['type'], r['addend']) == (4, -4) and symbols[a] in r['symbol'],
              'signed role')
        r.update(role=role, destination=hex(a), target_site=hex(i.address))
    return dict(source_hex=raw.hex(), calls=rels, stores=[list(x) for x in signed['STORES'][seq]],
                source_paths=signed['paths'](code, seq), target_paths=signed['paths'](target_ins, seq))


def measure(t, built, edges=EDGES):
    funcs, obj, idx, name = built
    b = obj.section(idx)
    f = t.fdes[VA]
    check(len(b) == f['range'] == 3145 and t.table[VA] == f['fde'], 'extent')
    target = t.body(VA, len(b))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(start):
        size = t.fdes[start]['range']
        ins = {i.address: i for i in md.disasm(t.body(start, size), start)}
        check(sum(i.size for i in ins.values()) == size, 'decode')
        return ins

    ins = decode(VA)
    refs = [i for i in ins.values() if (i.mnemonic == 'call' and i.bytes[0] == 0xe8)
            or any(op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                   for op in i.operands)]
    rels = list(bundle['relocations'](obj, idx))
    metrics = validate(b, target, rels, edges)
    helpers = {}
    for r, i, (kind, key, dest) in zip(rels, refs, edges, strict=True):
        check(i.address+i.size == VA+r['offset']+4, 'operand location')
        r['destination'] = hex(dest)
        if dest in DATA or dest == TABLE:
            ref, = [j for off, _, _, j in obj.rel[idx] if off == r['offset']]
            _, _, j, pos, size = obj.syms[ref]
            check(j > 0 and i.mnemonic == 'lea', 'data symbol')
            raw = obj.section(j)[pos:pos+size] if size else obj.section(j)[pos:]
            off = dest-t.secs['.rodata']['address']
            check(off >= 0, 'data address')
            data = section(t, '.rodata')[off:off+len(raw)]
            if dest == TABLE:
                check(raw == bytes(28) and obj.section_name(j) == '.rodata.'+name, 'table')
                dispatch = []
                for index, (loc, ty, add, sym) in enumerate(obj.rel[j]):
                    check(loc == 4*index and ty == 2 and obj.syms[sym][2:] == (idx, 0, 0),
                          'table relocation')
                    entry = VA+add-loc
                    check(entry in ins and entry == TABLE+struct.unpack_from('<i', data, loc)[0],
                          'dispatch')
                    dispatch.append(dict(tag=index, offset=loc, type=ty, addend=add, entry=hex(entry)))
                check([int(x['entry'], 16) for x in dispatch] == CASES, 'case order')
            else:
                check(data == raw == DATA[dest], 'literal')
            r['data_hex'] = data.hex()
        elif (kind == 4 and key != '_Unwind_Resume') or dest == 0x232b1b0:
            h = bundle['helper'](t, funcs, r['symbol'], dest)
            if dest in signed['PARENTS']:
                h['flow'] = signed_payload(md, funcs, r['symbol'], dest, decode(dest))
            if 'relocations' in h:
                expected = {0x2cd7d20: [], 0x232b1b0: [], 0x2cd7830: [0x2cd7d90]*2,
                            0x2cd79c0: [0x60be7c, 0x64e7f70] + [0x64e7f78]*3}
                if dest in signed['PARENTS']:
                    roles = signed['PARENTS'][dest][1]
                    expected[dest] = [signed['ROLES'][role] for role in roles]
                check([int(x['destination'], 16) for x in h['relocations']] == expected[dest],
                      'nested edge')
            check(helpers.setdefault(hex(dest), h) == h, 'inconsistent signature')
    check(ins[0x2b6af30].operands[1].imm == 6 and ins[0x2b6af34].mnemonic == 'ja' and
          ins[0x2b6af34].operands[0].imm == 0x2b6b1f0 and
          ins[0x2b6af48].op_str == 'rcx', 'dispatch guard')
    caller = decode(0x27005e0)[0x27006cc]
    check(caller.bytes[0] == 0xe8 and caller.operands[0].imm == VA, 'caller')
    unwind = frame['extract_frame'](obj, idx)
    raw, = [obj.section(j) for j in range(len(obj.sh))
            if obj.section_name(j) == '.gcc_except_table.'+name]
    pos = f['fde']+frame['LSDA_OFF']
    addr = pos+struct.unpack_from('<i', section(t, '.eh_frame'), pos-t.secs['.eh_frame']['address'])[0]
    off = addr-t.secs['.gcc_except_table']['address']
    check(addr == 0x2693c0 and len(raw) == 20 and raw.hex() == unwind['lsda']
          and section(t, '.gcc_except_table')[off:off+20] == raw, 'full LSDA')
    matches = [hex(a) for a, g in t.fdes.items() if g['range'] == len(b) and
               compare(b, t.body(a, len(b)), rels)['relocation_qualified']]
    check(matches == [hex(VA)], 'twin')
    row = dict(start=hex(VA), size=len(b), offset=0, symbol=name, matches=matches,
               source_sha256=sha(b), target_sha256=sha(target), relocations=rels,
               fde=hex(f['fde']), cie_va=hex(f['cie']), lsda_va=hex(addr),
               asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                    for i in ins.values()], **unwind, **metrics)
    got = bundle['bindings'](t)
    slots = {0x64df480: (8, 0x6355830), 0x64df490: (8, 0x141e251),
             0x64e7f70: (8, 0x5822490), 0x64e7f78: (8, 0x5822700)}
    check({p: (k, v) for p, k, v in struct.iter_unpack('<QQq', section(t, '.rela.dyn'))
           if p in slots} == slots, 'slot binding')
    got.update({hex(p): [k, hex(v)] for p, (k, v) in slots.items()})
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=1, rows=[row], helpers=helpers,
               got=got, dispatch=dispatch, caller={hex(caller.address): caller.bytes.hex()})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, b


def controls(t, rec, body):
    check(measure(t, build()) == (rec, body), 'build drift')
    row = rec['rows'][0]
    rels = row['relocations']
    target = t.body(VA, len(body))
    _, o, j, _ = build('signature')
    alt = compare(o.section(j), target, list(bundle['relocations'](o, j)))
    check(len(alt['non_relocation_difference_offsets']) == 11, 'signature control')
    print('signature ? syntax outside-field differences', alt['non_relocation_difference_offsets'])
    wrong = build('range')
    check(wrong[1].section(wrong[2]) == body, 'range changed code')
    try:
        measure(t, wrong)
    except ValueError as e:
        check(str(e) == 'literal', 'unexpected range failure')
    else:
        raise AssertionError('accepted wrong range')
    print('identical text with wrong maximum rejected')
    swapped = build('order')
    try:
        measure(t, swapped)
    except ValueError as e:
        print('swapped tags 5 and 6 rejected by', e)
    else:
        raise AssertionError('accepted swapped tags')
    funcs, obj, idx, name = build()
    table, = [j for j in range(len(obj.sh)) if obj.section_name(j) == '.rodata.'+name]
    for n, item in enumerate(obj.rel[table]):
        loc, ty, add, sym = item
        obj.rel[table][n] = (loc, ty, add+1, sym)
        try:
            measure(t, (funcs, obj, idx, name))
        except ValueError as e:
            check(str(e) == 'dispatch', 'wrong table control')
        else:
            raise AssertionError('accepted altered displacement')
        obj.rel[table][n] = item
    for pos in range(len(body)+1):
        corrupt = bytearray(target)
        if pos == len(body):
            corrupt.pop()
        else:
            corrupt[pos] ^= 1
        try:
            validate(body, bytes(corrupt), rels)
        except ValueError:
            continue
        raise AssertionError('accepted changed code')
    for key in ('cie', 'program', 'lsda'):
        bad = dict(row)
        data = bytearray.fromhex(row[key])
        data[0] ^= 1
        bad[key] = data.hex()
        try:
            frame['verify_records'](dict(rec, rows=[bad]), t)
        except ValueError:
            continue
        raise AssertionError('accepted '+key)
    print('two builds identical, 3145 bit flips, truncation, seven table and three unwind mutations rejected')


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
        key = f'node115-re005-msg-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = 'address and seven-tag Msg Decode'
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork {label} ({a:#x})",
                            source_kind='first-party clean-room rebuild',
                            toolchain_condition='ThinLTO 16 CGUs, explicit signature error propagation',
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
        if 'flow' in v:
            print('signed payload paths', len(v['flow']['source_paths']), len(v['flow']['target_paths']))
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
