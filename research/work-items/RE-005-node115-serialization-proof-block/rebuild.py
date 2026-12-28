"""Static #115 BlockWire and CommitProof replay. No target execution."""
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
PROOF, BLOCK = 0x2831880, 0x282daa0
COPY = (9, 'memcpy', 0x64df508)
LIMITS = (2, 'anon.', 0x451270)
PREFIX = [(4, '12RawSignature', 0x2cd7830), (4, '11BlockHeader', 0x2cdc130), COPY]
FREE = [(9, '_rjem_sdallocx', 0x64df4a0), (4, '11BlockParent', 0x2780350)]
UNWIND = [(4, '6Signed', 0x2783d20), (4, '_Unwind_Resume', 0x63f0a50),
          (9, 'panic_in_cleanup', 0x64df4c0)]
EDGES = {
    PROOF: PREFIX + [(4, '2Qc', 0x2e3c2e0)] + FREE + [COPY] + UNWIND,
    BLOCK: PREFIX + [LIMITS, LIMITS, (4, '11CommitProof', PROOF),
                     (2, 'anon.', 0x5eb1b5)] + FREE + [COPY, COPY] + UNWIND,
}
DATA = {0x451270: struct.pack('<QII', 0, 0, 1),
        0x5eb1b5: b'core::option::Option<node::consensus::client_block::CommitProof>'}


def build(inline=True, units=4):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        extra = (WI/'RE-005-node115-serialization-vote-triples/tuple.rs').read_text(encoding="utf-8")
        (out/'bincode_fork.rs').write_text(rpc['fork']()+'\n'+extra, encoding="utf-8")
        signed = (rpc['W6']/'signed_wrap.rs').read_text(encoding="utf-8")
        if inline:
            signed = signed.replace('    fn decode', '    #[inline(always)]\n    fn decode')
        (out/'signed_wrap.rs').write_text(signed, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Csymbol-mangling-version=v0']
        libs = []
        for name in ('jem_shim', 'bincode_fork', 'signed_wrap'):
            edition = '2024' if name == 'jem_shim' else '2021'
            source = (rpc['W6'] if name == 'jem_shim' else out)/(name+'.rs')
            subprocess.run(flags+['--edition='+edition, '--crate-type=rlib', '-Cembed-bitcode=yes',
                                  '-Ccodegen-units=1', *libs[2:4], source], check=True, cwd=out)
            libs += ['--extern', f'{name}=lib{name}.rlib']
        subprocess.run(flags+['--edition=2021', '--emit=obj', '--crate-name=node', '-Clto=thin',
                              f'-Ccodegen-units={units}', *libs, HERE/'block.rs'], cwd=out, check=True)
        return list(frame['collect_objs'](out))


def select(funcs, a):
    key = '11CommitProofNt' if a == PROOF else '9BlockWireNt'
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
    check(addr == {PROOF: 0x23e314, BLOCK: 0x23e22c}[a] and len(raw) == 40 and
          raw[:36].hex() == header and raw[33:37] == bytes.fromhex('7f000000') and
          section(t, '.gcc_except_table')[off:off+37] == raw[:37], 'LSDA specification')
    return hex(addr)


def measure(t, funcs):
    rows, blob, helpers = [], bytearray(), {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    caller = 0x27073e0
    call, = [i for i in md.disasm(t.body(caller, t.fdes[caller]['range']), caller)
             if i.address == 0x27073ff]
    check(call.bytes[0] == 0xe8 and call.operands[0].imm == BLOCK, 'client edge')
    for a in EDGES:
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
            if kind == 2:
                raw, = [o.section(j)[off:off+n] for o in {o for o, _, _ in funcs}
                        for sym, _, j, off, n in o.syms if sym == r['symbol'] and j]
                sec = t.secs['.rodata']
                off = dest - sec['address']
                check(0 <= off and section(t, '.rodata')[off:off+len(raw)] == raw == DATA[dest],
                      'literal')
                r['literal_hex'] = raw.hex()
            if dest == PROOF:
                check(r['symbol'].removeprefix('.text.') == rows[0]['symbol'], 'proof edge')
            elif kind == 4 and token != '_Unwind_Resume':
                h = bundle['helper'](t, funcs, r['symbol'], dest)
                if 'relocations' in h:
                    expected = {0x2cd7830: [0x2cd7d90]*2, 0x2783d20: [0x64df4a0, 0x2780350]}
                    check([int(x['destination'], 16) for x in h['relocations']] == expected[dest],
                          'nested destination')
                check(helpers.setdefault(hex(dest), h) == h, 'shared helper drift')
        check([(hex(i.address), i.op_str) for i in ins if i.mnemonic == 'call' and
               i.operands[0].type == capstone.CS_OP_REG] == {
                   PROOF: [('0x28319b9', 'r12'), ('0x2831a4b', 'r12')],
                   BLOCK: [('0x282dbd1', 'r12'), ('0x282dc5a', 'r12'),
                           ('0x282ddf3', 'r14'), ('0x282de4b', 'r14')]}[a], 'memcpy calls')
        unwind = frame['extract_frame'](obj, idx)
        raw, = [obj.section(j) for j in range(len(obj.sh))
                if obj.section_name(j) == '.gcc_except_table.'+name]
        addr = exceptions(t, a, raw, unwind['lsda'])
        matches = [hex(v) for v, g in t.fdes.items() if g['range'] == len(b) and
                   compare(b, t.body(v, len(b)), rels)['relocation_qualified']]
        check(matches == [hex(a)], 'twin')
        rows.append(dict(start=hex(a), size=len(b), offset=len(blob), symbol=name, matches=matches,
                         source_sha256=sha(b), target_sha256=sha(target), relocations=rels,
                         fde=hex(f['fde']), cie_va=hex(f['cie']), lsda_va=addr, full_lsda=raw[:37].hex(),
                         asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                              for i in ins], **unwind, **metrics))
        blob.extend(b)
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=2, rows=rows, helpers=helpers,
               got=bundle['bindings'](t), caller={hex(call.address): call.bytes.hex()})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def controls(t, rec, b):
    check(measure(t, build()) == (rec, b), 'build drift')
    for inline, units, expected in [(False, 4, [743, 1015]), (True, 16, [744, 999])]:
        funcs = build(inline, units)
        sizes = []
        for a in EDGES:
            o, i, _ = select(funcs, a)
            sizes.append(len(o.section(i)))
        check(sizes == expected, 'control sizes')
        print('inline', inline, 'CGUs', units, sizes)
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
                    exceptions(t, a, raw+bytes(3), item['lsda'])
                else:
                    frame['verify_records'](dict(rec, rows=[item]), t)
            except ValueError:
                continue
            raise AssertionError('accepted '+key)
    print('two identical builds, 1744 bit flips, two truncations, eight unwind mutations rejected')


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
        key = f'node115-re005-proof-block-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = 'CommitProof Decode' if a == PROOF else 'BlockWire Decode with optional CommitProof'
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork {label} ({a:#x})",
                            source_kind='first-party clean-room rebuild',
                            toolchain_condition='ThinLTO 4 CGUs, inlined Signed decoder',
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
