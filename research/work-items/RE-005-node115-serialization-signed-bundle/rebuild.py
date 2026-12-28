"""RE-005 node #115 signed-header and shared-blob row. Static compilation only."""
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
rpc = runpy.run_path(str(WI/'RE-005-node115-serialization-rpc-response/rebuild.py'))
client = runpy.run_path(str(WI/'RE-005-node115-serialization-client-owners/rebuild.py'))
frame, compare, check, sha, TARGET, SHA = (rpc[k] for k in
    ('frame', 'compare', 'check', 'sha', 'TARGET', 'SHA'))
VA = 0x5b56660
EDGES = [
    (4, '12RawSignature', 0x5821020), (4, '11BlockHeader', 0x59d5ea0),
    (9, 'memcpy', 0x64df508), (2, '6Shared', 0x4e05f10),
    (4, '13decode_vec_fn', 0x5824c60), (9, '_rjem_sdallocx', 0x64df4a0),
    (4, '11BlockParent', 0x5b1fc50), (4, '6Signed', 0x5b10cf0),
    (4, '_Unwind_Resume', 0x63f0a50), (9, 'panic_in_cleanup', 0x64df4c0),
]


def build(direct=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        extra = (WI/'RE-005-node115-serialization-vote-triples/tuple.rs').read_text(encoding="utf-8")
        (out/'bincode_fork.rs').write_text(rpc['fork']()+'\n'+extra, encoding="utf-8")
        src = (HERE/'bundle.rs').read_text(encoding="utf-8")
        if direct:
            src = src.replace('signed: decode_signed(d)?', 'signed: Decode::decode(d)?')
        (out/'bundle.rs').write_text(src, encoding="utf-8")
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
                              '-Ccodegen-units=16', '-Adead_code', *libs, 'bundle.rs'], cwd=out, check=True)
        funcs = list(frame['collect_objs'](out))
        (o, i, name), = [f for f in funcs if '6Bundle' in f[2] and '6Decode6decode' in f[2]]
        return funcs, o, i, name


def section(t, key):
    s = t.secs[key]
    return t.data[s['offset']:s['offset']+s['size']]


def bindings(t):
    client['shared']['qc']['slots'](t)  # PLT jmp and JUMP_SLOT for _Unwind_Resume
    got = {0x64df4a0: (8, 0x635de30), 0x64df4c0: (8, 0x1680cab), 0x64df508: (7*2**32+6, 0)}
    actual = {a: (kind, value) for a, kind, value in struct.iter_unpack(
        '<QQq', section(t, '.rela.dyn')) if a in got}
    check(actual == got, 'GOT')
    name = struct.unpack_from('<I', section(t, '.dynsym'), 7*24)[0]
    check(section(t, '.dynstr').startswith(b'memcpy\0', name), 'memcpy binding')
    for dest in (0x635de30, 0x1680cab):
        check(dest in t.fdes, 'GOT target')
    return {hex(a): [kind, hex(value)] for a, (kind, value) in got.items()}


def relocations(obj, idx):
    for off, kind, add, ref in obj.rel[idx]:
        symbol, _, sec, _, _ = obj.syms[ref]
        yield dict(offset=off, type=kind, addend=add, width=4, symbol=symbol or obj.section_name(sec))


def helper(t, funcs, sym, dest):
    (obj, idx), = [(o, j) for o, j, n in funcs if n == sym.removeprefix('.text.')]
    b = obj.section(idx)
    target = t.body(dest, t.fdes[dest]['range'])
    row = dict(source_size=len(b), source_sha256=sha(b), target_size=len(target), target_sha256=sha(target))
    if len(b) == len(target):
        rels = list(relocations(obj, idx))
        for r in rels:
            off = r['offset']
            check(r['addend'] == -4 and b[off:off+4] == bytes(4), 'helper field')
            r['destination'] = hex(dest+off+4+struct.unpack_from('<i', target, off)[0])
        row.update(relocations=rels, **compare(b, target, rels))
        check(row['relocation_qualified'], 'helper mismatch')
    return row


def validate(b, target, rels):
    for r, (kind, key, dest) in zip(rels, EDGES, strict=True):
        off = r['offset']
        check((r['type'], r['addend']) == (kind, -4) and key in r['symbol'], 'role')
        check(b[off:off+4] == bytes(4), 'nonzero relocation')
        check(VA+off+4+struct.unpack_from('<i', target, off)[0] == dest, 'binding')
    result = compare(b, target, rels)
    check(result['relocation_qualified'], 'text')
    return result


def measure(t, built):
    funcs, obj, idx, name = built
    b = obj.section(idx)
    f = t.fdes[VA]
    check(len(b) == f['range'] == 748 and t.table[VA] == f['fde'], 'extent')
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
    rels = list(relocations(obj, idx))
    metrics = validate(b, target, rels)
    helpers = {}
    for r, i, (kind, key, dest) in zip(rels, refs, EDGES, strict=True):
        check(i.address+i.size == VA+r['offset']+4, 'operand location')
        r['destination'] = hex(dest)
        if kind != 9 and key != '_Unwind_Resume':
            helpers[hex(dest)] = helper(t, funcs, r['symbol'], dest)
    check([i.address for i in ins.values() if i.mnemonic == 'call' and i.op_str == 'r12']
          == [0x5b5679f, 0x5b5680e, 0x5b568b8, 0x5b568c6], 'memcpy calls')
    caller, vector = decode(0x4e05020), decode(0x5824570)
    load = caller[0x4e05081]
    check(load.bytes[:3] == bytes.fromhex('488d15') and load.address+7+load.disp == VA and
          caller[0x4e0508d].operands[0].imm == 0x5824570, 'row callback')
    check(vector[0x5824581].op_str == 'qword ptr [rsp + 0x28], rdx' and
          vector[0x58246b4].mnemonic == 'call' and vector[0x58246b4].op_str == 'qword ptr [rsp + 0x28]'
          and vector[0x582466c].operands[1].imm == 400, 'outer vector')
    dispatch = client['dispatch'](t, 0x5824c60, 0x5824c6e, 0x5824d6a)
    unwind = frame['extract_frame'](obj, idx)
    raw, = [obj.section(j) for j in range(len(obj.sh))
            if obj.section_name(j) == '.gcc_except_table.'+name]
    pos = f['fde']+frame['LSDA_OFF']
    addr = pos+struct.unpack_from('<i', section(t, '.eh_frame'), pos-t.secs['.eh_frame']['address'])[0]
    off = addr-t.secs['.gcc_except_table']['address']
    check(addr == 0x3f70c0 and len(raw) == 40 and raw[:36].hex() == unwind['lsda']
          and raw[33:37] == bytes.fromhex('7f000000') and
          section(t, '.gcc_except_table')[off:off+37] == raw[:37], 'full LSDA')
    matches = [hex(a) for a, g in t.fdes.items() if g['range'] == len(b) and
               compare(b, t.body(a, len(b)), rels)['relocation_qualified']]
    check(matches == [hex(VA)], 'twin')
    row = dict(start=hex(VA), size=len(b), offset=0, symbol=name, matches=matches,
               source_sha256=sha(b), target_sha256=sha(target), relocations=rels,
               fde=hex(f['fde']), cie_va=hex(f['cie']), lsda_va=hex(addr), full_lsda=raw[:37].hex(),
               asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                    for i in ins.values()], **unwind, **metrics)
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=1, rows=[row], helpers=helpers,
               got=bindings(t), dispatch=dispatch, caller={hex(i.address): i.bytes.hex() for i in
                   [load, caller[0x4e0508d], vector[0x5824581], vector[0x582466c], vector[0x58246b4]]})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, b


def controls(t, rec, b):
    check(measure(t, build()) == (rec, b), 'build drift')
    _, o, i, _ = build(True)
    alt = o.section(i)
    check(len(alt) != len(b), 'same extent')
    print('direct signed decode', len(alt), sha(alt))
    target = t.body(VA, len(b))
    rels = rec['rows'][0]['relocations']
    for pos in [0, len(b)-1, *(r['offset'] for r in rels)]:
        bad = bytearray(target)
        bad[pos] ^= 1
        try:
            validate(b, bytes(bad), rels)
        except ValueError as exc:
            check(str(exc) == ('text' if pos == 0 else 'binding'), 'unexpected failure')
        else:
            raise AssertionError('accepted mutation')
    print('two identical builds, two boundary and ten destination corruptions rejected')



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
        key = f'node115-re005-signed-bundle-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = 'Signed header and vector of shared byte buffers'
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork {label} ({a:#x})",
                            source_kind='first-party clean-room rebuild',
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
