"""RE-005 #3929. Compare three unplaced codec bodies and their unwind and data references."""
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
frame, compare, check, sha, TARGET, SHA = (bundle[k] for k in
    ('frame', 'compare', 'check', 'sha', 'TARGET', 'SHA'))
CLIENT, MAP, BODY = 0x4eff5f0, 0x5200490, 0x581d360
PACKETS = {
    CLIENT: ('node115-resolve-serialization-4eff5f0-proof', 'caller.json', '19ClientBlockWireOrTx',
             854, 0x4e49490, [0x4e49570, 0x4e495f8, 0x4e49767], 'ClientBlockWireOrTx decoder'),
    MAP: ('i3929-serialization-rebuild-peer-map-writer', 'comparison.json', 'vec_map',
          886, 0x5aaa810, [0x5aaa87a], 'peer map Vec writer'),
    BODY: ('i3929-serialization-rebuild-body9-writer', 'observations.json', '5Body9',
           2244, 0x5823210, [0x58233c9], 'nine-variant Vec writer'),
}
KINDS = {'R_X86_64_PC32': 2, 'R_X86_64_PLT32': 4, 'R_X86_64_GOTPCREL': 9}
RELATIVE = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64e4f98: 0x5a8d7c0,
            0x64df830: 0x1680c10, 0x64a3718: 0x43a956, 0x64df4a0: 0x635de30,
            0x64df4c0: 0x1680cab}


def build(a, packet, out):
    if a == CLIENT:
        out = Path(subprocess.check_output(['bash', packet/'build.sh'], cwd=ROOT, text=True).strip())/'out'
    elif a == BODY:
        runpy.run_path(str(packet/'replay.py'))['build'](out)
    else:
        for name in ('model.rs', 'probe.rs'):
            (out/name).write_bytes((packet/name).read_bytes())
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Csymbol-mangling-version=v0']
        subprocess.run(flags+['--crate-type=rlib', '--crate-name=size_model', '-Cembed-bitcode=yes',
                              '-Ccodegen-units=1', '-o', 'libsize_model.rlib', 'model.rs'], cwd=out, check=True)
        subprocess.run(flags+['--crate-name=peers', '-Clto=thin', '-Ccodegen-units=7', '-Csave-temps',
                              '--extern', 'size_model=libsize_model.rlib', '-o', 'probe', 'probe.rs'],
                       cwd=out, check=True)
    objs = [frame['Object'](p.read_bytes()) for p in sorted(out.glob('*.rcgu.o'))]
    key = PACKETS[a][2]
    (o, idx, name), = [(o, sec, name) for o in objs for name, kind, sec, val, size in o.syms
                      if kind == 2 and sec and key in name and size == len(o.section(sec)) and val == 0]
    return objs, o, idx, name


def instructions(data, a):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(data, a)}
    check(sum(i.size for i in ins.values()) == len(data), 'incomplete disassembly')
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            check(i.operands[0].imm in ins, 'branch outside instruction set')
    return ins


def symbol(objs, o, ref):
    name, _, sec, val, size = o.syms[ref]
    if not sec:
        (o, sec, val, size), = [(obj, idx, v, n) for obj in objs for s, _, idx, v, n in obj.syms
                                if s == name and idx]
    data = o.section(sec)
    return o, sec, val, data[val:val+size] if size else data[val:]


def literal(t, objs, o, ref, dest, idx, ins):
    obj, sec, val, raw = symbol(objs, o, ref)
    if dest == 0x935adc:
        check(obj is o and val == 0 and raw == bytes(36), 'table layout')
        offsets = []
        for j, (pos, kind, add, sym) in enumerate(obj.rel[sec]):
            _, _, section, value, _ = obj.syms[sym]
            check((pos, kind, section) == (4*j, 2, idx), 'table PC32')
            offsets.append(value+add-pos)
        check(len(set(offsets)) == 9 and all(BODY+k in ins for k in offsets), 'table labels')
        check(struct.pack('<9i', *(BODY+k-dest for k in offsets)) == t.data[dest:dest+36], 'table bytes')
        return dict(labels=[hex(BODY+k) for k in offsets], target_hex=t.data[dest:dest+36].hex())
    if dest == 0x64a3718:
        (off, kind, add, sym), = obj.rel[sec]
        check((off, kind, len(raw)) == (val, 1, 24) and raw[:8] == bytes(8), 'Location relocation')
        n, line, column = struct.unpack_from('<QII', raw, 8)
        path = symbol(objs, obj, sym)[3][add:add+n]
        path_va = RELATIVE[dest]
        check(len(path) == n and path == t.data[path_va:path_va+n], 'Location path')
        section = next(s for s in t.secs.values() if s['address'] <= dest < s['address']+s['size'])
        start = section['offset']+dest-section['address']
        check(raw[8:] == t.data[start+8:start+24] and (line, column) == (534, 47), 'Location')
        return dict(path=path.decode(), line=line, column=column, path_va=hex(path_va))
    expected = {0x919611: b'ClientBlockWireOrTx', 0x451270: struct.pack('<QII', 0, 0, 1),
                0x459e6c: bytes(4)}[dest]
    check(raw == expected == t.data[dest:dest+len(raw)], 'literal')
    return dict(bytes=raw.hex())


def check_body(a, b, z, rels):
    result = compare(b, z, rels)
    check(result['relocation_qualified'], 'fixed byte')
    for r in rels:
        off = r['offset']
        check(b[off:off+4] == bytes(4), 'unplaced field')
        check(a+off+4+struct.unpack_from('<i', z, off)[0] == int(r['destination'], 16), 'destination')
    return result


def measure(t, a, packet, offset, out):
    slug, filename, _, size, caller, sites, label = PACKETS[a]
    prior = json.loads((packet/filename).read_text(encoding="utf-8"))
    objs, o, idx, name = build(a, packet, out)
    b = o.section(idx)
    previous = prior['unplaced_hex'] if a == CLIENT else (packet/'compiled.hex').read_text(encoding="utf-8")
    check(b == bytes.fromhex(previous), 'compiler body drift')
    f = t.fdes[a]
    check(t.table[a] == f['fde'] and len(b) == f['range'] == size, 'extent')
    z = t.body(a, size)
    ins = instructions(z, a)
    parent = instructions(t.body(caller, t.fdes[caller]['range']), caller)
    check([pc for pc, i in parent.items() if i.bytes[0] == 0xe8 and i.mnemonic == 'call'
           and i.operands[0].imm == a] == sites, 'caller')
    refs = [i for i in ins.values() if i.mnemonic == 'call' or 'rip' in i.op_str]
    rels = list(bundle['relocations'](o, idx))
    for i, r, old, (_, _, _, ref) in zip(refs, rels, prior['relocations'], o.rel[idx], strict=True):
        kind = old.get('kind', old.get('type'))
        check((r['type'], r['offset'], r['addend']) ==
              (KINDS.get(kind, kind), old['offset'], -4), 'object relocation')
        check(r['symbol'] == (old['symbol'] or '.rodata.'+name), 'object symbol')
        check(i.address+i.size == a+r['offset']+4 and i.mnemonic == ('lea' if r['type'] == 2 else 'call')
              and (i.imm_size if r['type'] == 4 else i.disp_size) == 4, 'operand')
        r['destination'] = old.get('destination', old.get('target', old.get('target_destination')))
        dest = int(r['destination'], 16)
        if r['type'] == 2 and dest != 0x5b56950:
            r['data'] = literal(t, objs, o, ref, dest, idx, ins)
        else:
            if r['type'] == 9:
                if dest == 0x64df508:
                    check('memcpy' in r['symbol'], 'external')
                    continue
                dest = RELATIVE[dest]
            if dest == 0x63f0a50:
                check('_Unwind_Resume' in r['symbol'], 'PLT')
                continue
            n = t.fdes[dest]['range']
            r['callee'] = dict(start=hex(dest), size=n, sha256=sha(t.body(dest, n)))
    result = check_body(a, b, z, rels)
    row = dict(start=hex(a), label=label, size=size, offset=offset, symbol=name, fde=hex(f['fde']),
               caller=hex(caller), sites=list(map(hex, sites)), target_sha256=sha(z), source_sha256=sha(b),
               evidence=slug+'/'+filename, input_sha256=sha((packet/filename).read_bytes()),
               relocations=rels, **result, **frame['extract_frame'](o, idx))
    return row, b


def require_failure(operation):
    try:
        operation()
    except ValueError:
        return
    raise ValueError('accepted corruption')


def controls(t, row, b):
    a = int(row['start'], 16)
    z = bytearray(t.body(a, len(b)))
    for i in range(len(z)):
        z[i] ^= 1
        require_failure(lambda: check_body(a, b, z, row['relocations']))
        z[i] ^= 1
    require_failure(lambda: check_body(a, b[:-1], z, row['relocations']))
    for key in ('program', 'fde_range', 'lsda'):
        if row[key] is None:
            continue
        edited = dict(row)
        if key == 'fde_range':
            edited[key] -= 1
        else:
            changed = bytearray.fromhex(row[key])
            changed[0] ^= 1
            edited[key] = changed.hex()
        trial = dict(target=dict(sha256=SHA), windows=1, rows=[edited])
        require_failure(lambda: frame['verify_records'](trial, t))


def helpers(t, rows):
    """Check the current registry dynamically so later upgrades do not stale this packet."""
    from vaults_registry_i3925 import load
    registry = load()
    wanted = {int(r['callee']['start'], 16): r['callee'] for row in rows
              for r in row['relocations'] if 'callee' in r}
    check(len(wanted) == 25, 'distinct callees')

    def read(path):
        data = (ROOT/path).read_bytes()
        check(sha(data) == registry['evidence_sha256'][path], 'helper evidence')
        return data

    for w in registry['windows']:
        a = w['start']
        if w['target'] != 'node115' or a not in wanted:
            continue
        h = wanted.pop(a)
        check(w['end'] == a+h['size'] and w['target_body_sha256'] == h['sha256']
              and t.table[a] == t.fdes[a]['fde'], 'helper extent')
        src = w['source']
        b = read(src['path'])
        if src['encoding'] == 'hex':
            b = bytes.fromhex(b.decode())
        begin = src.get('offset', 0)
        b = b[begin:begin+h['size']]
        check(sha(b) == src['body_sha256'], 'helper source')
        rels = []
        if ref := w.get('relocations'):
            rels = json.loads(read(ref['path']))
            for key in ref['pointer']:
                rels = rels[key]
            if isinstance(rels, dict):
                rels = [rels]
        result = compare(b, t.body(a, len(b)), rels)
        check(result['relocation_qualified'], 'helper '+hex(a))
    check(not wanted, 'uncovered helpers '+str(wanted))


def register(rec, blob):
    from vaults_registry_i3925 import load, upsert_windows
    source = str((HERE/'bodies.bin').relative_to(ROOT))
    evidence = str((HERE/'records.json').relative_to(ROOT))
    old = load()['windows']
    entries = []
    for i, row in enumerate(rec['rows']):
        a = int(row['start'], 16)
        end = a+row['size']
        key = f'node115-re005-codec-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key
                      and w['start'] < end and a < w['end'] for w in old), 'registry overlap')
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=end,
                            label=f"bincode_fork {row['label']} ({a:#x})",
                            source_kind='first-party clean-room rebuild',
                            boundary_basis='Complete #115 FDE, caller, CIE, CFA and applicable LSDA verified, rustc 1.95.0',
                            target_body_sha256=row['target_sha256'], evidence=evidence,
                            source=dict(path=source, encoding='binary', offset=row['offset'],
                                        length=row['size'], body_sha256=row['source_sha256']),
                            relocations=dict(path=evidence, pointer=['rows', i, 'relocations'])))
    print('replaced, added', upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                                           {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = (ROOT/TARGET).read_bytes()
    check(sha(data) == SHA, 'target digest')
    t = frame['Target'](data)
    print('RE-005 #3929 Linux x86-64 #115', SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
    relas = {addr: add for addr, kind, add in struct.iter_unpack('<QQq', bundle['section'](t, '.rela.dyn'))
             if addr in RELATIVE and kind == 8}
    check(relas == RELATIVE, 'RELATIVE bindings')
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=len(PACKETS), rows=[],
               shared_slots=bundle['bindings'](t), relative={hex(a): hex(b) for a, b in RELATIVE.items()})
    blob = b''
    for a, (slug, *_) in PACKETS.items():
        packet = WI/('RE-005-'+slug)
        subprocess.run(['sha256sum', '-c', '--quiet', 'MANIFEST.sha256'], cwd=packet, check=True)

        def run():
            with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
                return measure(t, a, packet, len(blob), Path(tmp))

        row, b = run()
        check((row, b) == run(), 'repeat build differs')
        controls(t, row, b)
        rec['rows'].append(row)
        blob += b
        print(hex(a), 'FDE', row['fde'], 'raw', row['raw_equal_bytes'], '/', len(b),
              'fixed', row['equal_non_relocation_bytes'], 'fields', len(row['relocations']))
        print('rejected', len(b), 'bit flips, truncation, CFA, extent'+(' and LSDA' if row['lsda'] else ''))
    helpers(t, rec['rows'])
    print('25 distinct local FDE callees rechecked against registered comparisons')
    rec['unwind'] = frame['verify_records'](rec, t)
    print('unwind', rec['unwind'])
    for name, content in [('records.json', (json.dumps(rec, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, name+' drift')
        print(sha(content), name)
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
