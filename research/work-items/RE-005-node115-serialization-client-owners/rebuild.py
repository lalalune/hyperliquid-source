"""Static comparison of the two node #115 ClientBlocks ownership boundaries."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
shared = runpy.run_path(str(HERE.parent/'RE-005-node115-serialization-shared-blob/rebuild.py'))
base, frame, compare, check, sha, extract, SHA = (
    shared[k] for k in ('base', 'frame', 'compare', 'check', 'sha', 'extract', 'SHA'))
CLIENT, ADAPTER = 0x4fbad90, 0x5ab7f10
COPY = (9, 'memcpy', 0x64df508)
ALLOC = (9, '_rjem_malloc', 0x64df480)
OOM = (9, 'handle_alloc_error', 0x64df490)
SLOW = (9, '5BlockE9drop_slow', 0x64e4f98)
PANIC = (9, 'panic_in_cleanup', 0x64df4c0)
GOT = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64e4f98: 0x5a8d7c0, 0x64df4c0: 0x1680cab}
EDGES = {
    CLIENT: [(4, '5block', 0x4fb7760), COPY, ALLOC, COPY, (2, '6attach', 0x4e04e90),
             (4, '8read_vec', 0x5824840), ALLOC, SLOW, OOM, OOM,
             (4, '8ArcInner', 0x5a437d0), SLOW, PANIC, PANIC,
             (4, '5Block', 0x5a50110), shared['prior']['RESUME'], PANIC],
    ADAPTER: [(4, '6client', CLIENT)],
}


def build(lib, negative=False):
    attachment = shared['ATTACH'].read_bytes()
    check(sha(attachment) == '2084794e58f2f444e7c3355cc9ba1eb2c4fa947b5ea79ad972ac336b59988996',
          'attachment input')
    definitions = attachment.decode().split('type Callback', 1)[1].split('#[global_allocator]')[0]
    unit = (HERE/'client.rs').read_text(encoding="utf-8").replace('mod vecs {', 'type Callback' + definitions + 'mod vecs {')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        tmp = Path(directory)
        (tmp/'client.rs').write_text(unit, encoding="utf-8")
        cmd = ['rustc', '+1.95.0', *base['FLAGS']]
        subprocess.run(cmd + ['--crate-name=bincode_fork', '--crate-type=rlib',
                              '-Cembed-bitcode=yes', base['FORK']], cwd=tmp, check=True)
        opts = ['--extern', 'bincode_fork=libbincode_fork.rlib', '-Zshare-generics=yes']
        env = dict(os.environ, RUSTC_BOOTSTRAP='data,node')
        subprocess.run(cmd + ['--crate-name=data', '--crate-type=rlib', '-Cembed-bitcode=yes',
                              *opts, HERE/'layout.rs'], cwd=tmp, check=True, env=env)
        cfg = ['--cfg', 'inline_vector'] if negative else []
        subprocess.run(cmd + ['--crate-name=node', '--crate-type=bin', '--emit=obj',
                              '-Crelocation-model=pie', '-Clto=thin', '-Ccodegen-units=16',
                              *opts, '--extern', 'data=libdata.rlib', '--extern',
                              f'tikv_jemallocator={lib}', f'-Ldependency={lib.parent}',
                              *cfg, 'client.rs'], cwd=tmp, check=True, env=env)
        funcs = frame['collect_objs'](tmp)
        client = extract(funcs, '6client')
        if negative:
            return len(client[0])
        # The previous parser ends at the type table base. Filter -1 also
        # consumes the zero at that base (empty exception specification).
        obj, = [o for o, _, sym in funcs if sym == client[1]]
        section, = [i for i in range(len(obj.sh))
                    if obj.section_name(i) == '.gcc_except_table.' + client[1]]
        raw = obj.section(section)
        check(len(raw) == 64 and raw[:60].hex() == client[3]['lsda'], 'LSDA section')
        client[3]['full_lsda'] = raw[:61].hex()
        adapter = extract(funcs, '7adapter')
        check(adapter[2][0]['symbol'] == client[1], 'adapter binding')
        gaps = {}
        for index in (0, 4, 5, 10, 14):
            sym = client[2][index]['symbol']
            (obj, idx, _), = [f for f in funcs if f[2] == sym]
            va = EDGES[CLIENT][index][2]
            gaps[hex(va)] = dict(symbol=sym, source_hex=obj.section(idx).hex())
        return {CLIENT: client, ADAPTER: adapter}, gaps


def validate(va, body, target, rels):
    check(len(body) == len(target), 'extent')
    for r, (kind, token, dest) in zip(rels, EDGES[va], strict=True):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        check((r['type'], r['width'], r['addend']) == (kind, 4, -4) and token in r['symbol'], token)
        check(body[i-len(op):i+4] == op + bytes(4), 'unlinked instruction')
        check(va + i + 4 + struct.unpack_from('<i', target, i)[0] == dest, 'destination')
    metrics = compare(body, target, rels)
    check(metrics['relocation_qualified'], 'unmasked mismatch')
    return metrics


def dispatch(t, start, saved, call):
    md = base['capstone']
    decoder = md.Cs(md.CS_ARCH_X86, md.CS_MODE_64)
    decoder.detail = True
    body = t.body(start, t.fdes[start]['range'])
    ins = {i.address: i for i in decoder.disasm(body, start)}
    check(ins[saved].mnemonic == 'mov' and ins[saved].op_str == 'r14, rdx', 'save')
    check(ins[call].mnemonic == 'call' and ins[call].op_str == 'r14', 'dispatch')
    for pc, op in ins.items():
        if saved < pc < call:
            check(not set(op.regs_access()[1]).intersection(
                {md.x86.X86_REG_R14, md.x86.X86_REG_R14D, md.x86.X86_REG_R14W,
                 md.x86.X86_REG_R14B}), 'callback clobber')
    return [hex(start), hex(saved), hex(call)]


def check_lsda(t, full):
    eh, table = t.secs['.eh_frame'], t.secs['.gcc_except_table']
    ptr = t.fdes[CLIENT]['fde'] + frame['LSDA_OFF']
    va = ptr + struct.unpack_from('<i', t.data, ptr - eh['address'] + eh['offset'])[0]
    pos = va - table['address'] + table['offset']
    check(va == 0x386924 and len(full) == 61 and full[57:] == bytes.fromhex('7f000000')
          and full == t.data[pos:pos+61], 'exception specification')
    return hex(va)


def report(t, built, gaps):
    gaps = {k: dict(v) for k, v in gaps.items()}
    shared['qc']['slots'](t)
    section = t.secs['.rela.dyn']
    dyn = {a: (typ, dest) for a, typ, dest in struct.iter_unpack(
        '<QQq', t.data[section['offset']:section['offset'] + section['size']]) if a in GOT or a == 0x64df508}
    for slot, destination in GOT.items():
        check(dyn[slot] == (8, destination), 'GOT resolution')
    check(dyn[0x64df508] == ((7 << 32) | 6, 0), 'GLOB_DAT')
    name = struct.unpack_from('<I', t.data, t.secs['.dynsym']['offset'] + 7 * 24)[0]
    check(t.data[t.secs['.dynstr']['offset'] + name:].startswith(b'memcpy\0'), 'memcpy')
    caller = 0x5aac7c0
    body = t.body(caller, t.fdes[caller]['range'])
    view = body[0x5aac96c-caller:0x5aac97e-caller]
    check(view[:3] == bytes.fromhex('488d15') and
          0x5aac973 + struct.unpack_from('<i', view, 3)[0] == ADAPTER and
          view[7:14] == bytes.fromhex('4889e74c89f6e8') and
          base['calls'](body, caller)[0x5aac979] == 0x5824f20, 'client callback')
    vectors = [dispatch(t, 0x5824f20, 0x5824f2e, 0x5825046),
               dispatch(t, 0x5824840, 0x5824851, 0x5824985)]
    for addr, gap in gaps.items():
        a = int(addr, 16)
        n = t.fdes[a]['range']
        gap.update(source_size=len(bytes.fromhex(gap['source_hex'])), target_size=n,
                   target_sha256=sha(t.body(a, n)))
        check(gap['source_size'] != n, 'reassess helper')
    rows, blob = [], bytearray()
    for va, edges in EDGES.items():
        body, sym, rels, unwind = built[va]
        target = t.body(va, t.fdes[va]['range'])
        check(len(body) == len(target) and t.table[va] == t.fdes[va]['fde'], 'extent')
        metrics = validate(va, body, target, rels)
        for _, token, dest in edges:
            check(token in ('_Unwind_Resume', 'memcpy') or GOT.get(dest, dest) in t.fdes, 'callee')
        matches = sorted(hex(a) for a, f in t.fdes.items() if f['range'] == len(body) and
                         compare(body, t.body(a, len(body)), rels)['relocation_qualified'])
        rows.append(dict(start=hex(va), size=len(body), fde=hex(t.table[va]), symbol=sym, **unwind,
                         source_sha256=sha(body), target_sha256=sha(target), matches=matches,
                         offset=len(blob), **metrics, relocations=[
                             dict(r, destination=hex(a)) for r, (_, _, a) in zip(rels, edges)]))
        blob.extend(body)


    check(all(row['matches'] == [row['start']] for row in rows), 'unexpected twin')
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=len(rows), rows=rows,
               caller=['0x5aac7c0', '0x5aac96c', '0x5aac979'], vectors=vectors,
               got={hex(a): hex(b) for a, b in GOT.items()} | {'0x64df508': 'memcpy'},
               unmatched_helpers=gaps)
    rec['unwind'] = frame['verify_records'](rec, t)
    rec['lsda_address'] = check_lsda(t, bytes.fromhex(rows[0]['full_lsda']))
    return rec, bytes(blob)


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    entries = []
    occupied = load()['windows']
    for index, label in enumerate(['Client owner pair Decode', 'Client entry Decode']):
        row = rec['rows'][index]
        va = int(row['start'], 16)
        key = f'node115-re005-client-owners-{va:x}'
        end = va + row['size']
        check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                      w['end'] > va for w in occupied), 'overlapping window')
        entries.append(dict(
            id=key, component='serialization', target='node115', start=va, end=end,
            toolchain_condition='ThinLTO probe, 16 CGUs, shared generics',
            label=f'bincode_fork {label} ({va:#x})',
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE with matching CFA and LSDA, rustc 1.95.0 unlinked',
            target_body_sha256=row['target_sha256'], evidence=evidence,
            source=dict(path=source, encoding='binary', offset=row['offset'], length=row['size'],
                        body_sha256=row['source_sha256']),
            relocations=dict(path=evidence, pointer=['rows', index, 'relocations'])))
    print(upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                         {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    parser.add_argument('--cache', type=Path, default=ROOT / 'work/re005-shared-blob')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/base['TARGET']).read_bytes()
    check(sha(data) == SHA, 'target digest')
    print('RE-005 #115', SHA)
    t = frame['Target'](data)
    lib = shared['allocator'](args.cache.resolve())
    built, gaps = build(lib)
    rec, blob = report(t, built, gaps)
    for row in rec['rows']:
        print(row['start'], row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc',
              row['equal_non_relocation_bytes'], 'candidates', len(row['matches']))
    print(rec['unwind'])
    print('including exception specification', rec['lsda_address'], len(bytes.fromhex(rec['rows'][0]['full_lsda'])))
    for addr, gap in rec["unmatched_helpers"].items():
        print(addr, 'unmatched helper', gap['source_size'], 'target', gap['target_size'])
    if args.controls:
        check(build(lib) == (built, gaps), 'second build')
        alt = build(lib, True)
        check(alt != t.fdes[CLIENT]['range'], 'inline control')
        print('inline vector owner', alt)
        full = bytes.fromhex(rec['rows'][0]['full_lsda'])
        try:
            check_lsda(t, full[:-1] + bytes([1]))
        except ValueError:
            print('exception specification corruption rejected')
        else:
            raise ValueError('accepted changed exception specification')
        rejected = 0
        for va in EDGES:
            body, _, rels, _ = built[va]
            for off in range(len(body)):
                bad = bytearray(t.body(va, len(body)))
                bad[off] ^= 1
                try:
                    validate(va, body, bad, rels)
                except ValueError:
                    rejected += 1
                    continue
                raise ValueError('accepted corruption')
        print('unwind corruptions rejected', frame['run_controls'](rec, t))
        print('two builds identical,', rejected, 'corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
