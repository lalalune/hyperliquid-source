"""RE-005 #3929. Static comparison of the two BlockParent readers on #115."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
WI = HERE.parent
ROOT = WI.parents[1]
TC = WI/'RE-005-node115-serialization-timeout-inline-votes'
TIME = WI/'RE-005-node115-serialization-datetime-decode/harness'
tc = runpy.run_path(str(TC/'rebuild.py'))
beat = runpy.run_path(str(WI/'RE-005-node115-serialization-signed-heartbeat/rebuild.py'))
bundle = beat['bundle']
frame, check, sha, compare, TARGET, SHA = (beat[k] for k in
    ('frame', 'check', 'sha', 'compare', 'TARGET', 'SHA'))
LOW, HIGH = 0x2cdc130, 0x59d5ea0
CALLERS = {LOW: (0x282daa0, 0x282db3f, 1697), HIGH: (0x5b56660, 0x5b566ff, 1654)}


def fork():
    s = beat['library']().replace('impl Decode for i64 {', 'impl Decode for i64 { #[inline]')
    s = s.replace('impl Decode for [u8; 20] {\n    #[inline(never)]',
                  'impl Decode for [u8; 20] {\n    #[inline]')
    s = s.replace('impl Decode for [u8; 32] {\n    #[inline]',
                  'impl Decode for [u8; 32] {\n    #[inline(never)]')
    s = s.replace('let mut out = [0u8; 32];', 'decoder.claim_bytes_read(32)?; let mut out = [0u8; 32];')
    clock = (TIME/'bincode_fork/src/lib.rs').read_text(encoding="utf-8")
    clock = clock[clock.index('impl Decode for chrono::DateTime'):clock.index('impl<A: Decode, B: Decode>')]
    return s + clock.replace('fn decode<D:', '#[inline(never)] fn decode<D:')


def variant(s):
    # Put the full tag reader, including the slow path, in the header module.
    helpers = s[s.index('#[cold] #[inline(never)]\npub fn invalid'):
                s.index('#[cold] #[inline(never)]\npub fn varint_decode_u64_slow')]
    impl = s[s.index('impl Decode for u32 {'):s.index('impl Decode for u64 {')]
    fn = impl[impl.index('fn decode'):impl.rindex('}')]
    return helpers + '#[inline(never)] pub ' + fn.replace('fn decode', 'fn variant').replace(
        'Result<Self,', 'Result<u32,')


def consumer(high):
    # Adapt the two concrete DecoderImpl probes to the common Decoder trait.
    qc = (tc['QC']/'qc.rs').read_text(encoding="utf-8").split('fn main()')[0]
    timeout = (TC/'timeout.rs').read_text(encoding="utf-8").split('fn main()')[0]
    if high:
        qc = qc.replace('impl Decode for Votes {', 'impl Decode for Votes { #[inline(never)]')
        timeout = timeout.replace('impl TimedVotes {', 'impl TimedVotes { #[inline(never)]')
    # The Option diagnostic names node::consensus::types::Qc in both copies.
    qc = qc.replace('pub struct RecordQc(pub Group, pub u64, pub u64, pub u64, pub Hash, pub Votes);',
                    'use consensus::types::Qc as RecordQc;')
    s = (qc + timeout).replace('R: Reader', 'D: Decoder').replace('DecoderImpl<R, Configuration>', 'D')
    s = s.replace('d.config.limit()', 'd.config().limit()').replace('decode_u8_array(d)?', 'Decode::decode(d)?')
    s = s.replace('d.bytes_read -= stride', 'd.unclaim_bytes_read(stride)').replace(
        'd.bytes_read -= 8', 'd.unclaim_bytes_read(8)')
    return s + (HERE/'header.rs').read_text(encoding="utf-8")


def prepare(out, high):
    ws = out/'ws'
    shutil.copytree(TIME, ws)
    shutil.copytree(ROOT/'src/node115-base/vendor/chrono-0.4.38', ws/'chrono')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '--jobs=4', '--target-dir', 'target', '-p', 'chrono'], cwd=ws, check=True,
                   env=dict(os.environ, RUSTFLAGS=''), capture_output=True)
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Adead_code', '-Ldependency=ws/target/release/deps',
             '--extern', 'chrono=ws/target/release/libchrono.rlib']
    libs = []
    src = fork()
    for name, code in [('bincode_fork', src), ('jem_shim', tc['JEM'].read_text(encoding="utf-8")),
                       ('support', (tc['QC']/'support.rs').read_text(encoding="utf-8") + (TC/'timed.rs').read_text(encoding="utf-8"))]:
        (out/(name+'.rs')).write_text(code, encoding="utf-8")
        edition = '2024' if name == 'jem_shim' else '2021'
        subprocess.run(flags+['--edition='+edition, '--crate-type=rlib', '-Cembed-bitcode=yes',
                              '-Ccodegen-units=1', name+'.rs'], cwd=out, check=True)
        libs += ['--extern', f'{name}=lib{name}.rlib']
    (out/'variant.rs').write_text(variant(src), encoding="utf-8")
    (out/'node.rs').write_text(consumer(high), encoding="utf-8")
    opts = ['--cfg', 'upper'] if high else []
    return flags, libs, opts


def build(out, high, default=False):
    flags, libs, opts = prepare(out, high)
    if not default:
        opts.append('-Cllvm-args=-simplifycfg-sink-common=false')
    subprocess.run(flags+['--edition=2021', '--emit=obj', '-Clto=thin', '-Ccodegen-units=16',
                          *libs, *opts, 'node.rs'], check=True, cwd=out)
    funcs = list(frame['collect_objs'](out))
    (obj, idx, name), = [f for f in funcs if '11BlockHeaderNt' in f[2] and '6Decode6decode' in f[2]]
    return funcs, obj, idx, name


def edges(a):
    high = a == HIGH
    return ([(4, '7Address', 0x581fec0)] if high else []) + [
        (2, '4Hash', 0x4e182e0 if high else 0x2e4c0d0),
        (4, '13decode_vec_fn', 0x5824340 if high else 0x232c3c0),
        (4, '8datetime8DateTime', 0x4ece880 if high else 0x26e2c30),
        (4, '7variant' if high else '12bincode_forkmNt', 0x5821150 if high else 0x2cd79c0),
        (4, '2Qc', 0x5968d20 if high else 0x2e3c2e0),
        (4, '7Timeout', 0x5968f10 if high else 0x2e3c6c0),
        (2, 'name', 0x938666 if high else 0x60f7f5), (2, 'range', 0x451270),
        (9, '_rjem_sdallocx', 0x64df4a0),
        (4, '6option6Option', 0x4e05180 if high else 0x232b370),
        (4, 'drop_in_place', 0x59532f0 if high else 0x2c98b20),
        (4, 'drop_in_place', 0x59532f0 if high else 0x2c98b20),
        (9, 'panic_in_cleanup', 0x64df4c0), (9, '_rjem_sdallocx', 0x64df4a0),
        (4, '_Unwind_Resume', 0x63f0a50)]


def decode(b):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(b, 0)}
    check(sum(i.size for i in ins.values()) == len(b), 'incomplete disassembly')
    return ins


def references(a, b, ins, rels=None):
    refs = [i for i in ins.values() if i.mnemonic == 'call' or 'rip' in i.op_str]
    result = {}
    for j, (i, (kind, key, dest)) in enumerate(zip(refs, edges(a), strict=True)):
        off = i.address+i.size-4
        check(bytes(i.bytes[:-4]) in {2: (bytes.fromhex('488d2d'), b'\x48\x8d\x15', b'\x4c\x8d\x3d', b'\x4c\x8d\x05',
                                          b'\x4c\x8d\x2d', b'\x48\x8d\x3d'),
                                      4: (b'\xe8',), 9: (b'\xff\x15',)}[kind], 'operand opcode '+i.bytes.hex())
        if rels is None:
            check(a+off+4+struct.unpack_from('<i', b, off)[0] == dest, 'destination')
        else:
            r = rels[j]
            check((r['type'], r['offset'], r['addend']) == (kind, off, -4)
                  and b[off:off+4] == bytes(4), 'object field')
            check(key in ('name', 'range') or key in r['symbol'], 'symbol '+key+' '+r['symbol'])
        result[i.address] = key
    return result


def sites(lsda, ins, refs):
    check(lsda[:5] == bytes.fromhex('ff9b2d0129') and lsda[46:] == b'\x7f\0', 'LSDA envelope')
    p, rows = 5, []
    while p < 46:
        row = []
        for _ in range(4):
            val, p = frame['uleb'](lsda, p)
            row.append(val)
        start, size, pad, action = row
        check(start in ins and pad in ins and size > 0, 'call-site boundaries')
        check(not rows or start >= rows[-1]['end'], 'overlapping call sites')
        end = start + size
        check(end in ins or end == max(ins)+ins[max(ins)].size, 'call-site end')
        rows.append(dict(start=start, end=end, pad=pad, action=action,
                         events=[k for pc, k in refs.items() if start <= pc < end]))
    check(p == 46 and [r['action'] for r in rows] == [0, 0, 0, 0, 0, 1, 0], 'action order')
    check(rows[2]['pad'] == rows[4]['pad'] and rows[0]['pad'] == rows[6]['pad'] == 0,
          'shared cleanup')
    return rows


def traces(ins, refs, rows):
    # Walk the normal entry and each exceptional entry. Retain branch polarity
    # relative to the comparison, even if the branch skips a different block.
    seen = set()
    def walk(pc, path, active):
        while True:
            check(pc in ins and pc not in active, 'invalid CFG')
            seen.add(pc)
            active.add(pc)
            i = ins[pc]
            if pc in refs:
                path += (refs[pc],)
                if refs[pc] in ('panic_in_cleanup', '_Unwind_Resume'):
                    yield path
                    return
            if i.mnemonic == 'ret':
                yield path + ('ret',)
                return
            if i.mnemonic in ('test', 'cmp'):
                path += (i.mnemonic + (':'+str(i.operands[1].imm)
                                       if i.operands[1].type == capstone.CS_OP_IMM else ''),)
            if i.mnemonic.startswith('j'):
                dest = i.operands[0].imm
                if i.mnemonic == 'jmp':
                    pc = dest
                    continue
                taken, other = {'ja': ('>', '<='), 'je': ('=', '!='), 'jne': ('!=', '=')}[i.mnemonic]
                yield from walk(dest, path+(taken,), active.copy())
                path += (other,)
            pc += i.size

    roots = [0] + list(dict.fromkeys(r['pad'] for r in rows if r['pad']))
    result = [sorted(' '.join(path) for path in walk(pc, (), set())) for pc in roots]
    check(seen == set(ins), 'unvisited instructions')
    return result


def measure(t, a, built):
    funcs, o, idx, symbol = built
    caller, site, size = CALLERS[a]
    f = t.fdes[a]
    check(f['range'] == size and t.table[a] == f['fde'], 'target FDE')
    call = decode(t.body(caller, t.fdes[caller]['range']))[site-caller]
    check(call.mnemonic == 'call' and caller + call.operands[0].imm == a, 'caller')
    z, b = t.body(a, size), o.section(idx)
    ti, si = decode(z), decode(b)
    rels = list(bundle['relocations'](o, idx))
    check(len(rels) == len(edges(a)), 'field count')
    tr, sr = references(a, z, ti), references(a, b, si, rels)
    helpers, fields = {}, []
    for (pc, role), (spc, _), r, (_, _, dest) in zip(tr.items(), sr.items(), rels, edges(a), strict=True):
        fields.append(dict(target_pc=hex(a+pc), target_bytes=ti[pc].bytes.hex(), role=role,
                           dest=hex(dest), object_pc=spc, **r))
        if role in ('name', 'range'):
            _, _, _, ref = next(x for x in o.rel[idx] if x[0] == r['offset'])
            _, _, sec, value, _ = o.syms[ref]
            expected = b'BlockParent' if role == 'name' else struct.pack('<QII', 0, 0, 1)
            check(o.section(sec)[value:value+len(expected)] == expected == t.data[dest:dest+len(expected)],
                  'enum data')
        elif r['type'] != 9 and role != '_Unwind_Resume':
            (obj, j), = [(x, k) for x, k, name in funcs if name == r['symbol'].removeprefix('.text.')]
            h, g = obj.section(j), t.body(dest, t.fdes[dest]['range'])
            row = dict(target=hex(dest), target_size=len(g), size=len(h), sha256=sha(h),
                       target_sha256=sha(g))
            if len(h) == len(g):
                hr = list(bundle['relocations'](obj, j))
                for field in hr:
                    off = field['offset']
                    check(field['type'] in (2, 4, 9) and field['addend'] == -4 and
                          h[off:off+4] == bytes(4), 'helper field')
                    field['destination'] = hex(dest+off+4+struct.unpack_from('<i', g, off)[0])
                if role == '6option6Option':
                    for pos, literal in [(220, b'core::option::Option<node::consensus::types::Qc>'),
                                         (249, struct.pack('<QII', 0, 0, 1))]:
                        ref, = [x[3] for x in obj.rel[j] if x[0] == pos]
                        _, _, sec, val, _ = obj.syms[ref]
                        check(obj.section(sec)[val:val+len(literal)] == literal, 'option data')
                row.update(relocations=hr, **compare(h, g, hr))
            helpers[role] = row
    # Option<Qc> has its own type-name string, shared range, and QC call.
    option = helpers['6option6Option']
    check(option.get('relocation_qualified'), 'optional QC reader')
    label = 0x917451 if a == HIGH else 0x5eb1f5
    expected = b'core::option::Option<node::consensus::types::Qc>'
    check(t.data[label:label+48] == expected, 'QC diagnostic')
    check([int(r['destination'], 16) for r in option['relocations']] ==
          [int(helpers['2Qc']['target'], 16), label, 0x451270], 'optional QC bindings')
    target = frame['target_record'](t, a)
    source = frame['extract_frame'](o, idx)
    check(source['fde_range'] == len(b) and target['program'] == frame['linked_program'](source), 'CFA')
    check(target['personality_slot'] == frame['PERSONALITY_SLOT'], 'personality')
    ts = sites(target['lsda'], ti, tr)
    ss = sites(bytes.fromhex(source['lsda']), si, sr)
    check([r['events'] for r in ts] == [r['events'] for r in ss], 'LSDA event groups')
    paths = traces(ti, tr, ts)
    check(paths == traces(si, sr, ss), 'CFG event traces')
    return dict(start=hex(a), caller=hex(caller), call=hex(site), call_bytes=call.bytes.hex(),
                target_size=size, target_sha256=sha(z), fde=hex(f['fde']), size=len(b), sha256=sha(b),
                symbol=symbol, fields=fields, helpers=helpers, paths=paths, frame=source,
                target_lsda=target['lsda'].hex(), target_sites=ts, source_sites=ss), b


def controls(t, a, rec):
    b = t.body(a, rec['target_size'])
    ins = decode(b)
    refs = references(a, b, ins)
    for pc in refs:
        bad = bytearray(b)
        bad[pc+ins[pc].size-4] ^= 1
        try:
            references(a, bad, decode(bad))
        except ValueError as err:
            check(str(err) == 'destination', 'unexpected failure')
        else:
            raise ValueError('accepted corrupt edge')
    # Changing the discriminant from 1 to 2 leaves instruction lengths intact.
    tag = next(i for i in ins.values() if i.mnemonic == 'cmp' and i.op_str == 'eax, 1')
    bad = bytearray(b)
    bad[tag.address+tag.size-1] = 2
    check(traces(decode(bad), refs, rec['target_sites']) != rec['paths'], 'accepted wrong tag')
    # Redirect the optional QC landing pad to the general parent cleanup.
    lsda = bytearray.fromhex(rec['target_lsda'])
    p, pads = 5, []
    for _ in range(7):
        for col in range(4):
            if col == 2:
                pads.append(p)
            _, p = frame['uleb'](lsda, p)
    lsda[pads[3]:pads[3]+2] = lsda[pads[2]:pads[2]+2]
    bad_sites = sites(lsda, ins, refs)
    try:
        altered = traces(ins, refs, bad_sites)
    except ValueError as err:
        check(str(err) == 'unvisited instructions', 'landing-pad control')
    else:
        check(altered != rec['paths'], 'missing certificate cleanup accepted')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/TARGET).read_bytes()
    check(sha(data) == SHA, 'target digest')
    t = frame['Target'](data)
    report = dict(target=TARGET, sha256=SHA, got=bundle['bindings'](t), results=[])
    print('RE-005 Linux x86-64 #115', SHA)
    blob = b''
    for a in (LOW, HIGH):
        def run(default=False):
            with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
                built = build(Path(tmp), a == HIGH, default)
                if default:
                    return built[1].section(built[2])
                return measure(t, a, built)
        rec, b = run()
        check((rec, b) == run(), 'repeat build differs')
        check(len(b) == rec['target_size']+3, 're-evaluate candidate extent')
        check(list(map(len, rec['paths'])) == [34 if a == LOW else 16, 2, 2, 2, 1], 'path census')
        controls(t, a, rec)
        normal = run(True)
        check(len(normal) != rec['target_size'], 're-evaluate compiler default')
        rec.update(offset=len(blob), default_size=len(normal), default_sha256=sha(normal))
        report['results'].append(rec)
        blob += b
        print(hex(a), 'object', len(b), 'target', rec['target_size'], 'default', len(normal),
              'extent mismatch, no byte credit')
        print('paths', list(map(len, rec['paths'])), 'CFA', len(frame['linked_program'](rec['frame'])),
              'bytes equal, LSDA event groups', len(rec['target_sites']))
        print('rejected', len(rec['fields']), 'edge mutations, tag 2 and missing timeout cleanup')
        for key, h in rec['helpers'].items():
            print(' helper', key, h['target'], h['size'], h['target_size'], h.get('relocation_qualified'))
    for name, content in [('records.json', (json.dumps(report, indent=2)+'\n').encode()),
                          ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, name+' drift')
        print(sha(content), name)


if __name__ == '__main__':
    main()
