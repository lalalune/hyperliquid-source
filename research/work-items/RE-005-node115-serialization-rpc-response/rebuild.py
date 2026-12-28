"""RE-005 node #115 GossipRpcResponse. Only read ELF data and compile objects."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = HERE.parent
W5 = WI / 'RE-005-node115-serialization-codec-wave5/harness'
W6 = WI / 'RE-005-node115-serialization-codec-wave6/harness'
SC = WI / 'RE-005-node115-serialization-addr20-u64-decode/harness/bincode-fork/src'
frame = runpy.run_path(str(WI / 'RE-005-node115-serialization-unwind-wave2/verify.py'))
check = frame['check']
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare

TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = 0x2e466b0
CALLS = {
    0x2cd79c0: ('12bincode_forkmNt', 243),
    0x2ce1730: ('12GossipStatus', 602),
    0x2dd2980: ('3MapNt', 599),
    0x232dae0: ('3VecINt', 591),
    0x2e464f0: ('17ClientBlocksError', 439),
}
LITERALS = {
    0x451270: struct.pack('<QII', 0, 0, 1),
    0x456bb0: struct.pack('<QII', 0, 0, 2),
    0x618058: b'GossipRpcResponse',
    0x5f7356: (b'core::result::Result<alloc::vec::Vec<node::consensus::verified::Unverified<'
               b'node::consensus::client_block::ClientBlock>>, node::nv_stream::ClientBlocksError>'),
    0x5eb225: b'core::option::Option<node::gossip_rpc::GossipStatus>',
}
DEST = [0x2cd79c0, 0x451270, 0x451270, 0x2ce1730, 0x2dd2980, 0x2cd79c0,
        0x232dae0, 0x618058, 0x456bb0, 0x2e464f0, 0x5f7356, 0x451270, 0x5eb225]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fork():
    """Combine existing MIT probes in work/, keeping charged varints and both vector paths."""
    def part(s, start, end):
        i = s.index(start)
        return s[i:s.index(end, i)]

    base = (W6/'lib_decode.rs').read_text(encoding="utf-8")
    de = (SC/'de.rs').read_text(encoding="utf-8")
    scalars = part(de, 'impl Decode for u32', 'pub fn decode_u8_array')
    scalars = scalars.rstrip().removesuffix('#[inline(never)]').rstrip().removesuffix('#[inline]')
    scalars = scalars.replace('fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>)',
                              'fn decode<D: Decoder>(decoder: &mut D)')
    scalars = scalars.replace('&mut decoder.reader,', 'decoder.reader(),').replace(
        'decoder.reader.', 'decoder.reader().')
    return ''.join([
        base[:base.index('impl Decode for u64')],
        part(base, '#[inline]\npub fn decode_slice_len', 'impl<T: Decode> Decode for Vec')
        .replace('#[inline(never)]', '#[inline(always)]'),
        """
impl<T: Decode> Decode for Vec<T> {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decode_vec_with(decoder, T::decode)
    }
}
#[inline(never)]
pub fn decode_vec_fn<T, D: Decoder>(
    d: &mut D, f: fn(&mut D) -> Result<T, DecodeError>
) -> Result<Vec<T>, DecodeError> {
    decode_vec_with(d, f)
}
""",
        part(base, 'impl Decode for u8', '#[inline(never)]\npub fn decode_vec_fn'),
        base[base.index('#[inline]\npub fn decode_option_variant'):],
        part((SC/'lib.rs').read_text(encoding="utf-8"), 'pub const SINGLE', '#[derive(Clone, Copy, Debug)]'),
        '#[derive(Clone, Copy)] pub enum Endian { Little, Big }\n',
        part(de, '#[cold]', 'pub trait Decode'), scalars,
    ])


def build(cgu=16):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        (out/'lib.rs').write_text(fork(), encoding="utf-8")
        flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Csymbol-mangling-version=v0']
        libs = []
        for name, src in [('jem_shim', W6/'jem_shim.rs'), ('bincode_fork', out/'lib.rs'),
                          ('signed_wrap', W6/'signed_wrap.rs'), ('types_crate', W5/'types_map.rs'),
                          ('l1', HERE/'round.rs')]:
            deps = [] if len(libs) < 4 else libs[2:4]
            edition = '2024' if name == 'jem_shim' else '2021'
            subprocess.run(flags + ['--edition='+edition, '--crate-type=rlib', '-Cembed-bitcode=yes',
                                    '-Ccodegen-units=1', '--crate-name='+name, *deps, src],
                           check=True, cwd=out)
            libs.extend(['--extern', f'{name}=lib{name}.rlib'])
        subprocess.run(flags + ['--edition=2021', '--crate-type=bin', '--crate-name=node',
                                '-Clto=thin', '--emit=obj', '-Ccodegen-units='+str(cgu),
                                *libs, HERE/'rpc.rs'], cwd=out, check=True)
        funcs = list(frame['collect_objs'](out))
        (obj, idx, symbol), = (f for f in funcs if '17GossipRpcResponse' in f[2])
        return funcs, obj, idx, symbol


def literal(objects, obj, ref):
    name, _, section, value, size = obj.syms[ref]
    if not section:
        (obj, section, value, size), = [(o, s, v, n) for o in objects
                                        for sym, _, s, v, n in o.syms if s and sym == name]
    check(obj.section_name(section).startswith('.rodata') and not obj.rel.get(section),
          'literal section')
    return obj.section(section)[value:value+size if size else None]


def helper(tgt, funcs, dest, symbol):
    key, size = CALLS[dest]
    check(key in symbol and '6Decode6decode' in symbol, 'callee role')
    check(tgt.fdes[dest]['range'] == size and tgt.table[dest] == tgt.fdes[dest]['fde'], 'callee FDE')
    (obj, idx), = [(o, i) for o, i, name in funcs if name == symbol]
    b = obj.section(idx)
    t = tgt.body(dest, size)
    info = dict(source_size=len(b), target_size=size, source_sha256=sha(b), target_sha256=sha(t))
    if len(b) == size:
        rel = []
        for off, kind, add, ref in obj.rel[idx]:
            target = dest+off+4+struct.unpack_from('<i', t, off)[0]
            name, _, sec, _, _ = obj.syms[ref]
            check(kind in (2, 4, 9) and add == -4 and b[off:off+4] == bytes(4), 'helper RELA')
            rel.append(dict(offset=off, width=4, type=kind, addend=add, destination=hex(target),
                            symbol=name or obj.section_name(sec)))
        info.update(relocations=rel, **compare(b, t, rel))
        check(info['relocation_qualified'], 'helper text')
    return info


def check_field(code, original, off, dest):
    check(code[off:off+4] == bytes(4), 'nonzero object field')
    check(VA+off+4+struct.unpack_from('<i', original, off)[0] == dest, 'destination')


def measure(tgt, built):
    funcs, obj, idx, name = built
    objects = set(o for o, _, _ in funcs)
    body = obj.section(idx)
    f = tgt.fdes[VA]
    check(len(body) == f['range'] == 761 and tgt.table[VA] == f['fde'], 'response FDE')
    original = tgt.body(VA, len(body))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    def decode(a):
        seq = list(md.disasm(tgt.body(a, tgt.fdes[a]['range']), a))
        check(sum(i.size for i in seq) == tgt.fdes[a]['range'], 'incomplete decode')
        return seq

    calls = [i for i in decode(0x26ff210) if i.mnemonic == 'call' and i.bytes[0] == 0xe8
             and i.operands[0].imm == VA]
    check([i.address for i in calls] == [0x26ff308, 0x26ff3b3, 0x26ff616], 'caller')
    seq = decode(VA)
    refs = [i for i in seq if i.mnemonic == 'call' or any(
        op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP for op in i.operands)]
    rels, helpers = [], {}
    for (off, kind, add, ref), ins, dest in zip(obj.rel[idx], refs, DEST, strict=True):
        sym, _, sec, _, _ = obj.syms[ref]
        sym = sym or obj.section_name(sec)
        check(add == -4 and VA+off+4 == ins.address+ins.size, 'reference')
        check_field(body, original, off, dest)
        r = dict(offset=off, type=kind, width=4, addend=add, symbol=sym, destination=hex(dest))
        if dest in CALLS:
            check(kind == 4 and ins.bytes[0] == 0xe8 and ins.size == 5, 'direct call')
            helpers[hex(dest)] = helper(tgt, funcs, dest, sym.removeprefix('.text.'))
        else:
            check(kind == 2 and ins.mnemonic == 'lea' and ins.disp_size == 4, 'data reference')
            data = literal(objects, obj, ref)
            sec = tgt.secs['.rodata']
            check(sec['address'] <= dest and dest+len(data) <= sec['address']+sec['size'], 'rodata')
            pos = sec['offset']+dest-sec['address']
            check(tgt.data[pos:pos+len(data)] == data == LITERALS[dest], 'literal bytes')
            r['literal'] = data.hex()
        rels.append(r)
    metrics = compare(body, original, rels)
    check(metrics['relocation_qualified'], 'response mismatch')
    matches = [hex(a) for a, g in tgt.fdes.items() if g['range'] == len(body) and
               compare(body, tgt.body(a, len(body)), rels)['relocation_qualified']]
    check(matches == [hex(VA)], 'ambiguous match')
    row = dict(start=hex(VA), offset=0, size=len(body), symbol=name, fde=hex(f['fde']),
               cie_va=hex(f['cie']), matches=matches, source_sha256=sha(body),
               target_sha256=sha(original), relocations=rels,
               callers={hex(i.address): i.bytes.hex() for i in calls},
               asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in seq],
               **frame['extract_frame'](obj, idx), **metrics)
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=1, rows=[row], helpers=helpers)
    rec['unwind'] = frame['verify_records'](rec, tgt)
    return rec, body


def controls(tgt, rec, body):
    check(measure(tgt, build()) == (rec, body), 'build drift')
    _, obj, idx, _ = build(8)
    alt = obj.section(idx)
    rel = rec['rows'][0]['relocations']
    check(len(alt) == len(body) and [x[0] for x in obj.rel[idx]] == [r['offset'] for r in rel],
          'negative layout')
    diff = compare(alt, body, rel)['non_relocation_difference_offsets']
    check(diff and diff[0] == 541, '8 CGU unexpectedly matched')
    print('8 CGU same extent, non-relocation differences', diff)
    mask = {i for r in rel for i in range(r['offset'], r['offset']+4)}
    for i in range(len(body)):
        altered = bytearray(body)
        altered[i] ^= 1
        same = compare(bytes(altered), body, rel)['relocation_qualified']
        check(same == (i in mask), 'mask leak')
    for r in rel:
        pos = r['offset']
        # Corrupt the target binding. A masked byte comparison alone accepts this.
        corrupted = bytearray(tgt.body(VA, len(body)))
        corrupted[pos] ^= 1
        check(compare(body, bytes(corrupted), rel)['relocation_qualified'], 'mask')
        try:
            check_field(body, corrupted, pos, int(r['destination'], 16))
        except ValueError as exc:
            check(str(exc) == 'destination', 'unexpected failure')
        else:
            raise AssertionError('bad displacement accepted')
    print('two identical builds, 761 bit flips, 13 corrupt destinations detected')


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
        key = f'node115-re005-rpc-response-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = 'GossipRpcResponse decoder, outlined peer map'
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork {label} ({a:#x})",
                            source_kind='first-party clean-room rebuild',
                            boundary_basis='Complete #115 .eh_frame FDE, CIE and CFA verified, rustc 1.95.0 unlinked',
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
