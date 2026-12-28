"""Static #115 signed rows, helper comparisons and static output provenance."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile
from flow import HEART, PAIR, STORES, paths

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
rpc = runpy.run_path(str(HERE.parent/'RE-005-node115-serialization-rpc-response/rebuild.py'))
frame, check, compare = rpc['frame'], rpc['check'], rpc['compare']
TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


WI = HERE.parent
sig = WI/'RE-005-node115-serialization-greeting-signature'
bundle = runpy.run_path(str(WI/'RE-005-node115-serialization-signed-bundle/rebuild.py'))
SIG, GROUP, WORD, SLOW, INVALID = 0x2cd7830, 0x2cd7d90, 0x2cd7ac0, 0x58225c0, 0x5822700
CODE, SMALL, ADDRESS, OPTION = 0x2cd79c0, 0x5822490, 0x2cd7d20, 0x232b210
SIGNED, SNAP = 0x2935ae0, 0x2702800
ROLES = dict(sig=SIG, address=ADDRESS, first=ADDRESS, second=ADDRESS, height=WORD,
             round=WORD, code=CODE, signed=SIGNED, opt=OPTION)
PARENTS = {0x2706b60: ('7message', HEART, 0x2b6b2d1), 0x2706fa0: ('4pair', PAIR, 0x2b6b317)}
LITERALS = {0x5eb0c5: b'core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>',
            0x451270: struct.pack('<QII', 0, 0, 1)}
SPECS = {
    SIG: ('12RawSignature', 291, [GROUP, GROUP]),
    CODE: ('12bincode_forkmNt', 243, [0x60be7c, 0x64e7f70] + [0x64e7f78]*3),
    SMALL: ('varint_decode_u32_slow', 293, [0x935c14] + [0x64e7f78]*3),
    ADDRESS: ('12bincode_forkAhj14_', 102, []),
    OPTION: ('6OptionNtNtNt', 340, [SNAP, *LITERALS]),
    GROUP: ('12bincode_forkAyj4_', 540, [WORD]*4 + [0x644f218, 0x64df830, 0x644f3a0, 0x64df848]),
    WORD: ('12bincode_forkyNt', 229, [0x60be8c, 0x64e6c38, 0x64e6c40, 0x64e6c40]),
    SLOW: ('varint_decode_u64_slow', 316, [0x935c24, 0x64e7f78, 0x64e7f78]),
    INVALID: ('invalid_varint_discriminantm', 14, []),
}
GOT = {0x64e7f70: SMALL, 0x64df830: 0x1680c10, 0x64df848: 0x1681e40, 0x64e6c38: SLOW,
       0x64e6c40: INVALID, 0x64e7f78: INVALID}
LOCS = {0x644f218: (0x437b43, 'z_forks/bincode-fork/src/de/impls.rs', 499, 20),
        0x644f3a0: (0x434850, 'z_forks/bincode-fork/src/de/decoder.rs', 93, 13)}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def library():
    fork = rpc['fork']()
    decl = '    fn unclaim_bytes_read(&mut self, n: usize)'
    fork = fork.replace(decl+';', '    fn refund_first(&mut self, n: usize);\n'+decl+';')
    fork = fork.replace(decl+' {', '''    fn refund_first(&mut self, n: usize) {
        if let Some(_) = self.config.limit() {
            self.bytes_read -= n;
        }
    }
    #[inline]
''' + decl+' {')
    fork = fork.replace('let mut out = [0u8; 20];', 'decoder.claim_bytes_read(20)?;let mut out = [0u8; 20];')
    fork = fork.replace('impl<T: Decode> Decode for Option<T> {','impl<T: Decode> Decode for Option<T> {#[inline(never)]')
    vend=WI/'RE-005-node115-serialization-upstream-seq-varint/harness/vendor/bincode-2.0.1/src'
    def extract(path,prefix):
        s=(vend/path).read_text(encoding="utf-8")
        i=s.index(prefix)
        return s[i:s.index('\n}',i)+2]
    unsigned=extract('varint/decode_unsigned.rs','pub fn varint_decode_u64').replace('deserialize_varint_cold_u64','varint_decode_u64_slow')
    signed=extract('varint/decode_signed.rs','pub fn varint_decode_i64').replace('super::','')

    signed = signed[:signed.index('    let n =')] + '''    let mut res = varint_decode_u64(read, endian);
    if let Err(DecodeError::InvalidIntegerType { expected, found }) = &mut res {
        *expected = expected.into_signed();
        *found = found.into_signed();
    }
    let n = res?;
''' + signed[signed.index('    Ok(if n %'):]
    return '\n'.join([fork, (sig/'array.rs').read_text(encoding="utf-8"), 'impl IntegerType {',
                      '#[inline] '+extract('error.rs', 'pub(crate) const fn into_signed'),
                      '#[inline(always)]', unsigned.replace('Endianness', 'Endian'),
                      '#[inline(never)]', signed.replace('Endianness', 'Endian'),
                      (HERE/'scalar.rs').read_text(encoding="utf-8")])


def compile_rows(out,src):
    (out/'bincode_fork.rs').write_text(library(), encoding="utf-8")
    (out/'signed_wrap.rs').write_text((rpc['W6']/'signed_wrap.rs').read_text(encoding="utf-8").replace('    fn decode','    #[inline(always)] fn decode'), encoding="utf-8")
    (out/'probe.rs').write_text(src, encoding="utf-8")
    flags=['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes','-Csymbol-mangling-version=v0']
    libs=[]
    for name in ('bincode_fork','signed_wrap'):
        subprocess.run(flags+['--crate-type=rlib','-Cembed-bitcode=yes','-Ccodegen-units=1',*libs,name+'.rs'],check=True,cwd=out)
        libs+=['--extern',f'{name}=lib{name}.rlib']
    subprocess.run(flags+['--emit=obj','--crate-name=node','-Clto=thin','-Ccodegen-units=16','-Adead_code',*libs,'probe.rs'],cwd=out,check=True)
    lib='libbincode_fork.rlib'
    member,=[n for n in subprocess.check_output(['ar','t',lib],cwd=out,text=True).splitlines() if n.endswith('.o')]
    (out/'fork.o').write_bytes(subprocess.check_output(['ar','p',lib,member],cwd=out))
    return list(bundle['frame']['collect_objs'](out))


def build():
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        source = (HERE/'rows.rs').read_text(encoding="utf-8")
        funcs = compile_rows(Path(tmp), source)
        selected = {}
        keys = {a: t[0] for a, t in (SPECS | PARENTS).items()}
        keys.update({SIGNED: '17varint_decode_i64', SNAP: 'heartbeatNtB'})
        for a, key in keys.items():
            selected[a], = [f for f in funcs if key in f[2]]
        # u32 and u64 error specializations share a single identical target.
        o, i, sym = next(f for f in funcs if 'invalid_varint_discriminanty' in f[2])
        x, j, _ = selected[INVALID]
        check(o.section(i) == x.section(j) and not o.rel.get(i), 'invalid alias')
        return selected, sym


def require_body(source, target, refs):
    for r in refs:
        off = r['offset']
        check(source[off:off+4] == bytes(4), 'nonzero object field')
    result = compare(source, target, refs)
    check(result['relocation_qualified'], 'outside RELA mismatch')
    return result


def destinations(a, body, refs):
    return [a+r['offset']+4+struct.unpack_from('<i', body, r['offset'])[0] for r in refs]


def measure(data, built):
    funcs, alias = built
    check(sha(data) == SHA, 'wrong target')
    tgt = frame['Target'](data)
    elf = ELFFile(io.BytesIO(data))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return data[pos:pos+n]

    def decode(a):
        f = tgt.fdes[a]
        check(tgt.table[a] == f['fde'], 'unwind index')
        body = read(a, f['range'])
        ins = {i.address: i for i in md.disasm(body, a)}
        check(sum(i.size for i in ins.values()) == len(body), 'instruction coverage')
        return body, ins

    dyn = {**GOT, **{k: v[0] for k, v in LOCS.items()}}
    rela = elf.get_section_by_name('.rela.dyn').data()
    actual = [(p, k, v) for p, k, v in struct.iter_unpack('<QQq', rela) if p in dyn]
    check(sorted(actual) == sorted((p, 8, v) for p, v in dyn.items()), 'relative bindings')

    _, parent = decode(0x2b6aea0)
    evidence, blob = {}, b''
    for a, (key, seq, site) in PARENTS.items():
        obj, idx, name = funcs[a]
        source = obj.section(idx)
        target, ins = decode(a)
        check(len(source) != len(target), 'review parent extent')
        call = parent[site]
        check(call.bytes[0] == 0xe8 and call.operands[0].imm == a, 'incoming call')
        code = {i.address:i for i in md.disasm(source, 0)}
        check(sum(i.size for i in code.values()) == len(source), 'object disassembly')
        rels = list(bundle['relocations'](obj, idx))
        calls = [i for i in ins.values() if i.mnemonic == 'call']
        local = [i for i in code.values() if i.mnemonic == 'call']
        for r, i, j, role in zip(rels, calls, local, seq, strict=True):
            dest = ROLES[role]
            check(i.bytes[0] == 0xe8 and i.operands[0].imm == dest, 'callee')
            check(j.bytes == bytes.fromhex('e800000000') and r['offset'] == j.address+1
                  and (r['type'],r['addend']) == (4,-4) and
                  r['symbol'].removeprefix('.text.') == funcs[dest][2], 'source edge')
            r.update(target_site=hex(i.address), role=role, destination=hex(dest))
        evidence[hex(a)] = dict(caller=hex(site), caller_hex=call.bytes.hex(), symbol=name,
            fde=hex(tgt.fdes[a]['fde']), source_size=len(source), target_size=len(target),
            source_sha256=sha(source), target_sha256=sha(target), calls=rels,
            stores=STORES[seq], target_paths=paths(ins, seq), source_paths=paths(code, seq),
            target_asm=listing(ins), source_asm=listing(code), offset=len(blob))
        blob += source
    obj, idx, name = funcs[SIGNED]
    body, ins = decode(SIGNED)
    ref = [i for i in ins.values() if i.mnemonic == 'call' or i.mnemonic == 'lea' and 'rip' in i.op_str]
    check([i.address+i.size+i.disp for i in ref] == [0x5fdc8c, 0x64e6c38, 0x64e6c40], 'i64 fields')
    source = obj.section(idx)
    scalar = dict(source_size=len(source), target_size=len(body), symbol=name,
                  source_sha256=sha(source), target_sha256=sha(body), offset=len(blob),
                  target_asm=listing(ins), relocations=list(bundle['relocations'](obj,idx)))
    blob += source
    rows = []
    for a, (_, n, expected) in SPECS.items():
        obj, idx, name = funcs[a]
        b = obj.section(idx)
        t, ins = decode(a)
        check(len(t) == len(b) == n, 'extent')
        refs = [i for i in ins.values() if i.mnemonic == 'call' or any(
            op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
            for op in i.operands)]
        rels = []
        for (off, kind, add, ref), dest, i in zip(obj.rel.get(idx, []), expected, refs, strict=True):
            sym, _, sec, _, _ = obj.syms[ref]
            sym = sym or obj.section_name(sec)
            check(add == -4 and off+4 == i.address+i.size-a and
                  a+off+4+struct.unpack_from('<i', t, off)[0] == dest, 'PC binding')
            r = dict(offset=off, type=kind, width=4, addend=add, symbol=sym, destination=hex(dest))
            if dest in LITERALS:
                _, _, j, offset, size = obj.syms[ref]
                raw = obj.section(j)[offset:offset+size] if size else obj.section(j)
                check(kind == 2 and read(dest, len(raw)) == raw == LITERALS[dest], 'literal')
                r['literal_hex'] = raw.hex()
            elif dest in funcs:
                check(kind == 4 and i.bytes[0] == 0xe8 and
                      sym.removeprefix('.text.') == funcs[dest][2], 'direct symbol')
            elif dest in GOT:
                target = GOT[dest]
                check(kind == 9 and i.bytes[:2] == b'\xff\x15' and target in tgt.fdes, 'GOT')
                if target in funcs:
                    check(sym == (alias if dest == 0x64e6c40 else funcs[target][2]), 'cross-crate symbol')
                else:
                    check(('unwrap_failed' if dest == 0x64df830 else 'panic_const_sub_overflow')
                          in sym, 'panic role')
                r['resolved'] = hex(target)
            elif dest in LOCS:
                path, file, line, col = LOCS[dest]
                check(kind == 2 and i.mnemonic == 'lea' and read(path, len(file)) == file.encode()
                      and read(dest+8, 16) == struct.pack('<QII', len(file), line, col), 'location')
                loc = obj.section(sec)
                check(len(loc) == 24 and obj.rel[sec][0][:3] == (0, 1, 0), 'object location')
                r.update(target_location=[file, line, col], source_location=list(struct.unpack_from('<II', loc, 16)))
            else:
                check(kind == 2 and i.mnemonic == 'lea' and obj.section(sec) == bytes(16), 'table')
                entries = []
                for j, (pos, ty, value, symbol) in enumerate(obj.rel[sec]):
                    at = dest+struct.unpack('<i', read(dest+4*j, 4))[0]
                    check(pos == j*4 and ty == 2 and obj.syms[symbol][2] == idx
                          and at == a+value-pos and at in ins, 'jump target')
                    entries.append(hex(at))
                check(len(entries) == 4, 'jump table length')
                r.update(jump_targets=entries, table_hex=read(dest, 16).hex())
            rels.append(r)
        check(destinations(a, t, rels) == expected, 'destinations')
        f = tgt.fdes[a]
        rows.append(dict(start=hex(a), size=n, symbol=name, offset=len(blob), register=False,
                         fde=hex(f['fde']), cie_va=hex(f['cie']), source_sha256=sha(b),
                         target_sha256=sha(t), relocations=rels,
                         asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                              for i in ins.values()],
                         **frame['extract_frame'](obj, idx), **require_body(b, t, rels)))
        blob += b

    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=len(rows), rows=rows,
               parents=evidence, signed=scalar, identical_error_alias=alias)
    rec['unwind'] = frame['verify_records'](rec, tgt)
    return rec, blob


def listing(ins):
    return [f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins.values()]


def controls(data, rec, blob):
    check(measure(data, build()) == (rec, blob), 'repeat build drift')
    t = frame['Target'](data)
    count = 0
    for row in rec['rows']:
        a, n, off = int(row['start'], 16), row['size'], row['offset']
        src = blob[off:off+n]
        rels = row['relocations']
        for pos in range(n+1):
            bad = bytearray(t.body(a, n))
            if pos == n:
                bad.pop()
            else:
                bad[pos] ^= 1
            if len(bad) == n and destinations(a, bad, rels) == SPECS[a][2]:
                try:
                    require_body(src, bytes(bad), rels)
                except ValueError:
                    pass
                else:
                    raise AssertionError((hex(a), pos))
            count += 1
    print('identical object builds, rejected helper mutations including truncation', count)
    # Keep each altered instruction decodable. Exercise the flow checks without the digest guard.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    # Same wire order, different layout. A call-only check would miss this.
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        model = (HERE/'rows.rs').read_text(encoding="utf-8")
        wrong = model.replace('pub sig: BlockSignature,\n    pub payload: Pair,',
                              'pub payload: Pair,\n    pub sig: BlockSignature,')
        funcs = compile_rows(Path(tmp), wrong)
        (o, j, _), = [f for f in funcs if '4pair' in f[2]]
        calls = list(bundle['relocations'](o, j))
        expected = rec['parents']['0x2706fa0']['calls']
        check([x['symbol'] for x in calls] == [x['symbol'] for x in expected], 'control calls')
        try:
            paths({i.address:i for i in md.disasm(o.section(j), 0)}, PAIR)
        except ValueError as e:
            check(str(e) == 'output sig', 'wrong layout rejection')
            print('rejected payload-first pair with identical five callees')
        else:
            raise AssertionError('accepted payload-first pair')
    for a, (_, seq, _) in PARENTS.items():
        sites = ([0x2706cf0, 0x2706cb1, 0x2706d6c, 0x2706f5e, 0x2706de5]
                 if seq == HEART else [0x270708c, 0x27072e6, 0x2707316, 0x27073c1])
        original = t.body(a, t.fdes[a]['range'])
        for site in sites:
            i = next(md.disasm(original[site-a:], site))
            bad = bytearray(original)
            bad[site-a+i.size-1] ^= 1
            altered = {j.address:j for j in md.disasm(bad, a)}
            check(sum(j.size for j in altered.values()) == len(bad), 'lost boundary')
            try:
                paths(altered, seq)
            except ValueError as e:
                print('rejected', hex(site), str(e))
            else:
                raise AssertionError(hex(site))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/TARGET).read_bytes()
    check(sha(data) == SHA, 'wrong node')
    print('RE-005 node #115', SHA, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
    rec, blob = measure(data, build())
    for a, row in rec['parents'].items():
        print(a, 'object/ELF', row['source_size'], row['target_size'],
              'path cases', len(row['target_paths']), 'extent mismatch')
    print(hex(SIGNED), 'object/ELF', rec['signed']['source_size'], rec['signed']['target_size'])
    for row in rec['rows']:
        print(row['start'], 'raw', row['raw_equal_bytes'], 'of', row['size'],
              'outside', row['equal_non_relocation_bytes'], 'fields', len(row['relocations']))
    print(rec['unwind'])
    if args.controls:
        controls(data, rec, blob)
    raw = json.dumps(rec, indent=2)+'\n'
    if args.write:
        (HERE/'records.json').write_text(raw, encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(raw == (HERE/'records.json').read_text(encoding="utf-8") and blob == (HERE/'bodies.bin').read_bytes(),
          'stored comparison drift')


if __name__ == '__main__':
    main()
