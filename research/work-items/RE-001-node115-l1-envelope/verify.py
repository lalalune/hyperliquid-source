"""RE-001 #3929. Compare two distinct Envelope monomorphizations in node #115."""
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-ownership'))
from inventory import own, check, sha
from pair.verify import ELFFile, symbols, section, name, refs, data, dest, u32, record, compare

EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', '0x59230d0 625 551 549 19 control 625 27', '0x5923510 1020 952 944 19 control 1020 27', '0x52a3940 908 862 856 13 wrong sequence [52, 424, 429, 439]', '0x5283290 908 864 856 13 wrong sequence [52, 424, 429, 439]', '0x59d92b0 359 343 343 4 wrong sequence -', '0x53cad70 411 370 363 12 runtime caller', '0x53cb060 769 730 721 12 runtime caller', 'bodies.bin cd2701f3f5f65212cf629dfe9c5a2c8d31851f0f720ba37e65c53bb51fe370ca', 'comparison.json ba2f59b4fba43f799da9885da56e4eee49806e32010dc572913e58585280f605']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


BORROW, OWN = 0x59230d0, 0x5923510
GOT = 0x64e4d08
HEX = ('to_hex_raw', GOT)
SIG = 'types..Signature$GT$9serialize'
ACTION = '..Action$GT$9serialize'
FLAG, NONCE = ('isFrontend', 0x9380a0), ('nonce', 0x937a83)
WRITE, BUFFER = ('write_str', 0x57cf860), ('write_str', 0x57cf5d0)
EXPECTED = {
    BORROW: [('write_map_len', 0x57ce100), ('write_array_len', 0x57ceba0),
             ('signature', 0x937aa4), WRITE, (SIG, 0x53d7120),
             ('vaultAddress', 0x938094), WRITE, HEX, WRITE, ('action', 0x937b61), WRITE,
             (ACTION, 0x4d84400), FLAG, WRITE, ('serialize_bool', 0x52eff10),
             NONCE, WRITE, ('write_uint', 0x57d00b0), ('serialize_field', 0x59d83a0)],
    OWN: [('write_map_len', 0x57cdfd0), ('write_array_len', 0x57cee80), (SIG, 0x53d72b0),
          HEX, BUFFER, (ACTION, 0x4d86d80), FLAG, BUFFER, ('serialize_bool', 0x52f0010),
          NONCE, BUFFER, ('write_uint', 0x57cfd20), ('serialize_field', 0x59d92b0)]
         + [('do_reserve_and_handle', 0x5963a10)]*6,
}
BATCH_REF, BATCH_VEC = 0x53cad70, 0x53cb060
BATCH_NONCE = ('broadcaster_nonce', 0x925209)
BATCHES = {
    BATCH_REF: [('write_map_len',0x57ce100), ('write_array_len',0x57ceba0),
                ('signed_actions',0x9251f0), WRITE, ('collect_seq',0x52a3940),
                ('broadcaster',0x9251fe), WRITE, HEX, WRITE, BATCH_NONCE, WRITE,
                ('write_uint',0x57d00b0)],
    BATCH_VEC: [('collect_seq',0x5283290), HEX, BUFFER, BATCH_NONCE, ('write_uint',0x57cfd20)]
               + [('do_reserve_and_handle',0x5963a10)]*7,
}
UNITS = {BORROW: 12, OWN: 16, BATCH_REF: 12, BATCH_VEC: 16}


def archive(path):
    definitions = {}
    functions = []
    for member in subprocess.check_output(['ar', 't', path], text=True).splitlines():
        if not member.startswith('probe.envelope.'):
            continue
        obj = ELFFile(BytesIO(subprocess.check_output(['ar', 'p', path, member])))
        for s in symbols(obj).iter_symbols():
            if not s.name or not isinstance(s['st_shndx'], int):
                continue
            definitions[s.name] = obj, s
            if 'envelope..Envelope$GT$9serialize' in s.name and s['st_size'] > 3:
                functions.append((obj, s))
    check(len(functions) == 2, 'writer pair')
    return definitions, functions


def extract(obj, sym):
    sec = section(obj, sym)
    body = sec.data()
    check(sym['st_info']['type'] == 'STT_FUNC' and not sym['st_value']
          and sym['st_size'] == len(body), sym.name)
    rels = [dict(offset=r['r_offset'], type=r['r_info_type'], width=4,
                 addend=r['r_addend'], symbol=name(obj, s)) for r, s in refs(obj, sec)]
    return body, rels


def cfi(obj, sym, im, fde):
    frame = obj.get_section_by_name('.eh_frame')
    ref, = [r for r, s in refs(obj, frame) if s['st_shndx'] == sym['st_shndx']]
    check(ref['r_info_type'] == 2 and not ref['r_addend'] and fde['lsda'] is None, 'frame')
    pos = ref['r_offset']-8
    src = record(frame.data(), pos)
    cie = record(frame.data(), pos+4-u32(src, 4))
    target = record(im.data, im.offset(fde['fde']))
    check(record(im.data, im.offset(fde['cie'])) == cie and
          src[12:].rstrip(b'\0') == target[12:].rstrip(b'\0') and
          u32(src, 12) == sym['st_size'] and src[16] == 0, ('CFI', src.hex(), target.hex()))
    return dict(cie=cie.hex(), source=src.hex(), target=target.hex(),
                cie_va=hex(fde['cie']), fde_va=hex(fde['fde']))


def inspect(im, fdes, a, run):
    units = UNITS[a]
    defs, funcs = archive(ROOT/'work/l1-envelope'/run/f'{units}.a')
    target = im.data[im.offset(a):im.offset(a)+fdes[a]['end']-a]
    if a in BATCHES:
        funcs = [(o,s) for key,(o,s) in defs.items() if 'envelope..Batch$GT$9serialize' in key
                 and s['st_size'] > 3]
        check(len(funcs)==2, 'batch writers')
    # Both specializations at 12 units have the same size. Select by the writer flag offset.
    flag = b'\x41\x80\x7e' + bytes([11 if a in (BORROW,BATCH_REF) else 27])
    flag = {BATCH_REF: bytes.fromhex('807a0b00'), BATCH_VEC: bytes.fromhex('0fb66a1b')}.get(a,flag)
    (obj, sym), = [(o, s) for o, s in funcs if flag in section(o, s).data()[:70]]
    body, rels = extract(obj, sym)
    row = dict(start=a, end=fdes[a]['end'], symbol=sym.name, units=units,
               target_hex=target.hex(), source_hex=body.hex(), relocations=rels,
               target_body_sha256=sha(target), source_body_sha256=sha(body))
    if len(body) == len(target):
        row.update(compare(body, target, rels))
    if run == 'control':
        check(not row.get('relocation_qualified'), 'predicate control')
        return row
    check(row.get('relocation_qualified'), (hex(a), len(body), len(target)))
    row['unwind'] = cfi(obj, sym, im, fdes[a])
    bindings = []
    for field, (_, s), (expect, va) in zip(rels, refs(obj, section(obj, sym)), (EXPECTED | BATCHES)[a], strict=True):
        i, k, symbol = field['offset'], field['type'], field['symbol']
        check(field['addend'] == -4 and not u32(body, i) and dest(target, a, i) == va, field)
        entry = dict(offset=i, destination=hex(va))
        if im.within(va, '.rodata'):
            part, label = (obj, s) if isinstance(s['st_shndx'], int) else defs[symbol]
            raw = expect.encode()
            check(k == 2 and data(part, label)[:len(raw)] == raw ==
                  im.data[im.offset(va):im.offset(va)+len(raw)], (symbol, expect))
            entry['literal'] = expect
        else:
            check(expect in symbol, (expect, symbol))
            if va == GOT:
                check(k == 9 and body[i-2:i] == b'\xff\x15' and im.relative[va] == 0x2eabb50, field)
                va = im.relative[va]
            else:
                check(k == 4 and body[i-1] == 232, field)
            entry.update(callee=hex(va), end=hex(fdes[va]['end']))
            key = symbol.removeprefix('.text.')
            if key in defs:
                helper, fn = defs[key]
                size = fn['st_size']
                entry.update(object_bytes=size, target_bytes=fdes[va]['end']-va)
                if size == entry['target_bytes'] and fn['st_info']['type'] == 'STT_FUNC':
                    other = section(helper, fn)
                    if helper.get_section_by_name('.rela'+other.name):
                        src, mask = extract(helper, fn)
                        dst = im.data[im.offset(va):im.offset(va)+size]
                        entry['helper_unmasked_differences'] = len(compare(src, dst, mask)['non_relocation_difference_offsets'])
        bindings.append(entry)
    row['bindings'] = bindings
    check(not compare(body, target, rels[1:])['relocation_qualified'], 'missing relocation')
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        same = compare(body, bad, rels)['relocation_qualified']
        changed = any(dest(bad, a, r['offset']) != int(r['destination'], 16) for r in bindings)
        check(same == changed, ('single bit', i))
    if a in (BORROW,BATCH_REF):
        alt, = [(o,s) for o,s in funcs if s.name != sym.name]
        raw, mask = extract(*alt)
        row['other_writer'] = dict(symbol=alt[1].name, **compare(raw, target, mask))
        check(len(row['other_writer']['non_relocation_difference_offsets']) == (6 if a==BORROW else 4), 'writer control')
    return row


SEQ_REF, SEQ_VEC, EXPIRY = 0x52a3940, 0x5283290, 0x59d92b0
LOCATION = 0x64a46c8


def helpers(im, fdes, records, run):
    sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-margin-closure'))
    from rebuild import frames, ERROR, FREE, RESUME
    defs, funcs = archive(ROOT/'work/l1-envelope'/run/'16.a')
    names = {r['start']: r['symbol'] for r in records}
    check(set(names.values()) == {s.name for _,s in funcs}, 'different instantiations')
    expire = records[1]['relocations'][12]['symbol'].removeprefix('.text.')
    elf = ELFFile(BytesIO(im.data))
    dyn = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_info_type']==7}
    out = []
    for a in (SEQ_REF, SEQ_VEC, EXPIRY):
        if a == EXPIRY:
            obj, sym = defs[expire]
            expected = [('write_uint', 0x57cfd20)] + [('do_reserve_and_handle', 0x5963a10)]*3
        else:
            first = BORROW if a == SEQ_REF else OWN
            writer = (names[first], first)
            temp = (names[OWN], OWN)
            # Select the source from its first Serialize operand, independently of size.
            (obj, sym), = [(o,s) for key,(o,s) in defs.items() if '11collect_seq' in key
                           and s['st_size'] and s['st_info']['type']=='STT_FUNC'
                           and o.get_section_by_name('.rela'+section(o,s).name)
                           and any(names[first] in r['symbol'] for r in extract(o,s)[1][1:2])]
            expected = [('write_array_len', 0x57ceba0 if first==BORROW else 0x57cee80),
                        writer, writer, ('SerializeSeq$GT$3end', 0x5306e90 if first==BORROW else 0x5306d60),
                        ('_rjem_malloc', 0x64df480, 0x6355830), writer, temp, FREE,
                        ('location', LOCATION), ('panic_const_add_overflow', 0x64df520, 0x1681da0),
                        ERROR, FREE, RESUME]
        code = section(obj, sym)
        body, rels = extract(obj, sym)
        target = im.data[im.offset(a):im.offset(a)+fdes[a]['end']-a]
        check(len(body)==len(target), 'length')
        row = dict(start=a, end=fdes[a]['end'], symbol=sym.name, units=16,
                   target_hex=target.hex(), source_hex=body.hex(), relocations=rels,
                   target_body_sha256=sha(target), source_body_sha256=sha(body),
                   unwind=frames(obj, code, im, fdes[a]), **compare(body,target,rels))
        check(row['relocation_qualified'], hex(a))
        if a==EXPIRY:
            check(target[67:75]+target[84:88] == b'expiresAfter', 'expiry key')
        bindings = []
        for r,(_,s),ref in zip(rels,refs(obj,code),expected,strict=True):
            pattern,va,*got = ref
            i,k = r['offset'],r['type']
            check(r['addend']==-4 and u32(body,i)==0 and dest(target,a,i)==va, r)
            entry = dict(offset=i,destination=hex(va))
            if va == LOCATION:
                part,loc = (obj,s) if isinstance(s['st_shndx'],int) else defs[s.name]
                ptr, = refs(part,section(part,loc))
                p,path = ptr
                check(k==2 and p['r_offset']==p['r_addend']==0 and p['r_info_type']==1, 'Location')
                unit,label = (part,path) if isinstance(path['st_shndx'],int) else defs[path.name]
                src = data(part,loc)
                dst = im.data[im.offset(va):im.offset(va)+24]
                addr = im.relative[va]
                x = data(unit,label)[:u32(src,8)]
                y = im.data[im.offset(addr):im.offset(addr)+u32(dst,8)]
                check(x.endswith(b'/rmp-serde-1.3.0/src/encode.rs') and
                      y.endswith(b'/rmp-serde/src/encode.rs') and
                      src[16:]==dst[16:]==bytes.fromhex('0d02000011000000'), 'path/line/column')
                entry.update(source_location=src.hex(), target_location=dst.hex(), path_va=hex(addr),
                             source_path_sha256=sha(x), target_path_sha256=sha(y))
            else:
                check(pattern in r['symbol'] and k==(9 if got else 4) and
                      (body[i-2:i]==b'\xff\x15' if got else body[i-1]==232), r)
                if ref==RESUME:
                    stub = im.data[im.offset(va):im.offset(va)+6]
                    check(stub[:2]==b'\xff\x25' and imports[dest(stub,va,2)]==pattern,'unwind')
                else:
                    if got:
                        check(im.relative[va]==got[0], 'GOT')
                        va = got[0]
                    entry.update(callee=hex(va),end=hex(fdes[va]['end']))
            bindings.append(entry)
        row['bindings'] = bindings
        check(not compare(body,target,rels[1:])['relocation_qualified'], 'missing mask')
        for i in range(len(body)):
            bad = bytearray(target)
            bad[i] ^= 1
            survives = compare(body,bad,rels)['relocation_qualified']
            moved = any(dest(bad,a,b['offset'])!=int(b['destination'],16) for b in bindings)
            check(survives==moved, i)
        out.append(row)
    for left,right in [(out[0],out[1]),(out[1],out[0])]:
        wrong = compare(bytes.fromhex(left['source_hex']),bytes.fromhex(right['target_hex']),
                        left['relocations'])
        left['other_sequence_differences'] = wrong['non_relocation_difference_offsets']
        check(len(left['other_sequence_differences'])==4, 'wrong sequence')
    return out


def save(path, value):
    if sys.argv[1:] == ['--write']:
        (HERE/path).write_bytes(value)
    check((HERE/path).read_bytes() == value, path)
    print(path, sha(value))


if __name__ == '__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data) == own.SHA, 'node')
    fdes = {r['start']: r for r in own.fde_extents(im.data)[1] if r['section'] == '.text'}
    print(own.SHA, subprocess.check_output(['rustc','+1.95.0','--version'], text=True).strip())
    records, controls, bodies = [], [], b''
    for a in EXPECTED:
        row = inspect(im, fdes, a, 'first')
        check(row == inspect(im, fdes, a, 'second'), 'rebuild')
        control = inspect(im, fdes, a, 'control')
        controls.append(control)
        row['source_offset'] = len(bodies)
        bodies += bytes.fromhex(row['source_hex'])
        records.append(row)
        print(hex(a), row['bytes'], row['raw_equal_bytes'], row['non_relocation_bytes'],
              len(row['relocations']), 'control', len(control['source_hex'])//2,
              len(control.get('non_relocation_difference_offsets', [])))
    extra = helpers(im,fdes,records,'first')
    check(extra==helpers(im,fdes,records,'second'), 'helper rebuild')
    for row in extra:
        row['source_offset'] = len(bodies)
        bodies += bytes.fromhex(row['source_hex'])
        records.append(row)
        print(hex(row['start']), row['bytes'], row['raw_equal_bytes'], row['non_relocation_bytes'],
              len(row['relocations']), 'wrong sequence', row.get('other_sequence_differences', '-'))
    for a,seq in zip(BATCHES,extra[:2],strict=True):
        row = inspect(im,fdes,a,'first')
        check(row == inspect(im,fdes,a,'second'), 'batch rebuild')
        check(any(seq['symbol'] in r['symbol'] for r in row['relocations']), 'sequence identity')
        row['source_offset'] = len(bodies)
        bodies += bytes.fromhex(row['source_hex'])
        records.append(row)
        print(hex(a), row['bytes'], row['raw_equal_bytes'], row['non_relocation_bytes'],
              len(row['relocations']), 'runtime caller')
    save('bodies.bin', bodies)
    doc = dict(sha256=own.SHA, records=records, controls=controls)
    save('comparison.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())
