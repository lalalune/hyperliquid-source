"""RE-005 #3929. Static comparison of the twelve-way Vec writer."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WI = ROOT / 'research/work-items'
PRIOR = WI / 'RE-005-i3929-serialization-rebuild-envelope12-writer'
frame = runpy.run_path(str(WI / 'RE-005-node115-serialization-unwind-wave2/verify.py'))
check = frame['check']
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare

TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, END, TABLE = 0x542cc40, 0x542cfc0, 0x924120
CALLEES = {
    'u32$u20$as': 0x5821f30, 'm_callees..Big0': 0x581f160,
    'm_callees..State4e09': 0x4e09fe0, 'varint_usize': 0x5822910,
    'OutHash32': 0x5822260, 'encode_slice432': 0x4fb5fb0,
    'memcpy': 0x64df508, 'reserve21do_reserve': 0x5963a10,
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(scalar='f64'):
    model = PRIOR / 'model.rs'
    src = (PRIOR / 'probe.rs').read_text(encoding="utf-8")
    check(sha(model.read_bytes()) == '9b6eef75d1d8a1f47ef47e675e570a392b0bd40abed77dcd7c7d6bb15aa0974e'
          and sha(src.encode()) == 'c729f682ea344083359ee5cde43e19816628ce20675801779be855b5b5461fb5',
          'prior harness drift')
    if scalar:
        src = src.replace('V11([u8; 8])', f'V11({scalar})').replace(
            'b.encode(e)?;', 'e.writer().write(&b.to_le_bytes())?;')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        out = Path(tmp)
        (out / 'probe.rs').write_text(src, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes']
        subprocess.run(flags + ['--crate-type=rlib', '--crate-name=writer_model', '-Cembed-bitcode=yes',
                                model, '-o', 'libwriter_model.rlib'], check=True, cwd=out)
        subprocess.run(flags + ['-Clto=thin', '-Ccodegen-units=4', '-Csave-temps',
                                '--extern', 'writer_model=libwriter_model.rlib', 'probe.rs'],
                       check=True, cwd=out)
        (obj, idx, symbol), = (r for r in frame['collect_objs'](out) if '5probe2go' in r[2])
        code = obj.section(idx)
        if scalar != 'f64':
            return code
        rels, arms = [], []
        for off, kind, add, ref in sorted(obj.rel[idx]):
            name, ty, sec, val, size = obj.syms[ref]
            r = dict(offset=off, type=kind, width=4, addend=add, symbol=name or obj.section_name(sec))
            if kind == 2 and ty == 3:
                check(not arms and obj.section_name(sec) == '.rodata.' + symbol
                      and len(obj.section(sec)) == 48, 'table section')
                for pos, k, a, sym in sorted(obj.rel[sec]):
                    _, _, dest, value, _ = obj.syms[sym]
                    check(pos == 4*len(arms) and k == 2 and dest == idx, 'arm relocation')
                    arms.append(dict(offset=pos, type=k, addend=a, entry=value+a-pos))
                r['target'] = hex(TABLE)
            elif kind == 2:
                check(size == 4, 'constant size')
                r['tag'] = struct.unpack_from('<I', obj.section(sec), val)[0]
            else:
                dest, = (v for key, v in CALLEES.items() if key in name)
                check(kind == (9 if name == 'memcpy' else 4), 'call kind')
                r['target'] = hex(dest)
            rels.append(r)
        return dict(symbol=symbol, rust_sha256=sha(src.encode()), relocations=rels,
                    table_relocations=arms, **frame['extract_frame'](obj, idx)), code


def read_ro(tgt, address, size):
    s = tgt.secs['.rodata']
    offset = address - s['address']
    check(0 <= offset <= s['size'] - size, 'rodata bounds')
    return tgt.data[s['offset']+offset:s['offset']+offset+size]


def validate(tgt, row, code, target, table):
    rels = row['relocations']
    check(len(code) == len(target) == END-VA and len(rels) == 34, 'extent or relocation count')
    metrics = compare(code, target, rels)
    check(metrics['relocation_qualified'], 'non-relocation mismatch')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address: i for i in md.disasm(target, VA)}
    check(sum(i.size for i in ins.values()) == len(target), 'incomplete instruction stream')
    arms = [TABLE+d for d in struct.unpack('<12i', table)]
    check(arms == [VA+r['entry'] for r in row['table_relocations']], 'dispatch mismatch')
    tags, calls = set(), set()
    for r in rels:
        off = r['offset']
        kind = r['type']
        check(r['addend'] == -4 and r['width'] == 4 and code[off:off+4] == bytes(4), 'RELA field')
        dst = VA+off+4+struct.unpack_from('<i', target, off)[0]
        site = VA+off-{2: 3, 4: 1, 9: 2}[kind]
        check(site in ins and ins[site].size == VA+off+4-site, 'instruction boundary')
        if kind == 2:
            check(ins[site].mnemonic == 'lea', 'PC32 reference')
        else:
            check(ins[site].mnemonic == 'call', 'call site')
            calls.add(site)
        if 'tag' in r:
            tag = r['tag']
            check(0 <= tag < 12 and site == arms[tag] and
                  read_ro(tgt, dst, 4) == struct.pack('<I', tag), 'tag mismatch')
            tags.add(tag)
        else:
            check(hex(dst) == r['target'], 'callee or table mismatch')
    check(tags == set(range(12)) and len(calls) == 21 and
          calls == {a for a, i in ins.items() if i.mnemonic == 'call'}, 'missing edge')
    return metrics


def report(tgt, row, code):
    old = json.loads((PRIOR / 'observations.json').read_text(encoding="utf-8"))
    check(old['target_sha256'] == SHA, 'prior digest')
    for addr, info in old['helpers'].items():
        a = int(addr, 16)
        n = tgt.fdes[a]['range']
        check(a+n == int(info['end'], 16) and sha(tgt.body(a, n)) == info['sha256'], 'callee FDE')
    elf = ELFFile(io.BytesIO(tgt.data))
    dyn = elf.get_section_by_name('.rela.dyn')
    syms = elf.get_section(dyn['sh_link'])
    check([(r['r_info_type'], syms.get_symbol(r['r_info_sym']).name, r['r_addend'])
           for r in dyn.iter_relocations() if r['r_offset'] == CALLEES['memcpy']] ==
          [(6, 'memcpy', 0)], 'memcpy GOT')
    caller = 0x58230c0
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = {i.address: i.address+5+struct.unpack_from('<i', i.bytes, 1)[0]
             for i in md.disasm(tgt.body(caller, tgt.fdes[caller]['range']), caller)
             if i.mnemonic == 'call' and i.bytes[0] == 0xe8}
    check(calls.get(0x58230fb) == END and calls.get(0x582317a) == VA, 'two-pass caller')
    fde = tgt.fdes[VA]
    check(tgt.table[VA] == fde['fde'] and fde['range'] == END-VA, 'FDE')
    target = tgt.body(VA, END-VA)
    table = read_ro(tgt, TABLE, 48)
    metrics = validate(tgt, row, code, target, table)
    matches = [hex(a) for a, f in tgt.fdes.items() if f['range'] == len(code)
               and compare(code, tgt.body(a, len(code)), row['relocations'])['relocation_qualified']]
    check(matches == [hex(VA)], 'non-unique match')
    for r in row['relocations']:
        if 'tag' in r:
            pos = r['offset']
            r['constant_va'] = hex(VA+pos+4+struct.unpack_from('<i', target, pos)[0])
    row.update(start=hex(VA), size=len(code), offset=0, fde=hex(fde['fde']), cie_va=hex(fde['cie']),
               source_sha256=sha(code), target_sha256=sha(target), matches=matches, **metrics)
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=1, rows=[row])
    rec['unwind'] = frame['verify_records'](rec, tgt)
    return rec, target, table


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
        key = f'node115-re005-envelope12-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork twelve-tag vector writer ({a:#x})",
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
    (ROOT / 'work').mkdir(exist_ok=True)
    data = (ROOT / TARGET).read_bytes()
    check(sha(data) == SHA, 'wrong node')
    print('RE-005 node #115', SHA, 'capstone', capstone.__version__, flush=True)
    tgt = frame['Target'](data)
    row, code = build()
    if args.controls:
        check((row, code) == build(), 'nondeterministic build')
    rec, target, table = report(tgt, row, code)
    print(hex(VA), 'raw', row['raw_equal_bytes'], 'of', len(code),
          'non-reloc equal', row['equal_non_relocation_bytes'], 'unique', row['matches'])
    print(rec['unwind'], flush=True)
    if args.controls:
        original = build(None)
        check(original == bytes.fromhex((PRIOR/'compiled.hex').read_text(encoding="utf-8")), 'prior negative drift')
        integer = build('u64')
        print('array', len(original), 'u64', len(integer), 'f64', len(code), flush=True)
        check(len(integer) == len(original) == 881, 'negative extent')
        for buf, offsets in [(target, [0, len(target)-1] + [r['offset'] for r in row['relocations']]),
                             (table, range(0, 48, 4))]:
            for off in offsets:
                bad = bytearray(buf)
                bad[off] ^= 1
                try:
                    if buf is table:
                        validate(tgt, row, code, target, bad)
                    else:
                        validate(tgt, row, code, bad, table)
                except ValueError:
                    continue
                raise ValueError(f'accepted mutation at {off}')
        print('two identical builds, 36 code and 12 jump-table mutations rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(code)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          code == (HERE/'bodies.bin').read_bytes(), 'committed evidence differs')
    if args.register:
        register(rec, code)


if __name__ == '__main__':
    main()
