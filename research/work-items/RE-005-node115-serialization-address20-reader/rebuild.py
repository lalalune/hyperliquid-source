"""Offline comparison of the fixed-width address reader. No node execution."""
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
ROOT = Path.cwd()
WI = ROOT / 'research/work-items'
frame = runpy.run_path(str(WI / 'RE-005-node115-serialization-unwind-wave2/verify.py'))
check = frame['check']
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare

TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = 0x581fec0
FORK = WI / 'RE-005-node115-serialization-addr20-u64-decode/harness/bincode-fork/src/lib.rs'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(src):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        out = Path(tmp)
        (out/'address.rs').write_text(src, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                 '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
        subprocess.run(flags + ['--crate-type=rlib', '--crate-name=bincode_fork', '-Cembed-bitcode=yes',
                                '-o', 'libbincode_fork.rlib', FORK], check=True, cwd=out)
        subprocess.run(flags + ['--crate-type=bin', '--emit=obj', '-Ccodegen-units=16',
                                '-Crelocation-model=pie', '--extern', 'bincode_fork=libbincode_fork.rlib',
                                '--crate-name=node', 'address.rs'], check=True, cwd=out)
        funcs = list(frame['collect_objs'](out))
        votes = {}
        for obj, idx, name in funcs:
            if '4vote' not in name:
                continue
            (offset, kind, addend, ref), = obj.rel[idx]
            sym, _, sec, _, _ = obj.syms[ref]
            rel = dict(offset=offset, type=kind, width=4, addend=addend,
                       symbol=sym or obj.section_name(sec))
            key = '5Timed' if '5Timed' in name else '3Sig'
            check(key in name and key in rel['symbol'] and key not in votes, 'callback symbol')
            votes[key] = obj.section(idx), name, rel, frame['extract_frame'](obj, idx)
        (obj, idx, name), = (r for r in funcs
                             if '7Address' in r[2] and '6Decode6decode' in r[2])
        check(not obj.rel.get(idx), 'unexpected relocation')
        return obj.section(idx), name, frame['extract_frame'](obj, idx), votes


def inspect_body(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address-VA: i for i in md.disasm(code, VA)}
    check(sum(i.size for i in ins.values()) == len(code) == 141, 'extent')
    branches = {i.address-VA: (i.mnemonic, i.operands[0].imm-VA)
                for i in ins.values() if i.mnemonic.startswith('j')}
    check(branches == {6: ('jne', 0x25), 0x12: ('ja', 0x86), 0x23: ('ja', 0x39),
                       0x2d: ('ja', 0x40)}, 'unsigned guard destinations')
    mask = (1 << 64) - 1
    def imm(at, op):
        i = ins[at]
        check(i.mnemonic == op and i.operands[1].type == capstone.CS_OP_IMM, 'immediate')
        return i.operands[1].imm & mask
    ceiling = imm(0xe, 'cmp')
    width = imm(0x18, 'add')
    last_short = imm(0x29, 'cmp')
    check(width == imm(0x2f, 'mov') == 20 and last_short == 19 and ceiling == mask-20,
          'byte budget and short-read bounds')
    check(imm(0xc, 'mov') == 2 and imm(0x82, 'mov') == 18, 'result tags')
    check(imm(3, 'cmp') == 1 and imm(0x48, 'add') == mask-19, 'mode and cursor')
    check(ins[0x1c].mnemonic == 'mov' and ins[0x1c].operands[0].mem.disp == 32,
          'charge before budget test')
    check(ins[0x44].mnemonic == 'lea' and ins[0x44].operands[1].mem.disp == width,
          'reader advance')
    return [f'{VA+k:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for k,i in ins.items()]


def measure(tgt, built):
    code, name, unwind, votes = built
    f = tgt.fdes[VA]
    check(f['range'] == len(code) and tgt.table[VA] == f['fde'], 'FDE')
    target = tgt.body(VA, f['range'])
    check(code == target, 'raw body')
    asm = inspect_body(target)
    matches = [hex(a) for a, g in tgt.fdes.items()
               if g['range'] == len(code) and tgt.body(a, len(code)) == code]
    check(matches == [hex(VA)], 'twin')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    callers = []
    for start, site in [(0x542bfd0, 0x542bfe8), (0x59d5ea0, 0x59d5ebc)]:
        size = tgt.fdes[start]['range']
        ins = list(md.disasm(tgt.body(start, size), start))
        check(sum(i.size for i in ins) == size, 'caller extent')
        call, = (i for i in ins if i.address == site)
        check(call.mnemonic == 'call' and call.bytes[0] == 0xe8 and
              site + 5 + struct.unpack_from('<i', call.bytes, 1)[0] == VA, 'xref')
        callers.append(dict(start=hex(start), size=size, site=hex(site), call=call.bytes.hex()))
    row = dict(start=hex(VA), size=len(code), symbol=name, offset=0, relocations=[],
               source_sha256=sha(code), target_sha256=sha(target), matches=matches,
               fde=hex(f['fde']), cie_va=hex(f['cie']), callers=callers, disassembly=asm,
               **unwind, **compare(code, target, []))
    rows = [row]
    for key, va, outer, lea, vector_call, vector, suffix in [
            ('5Timed', 0x5820c70, 0x5968f10, 0x5969029, 0x5969038, 0x58258f0, 0x542c290),
            ('3Sig', 0x5820e50, 0x4de6470, 0x4de647d, 0x4de6489, 0x5825e60, 0x542efe0)]:
        body, symbol, rel, cfi = votes[key]
        f = tgt.fdes[va]
        check(tgt.table[va] == f['fde'] and f['range'] == len(body), 'callback FDE')
        original = tgt.body(va, len(body))
        md.detail = True
        outer_code = tgt.body(outer, tgt.fdes[outer]['range'])
        refs = {i.address: i for i in md.disasm(outer_code, outer)}
        load, call = refs[lea], refs[vector_call]
        check(load.bytes[:3] == bytes.fromhex('488d15') and lea+7+load.disp == va and
              call.bytes[0] == 0xe8 and call.operands[0].imm == vector, 'callback and vector')
        off = rel['offset']
        calls = [(i.address, i.operands[0].imm) for i in md.disasm(original, va)
                 if i.mnemonic == 'call']
        check((rel['type'], rel['addend']) == (4, -4) and
              body[off-1:off+4] == bytes.fromhex('e800000000') and
              calls == [(va+off-1, suffix)], 'suffix PLT32 binding')
        rel = dict(rel, target=hex(suffix), target_size=tgt.fdes[suffix]['range'])
        metrics = compare(body, original, [rel])
        matches = [hex(a) for a,g in tgt.fdes.items() if g['range'] == len(body)
                   and compare(body, tgt.body(a, len(body)), [rel])['relocation_qualified']]
        check(matches == [hex(va)], 'callback match')
        rows.append(dict(start=hex(va), size=len(body), symbol=symbol, offset=len(code),
                         relocations=[rel], source_sha256=sha(body), target_sha256=sha(original),
                         matches=matches, fde=hex(f['fde']), cie_va=hex(f['cie']),
                         outer=hex(outer), lea=hex(lea), vector_call=hex(vector_call),
                         vector=hex(vector), **cfi, **metrics))
        code += body
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=len(rows), rows=rows)
    rec['unwind'] = frame['verify_records'](rec, tgt)
    return rec, code


def controls(src, built):
    check(build(src) == built, 'build drift')
    order = '        self.0 = tail;\n        dst.copy_from_slice(head);'
    reversed_order = '\n'.join(reversed(order.splitlines()))
    for variant, expected in [(src.replace(order, reversed_order), 142),
                              (src.replace('Octet; 20', 'u8; 20').replace('buf.map(Octet)', 'buf'), 128)]:
        result = build(variant)
        other = result[0]
        print('alternate callback extents and same body',
              [(len(result[3][k][0]), result[3][k][0] == built[3][k][0]) for k in ('5Timed', '3Sig')])
        check(len(other) == expected, 'negative extent')
        print('negative', expected, sha(other))
    code = built[0]
    for offset in range(len(code)):
        bad = bytearray(code)
        bad[offset] ^= 1
        check(compare(bytes(bad), code, [])['non_relocation_difference_offsets'] == [offset],
              'mutation accepted')
    for body, _, rel, _ in built[3].values():
        for offset in (0, len(body)-1, rel['offset']):
            bad = bytearray(body)
            bad[offset] ^= 1
            same = compare(body, bytes(bad), [rel])['relocation_qualified']
            check(same == (offset == rel['offset']), 'mask scope')
            if same:
                check(bad[rel['offset']:rel['offset']+4] != bytes(4), 'unlinked field mutation')
    print('two identical builds, 141 single-bit mutations detected')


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
        key = f'node115-re005-address20-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = {VA: 'charged 20-byte reader', 0x5820c70: 'timeout vote callback',
                 0x5820e50: 'QC vote callback'}[a]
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
    src = (HERE/'address.rs').read_text(encoding="utf-8")
    built = build(src)
    rec, code = measure(frame['Target'](data), built)
    for r in rec['rows']:
        print(r['start'], 'raw', r['raw_equal_bytes'], 'of', r['size'], 'unique',
              r['matches'], 'non-reloc', r['equal_non_relocation_bytes'])
    print(rec['unwind'])
    if args.controls:
        controls(src, built)
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(code)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          code == (HERE/'bodies.bin').read_bytes(), 'committed evidence differs')
    if args.register:
        register(rec, code)


if __name__ == '__main__':
    main()
