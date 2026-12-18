"""RE-006 #3915. Place both best-price readers and their actual tree step on #115."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PROBE = HERE.parent / 'RE-006-node115-orderbook-best-prices'
sys.path.insert(0, str(HERE.parent / 'RE-006-i3915-twap-link'))
from verify import (SHA, SHARD, Target, byte_windows_io, check, equal, flip,
                    prior, reject, sha, unwind, word)

spec = importlib.util.spec_from_file_location('option', HERE.parent / 'RE-006-level-option-2ddd410/verify.py')
option = importlib.util.module_from_spec(spec)
spec.loader.exec_module(option)

# Iterator, its two navigate.rs Locations, and both pairs of best-price readers.
GROUPS = (
    (0x2389af0, (0x642fbc0, 0x642e318), (0x22f6370, 0x22f6860, 0x22f6600, 0x22f6af0)),
    (0x37c5dd0, (0x646ebd8, 0x646aa60), (0x46df820, 0x46dfb90, 0x46df360, 0x46df5c0)),
    (0x5138500, (0x64a3718, 0x64a2068), (0x50eaf10, 0x50eb1a0, 0x50eb430, 0x50eb690)),
)
STARTS = [a for _, _, group in GROUPS for a in group]
CALLS = [(0x23e3b40, 0x8e), (0x294d730, 0x6e), (0x23f0a80, 0x529), (0x23d4790, 0x39),
         (0x2dd34f0, 0x479), (0x38d9ee0, 0x5ca), (0x38d2790, 0x19), (0x38e0100, 0x32d),
         (0x543f7c0, 0x84), (0x543fb50, 0x6e), (0x5185700, 0x381)]
STEP = 'alloc..collections..btree..map..Iter$LT$K$C$V$GT$'
GOT = 0x64df830


def build(units):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        p = Path(tmp)
        shutil.copytree(PROBE / 'harness', p / 'crate', ignore=shutil.ignore_patterns('target'))
        lib = p / 'crate/src/lib.rs'
        source = lib.read_text()
        start = source.index('/// Stand-in')
        end = source.index("impl<'a, K, V> Iterator", start)
        source = source[:start] + source[end:]
        equal(source.count('tree_next(it)'), 1)
        lib.write_text(source.replace('tree_next(it)', 'it.next()'))
        cmd = ['cargo', '+1.95.0', 'build', '--release', '-j3', '--locked', '--offline']
        subprocess.run(cmd, cwd=p / 'crate', check=True, env=dict(
            os.environ, RUSTFLAGS='-Csave-temps', CARGO_HOME=str(p / 'home'),
            CARGO_TARGET_DIR=str(p / 'out'), CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units)))
        functions = {}
        for path in sorted((p / 'out/release/deps').glob('orderbook_best_prices-*.orderbook_best_prices.*.rcgu.o')):
            if path.name.endswith('.rcgu.o.rcgu.o'):
                continue
            with path.open('rb') as f:
                if f.read(4) != b"\x7fELF":  # save-temps also keeps LLVM bitcode
                    continue
                f.seek(0)
                elf = ELFFile(f)
                st = elf.get_section_by_name('.symtab')
                for s in st.iter_symbols():
                    name = s.name
                    if s['st_info']['type'] != 'STT_FUNC' or not (
                            ('Book$LT$L$GT$' in name and 'best_' in name) or
                            (STEP in name and '4next17' in name)):
                        continue
                    idx = s['st_shndx']
                    sec = elf.get_section(idx)
                    check(s['st_value'] == 0 and sec.name == '.text.'+name and
                          s['st_size'] == len(sec.data()) and name not in functions, 'STT_FUNC')
                    functions[name] = len(sec.data()) if units != 5 else extract(elf, st, idx, sec)
        equal(len(functions), 6)
        return functions


def extract(elf, st, idx, sec):
    refs = elf.get_section_by_name('.rela.eh_frame')
    frames = elf.get_section(refs['sh_info']).data()
    pc, = [r['r_offset'] for r in refs.iter_relocations()
           if r['r_info_type'] == 2 and not r['r_addend'] and
           st.get_symbol(r['r_info_sym'])['st_shndx'] == idx]
    c = pc-4-word(frames, pc-4)
    check(0 <= c < pc-8 and word(frames, pc) == 0 and word(frames, pc+4) == len(sec.data()), 'PC')
    rels = elf.get_section_by_name('.rela'+sec.name)
    equal(rels['sh_info'], idx)
    if STEP in sec.name:
        r, = [r for r in refs.iter_relocations() if r['r_offset'] == c+19]
        equal((r['r_info_type'], r['r_addend'], st.get_symbol(r['r_info_sym']).name),
              (2, 0, 'DW.ref.rust_eh_personality'))
        return option.extract(elf, idx, sec)
    fields = []
    for r in rels.iter_relocations():
        sym = st.get_symbol(r['r_info_sym'])
        fields.append(dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'],
                           symbol=sym.name or elf.get_section(sym['st_shndx']).name.removeprefix('.text.')))
    return dict(body=sec.data().hex(), fields=fields, cie=frames[c:c+4+word(frames, c)].hex(),
                frame=frames[pc-8:pc-4+word(frames, pc-8)].hex())


def place(a, obj, destinations):
    b = bytearray.fromhex(obj['body'])
    fields = obj['fields']
    equal(len(fields), len(destinations))
    for r, dest in zip(fields, destinations):
        i = r['offset']
        equal((r['addend'], b[i:i+4]), (-4, bytes(4)))
        op = {2: b'\x48\x8d\x3d', 4: b'\xe8', 9: b'\xff\x15'}[r['kind']]
        equal(b[i-len(op):i], op)
        struct.pack_into('<i', b, i, dest+r['addend']-(a+i))
    return bytes(b)


def compare(t, a, obj, destinations):
    raw = bytes.fromhex(obj['body'])
    out = place(a, obj, destinations)
    ref = t.code(a)
    equal(out, ref)
    diff = [i for i, (u, v) in enumerate(zip(raw, ref)) if u != v]
    print(f'{a:#x}..{a+len(ref):#x} raw {sha(raw)} placed {sha(out)} diff {diff}')
    for j, r in enumerate(obj['fields']):
        i = r['offset']
        print(f"  +{i:#x} type {r['kind']} S={destinations[j]:#x} A=-4 {r['symbol']}")
        bad = list(destinations)
        bad[j] += 1
        reject(equal, place(a, obj, bad), ref)
    reject(place, a, obj, destinations[:-1])
    reject(equal, out[:-1], ref)
    reject(equal, flip(out, 0), ref)
    return out


def step(t, rel, a, locations, obj):
    fields = obj['fields']
    equal([r['kind'] for r in fields], [2, 9, 2, 9])
    equal(rel[GOT], 0x1680c10)
    equal(t.read('.got', GOT, 8), bytes(8))
    for dest, r, call in zip(locations, fields[::2], fields[1::2]):
        check(call['symbol'].endswith('6option13unwrap_failed'), 'panic function')
        path = r['path'].encode()
        check(path.endswith(b'/alloc/src/collections/btree/navigate.rs'), 'panic file')
        equal(t.read('.rodata', rel[dest], len(path)), path)
        data = bytes.fromhex(r['data'])
        equal(len(data), 24)
        equal(t.read('.data.rel.ro', dest, 24), data)
        reject(equal, flip(data, 16), t.read('.data.rel.ro', dest, 24))
        print(f'Location {dest:#x} -> {rel[dest]:#x} {path.decode()}', struct.unpack_from('<QII', data, 8))
    compare(t, a, obj, [locations[0], GOT, locations[1], GOT])
    # Re-encode the zPLR references in the source frame at its target VA.
    f = t.frames[a]
    c, p, table = f['cie'], f['fde'], f['lsda']
    cie, frame, lsda = (bytearray.fromhex(obj[k]) for k in ('cie', 'frame', 'lsda'))
    target = t.read('.eh_frame', c, len(cie))
    slot = c+19+struct.unpack_from('<i', target, 19)[0]
    equal(rel[slot], 0x5cad7b0)
    struct.pack_into('<i', cie, 19, slot-(c+19))
    equal(cie, target)
    struct.pack_into('<Ii', frame, 4, p+4-c, a-(p+8))
    struct.pack_into('<i', frame, 17, table-(p+17))
    equal(frame, t.read('.eh_frame', p, len(frame)))
    equal(lsda, t.read('.gcc_except_table', table, len(lsda)))
    reject(equal, flip(frame, 17), t.read('.eh_frame', p, len(frame)))
    reject(equal, flip(lsda, 0), t.read('.gcc_except_table', table, len(lsda)))
    print(f'  CIE {c:#x} personality slot {slot:#x} FDE {p:#x} {frame.hex()} LSDA {table:#x} {lsda.hex()}')


def verify(t, records, funcs):
    for name in ('.data.rel.ro', '.gcc_except_table'):
        section = t.elf.get_section_by_name(name)
        t.sections[name] = section['sh_addr'], section.data()
    rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name('.rela.dyn').data())
           if k == 8}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (caller, off) in zip(STARTS, CALLS):
        ins = {pc-caller: (op, arg) for pc, n, op, arg in cs.disasm_lite(t.code(caller), caller) if n == 5}
        equal(ins[off], ('call', hex(a)))
        print(f'xref {caller:#x}+{off:#x} -> {a:#x}')
    helpers = {n: obj for n, obj in funcs.items() if STEP in n}
    equal(sorted(len(bytes.fromhex(obj['frame'])) for obj in helpers.values()), [40, 44])
    helper, = [n for n, obj in helpers.items() if len(bytes.fromhex(obj['frame'])) == 40]
    equal(len({obj['body'] for obj in helpers.values()}), 1)
    print('iterator', helper, 'GOT', hex(GOT), '->', hex(rel[GOT]))
    blob, offsets = bytearray(), {}
    for it, loc, group in GROUPS:
        step(t, rel, it, loc, helpers[helper])
        for a in group:
            record, raw = records[a]
            name, = [n for n, obj in funcs.items() if bytes.fromhex(obj['body']) == raw
                     and [r['symbol'] for r in obj['fields']] == [helper, helper]]
            obj = funcs[name]
            equal([(r['offset'], r['kind'], r['addend']) for r in obj['fields']],
                  [(r['offset'], 4, -4) for r in record['relocations']])
            check(('best_iter' if len(raw) == 650 else 'best_first') in name, 'reader')
            print('reader', name)
            out = compare(t, a, obj, [it, it])
            for other, _, _ in GROUPS:
                if other != it:
                    reject(equal, place(a, obj, [other, other]), t.code(a))
            unwind(t, a, bytes.fromhex(obj['cie']), bytes.fromhex(obj['frame']))
            offsets[a] = len(blob)
            blob.extend(out)
    equal((len(offsets), len(blob)), (12, 7500))
    print('12 readers, 7500 placed bytes, 24 direct calls, 3 iterator FDEs (1644 B, confirmation only)')
    print('rejected wrong destinations, omitted operands, truncation, code, CFI, LSDA and Location mutations')
    return bytes(blob), offsets


def registry(t, records, blob, offsets, register):
    rel = HERE.relative_to(ROOT).as_posix()
    changes = {}
    for row in json.loads(SHARD.read_text())['windows']:
        a = row['start']
        if a not in offsets:
            continue
        r, raw = records[a]
        old = row.get('prior_candidate', row)
        check(old['id'] == r['id'] and old['source']['body_sha256'] == sha(raw) and
              old['target_body_sha256'] == sha(t.code(a)) and old['end'] == a+len(raw)
              and old['component'] == 'orderbook' and old.get('relocations'), 'prior row')
        source = dict(path=f'{rel}/placed.bin', encoding='binary', offset=offsets[a],
                      body_sha256=sha(blob[offsets[a]:offsets[a]+len(raw)]))
        new = dict(old, source=source, prior_candidate=old, relocations=None,
                   evidence=f'{rel}/README.md',
                   boundary_basis='Complete #115 FDE, rustc 1.95.0 ThinLTO, both PLT32 calls '
                                  'placed to the same-build B-tree iterator matching the local copy')
        check(row == new or (register and row == old), 'unrelated row change')
        changes[old['id']] = new
    equal(len(changes), len(STARTS))
    if register:
        pins = json.loads((ROOT / byte_windows_io.REGISTRY).read_text())['evidence_sha256']
        for name in ('placed.bin', 'prices.py', 'README.md', 'offline.log'):
            pins[f'{rel}/{name}'] = sha((HERE / name).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, pins)


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--generate', action='store_true')
    modes.add_argument('--register', action='store_true')
    args = parser.parse_args()
    t = Target()
    print('RE-006 #3915 best prices', SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    records = {a: prior(t, PROBE, a) for a in STARTS}
    control = sorted(build(8).values())
    equal(control, [516]*2 + [764]*4)
    print('8 CGU extent control rejected', control)
    funcs = build(5)
    equal(funcs, build(5))
    print('two 5 CGU builds identical')
    blob, offsets = verify(t, records, funcs)
    if args.generate:
        (HERE / 'placed.bin').write_bytes(blob)
    else:
        equal((HERE / 'placed.bin').read_bytes(), blob)
        registry(t, records, blob, offsets, args.register)


if __name__ == '__main__':
    main()
