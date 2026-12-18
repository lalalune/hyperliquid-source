"""RE-010 #3919: rebuild 0x4dbf780 from Rust; no linked/node-derived operands.

Two clean builds, complete FDEs, exact direct/GOT/PLT destinations, byte and
symbol corruption controls, and instruction-boundary-checked exchange callers.
The two library comparisons are unclaimed controls, already registered elsewhere.
"""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/exchange115/upper-row24/replay'
# Reuse ELF/object readers, never their builds, placements or function specifications.
reader_path = HERE.parent / 'RE-010-i3919-exchange-l1map-from-rows/verify.py'
spec = importlib.util.spec_from_file_location('row_readers', reader_path)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
require, digest = r.require, r.digest
TARGET = r.TARGET

# (RELA type, exact encoded destination, resolved callee, source symbol identity)
SHRINK = (4, 0x580b3a0, 0x580b3a0, '_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$9shrink_to')
INSERT = (4, 0x53eea20, 0x53eea20, '_ZN4core5slice4sort6shared9smallsort25insertion_sort_shift_left')
BTREE = (4, 0x51601a0, 0x51601a0, '_ZN136_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator$LT$$LP$K$C$V$RP$$GT$$GT$9from_iter')
DRIFT = (9, 0x64e8048, 0x4f42100, '_ZN4core5slice4sort6stable14driftsort_main')
FREE = (9, 0x64df4a0, 0x635de30, '_rjem_sdallocx')
UNWIND = (4, 0x63f0a50, 0x63f0a50, '_Unwind_Resume')
FUNCS = [
    dict(start=0x4dbf780, end=0x4dbf950, marker='_ZN4exch8rows_map', claim=True,
         fields={0x4c: SHRINK, 0x88: INSERT, 0x162: BTREE, 0x18d: DRIFT, 0x1c4: FREE, 0x1cc: UNWIND}),
    dict(start=0x53eea20, end=0x53eeac0, marker=INSERT[3], claim=False, fields={}),
    dict(start=0x51601a0, end=0x5160321, marker=BTREE[3], claim=False,
         fields={0x14: (4, 0x5ada200, 0x5ada200, '_ZN137_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$alloc..vec..into_iter..IntoIter$LT$T$GT$$GT$$GT$9from_iter'),
                 0x4b: (9, 0x64df480, 0x6355830, '_rjem_malloc'),
                 0xb8: (4, 0x4caff20, 0x4caff20, '_ZN5alloc11collections5btree6append178_$LT$impl$u20$alloc..collections..btree..node..NodeRef$LT$alloc..collections..btree..node..marker..Owned$C$K$C$V$C$alloc..collections..btree..node..marker..LeafOrInternal$GT$$GT$9bulk_push'),
                 0xf9: FREE, 0x123: INSERT,
                 0x138: (9, 0x64df490, 0x141e251, '_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error'),
                 0x14b: (9, 0x64e5980, 0x4f449b0, DRIFT[3]), 0x175: FREE, 0x17d: UNWIND}),
]
CALLERS = {0x54b1a79: 0x54a9c70, 0x54be0b7: 0x54b66b0}


def symbol_matches(symbol, prefix):
    if prefix.startswith('_ZN'):
        suffix = symbol.removeprefix(prefix)
        return symbol.startswith(prefix) and len(suffix) == 20 and suffix.startswith('17h') and suffix.endswith('E')
    return symbol == prefix


def build(label):
    out = WORK / label
    if out.exists():
        shutil.rmtree(out)
    env = {**os.environ, 'RUSTFLAGS': '-C link-arg=-Wl,--unresolved-symbols=ignore-all'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                    '--manifest-path', str(HERE / 'probe/Cargo.toml'), '-p', 'exch', '--lib',
                    '--target-dir', str(out), '--', '-Csave-temps'],
                   cwd=ROOT, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    found = {f['start']: [] for f in FUNCS}
    for path in sorted((out / 'release/deps').glob('exch.exch.*.rcgu.o')):
        obj = path.read_bytes()
        for symbols, body, _ in r.object_functions(obj):
            for f in FUNCS:
                for symbol in symbols:
                    if symbol_matches(symbol, f['marker']):
                        found[f['start']].append((body, r.operands_of(obj, symbol), symbol))
    # LLVM may alias the two insertion-sort instantiations; permit only full
    # raw-identical bodies with identical RELA records (never masked twins).
    for entries in found.values():
        require(entries and all(x[:2] == entries[0][:2] for x in entries), 'unique source functions')
    return {k: sorted(v, key=lambda x: x[2])[0] for k, v in found.items()}


def bind(f, body, operands, linked, image):
    require(len(body) == len(linked) == f['end'] - f['start'], 'extent')
    require([o[0] for o in operands] == sorted(f['fields']), 'relocation offsets')
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        want_kind, address, callee, prefix = f['fields'][off]
        require(kind == want_kind and addend == -4, 'relocation metadata')
        require(symbol_matches(symbol, prefix), 'source symbol')
        actual = f['start'] + off + 4 + struct.unpack_from('<i', linked, off)[0]
        require(actual == address, 'linked operand')
        if kind == 9:
            got = image.named['.got']
            require(got['address'] <= address < got['address'] + got['size'], 'GOT membership')
            require(image.relative().get(address) == callee, 'GOT relocation')
        if prefix != '_Unwind_Resume':
            image.exact_fde(callee)
        bindings.append(dict(offset=off, symbol=symbol, destination=hex(address), callee=hex(callee)))
        masks.append(dict(offset=off, kind=kind, addend=addend, width=4))
    metrics = r.compare(body, linked, masks)
    require(metrics['relocation_qualified'], 'instruction mismatch')
    return bindings, masks, metrics


def rejected(fn, expected):
    try:
        fn()
    except ValueError as error:
        require(str(error) == expected, 'wrong rejection: ' + str(error))
    else:
        raise ValueError('accepted corruption: ' + expected)


def controls(f, body, operands, linked, image):
    masked = {i for off in f['fields'] for i in range(off, off + 4)}
    for i in range(len(linked)):
        changed = bytearray(linked)
        changed[i] ^= 1
        rejected(lambda: bind(f, body, operands, changed, image),
                 'linked operand' if i in masked else 'instruction mismatch')
    for i in range(len(operands)):
        changed = operands.copy()
        changed[i] = (*operands[i][:3], '_different_callee')
        rejected(lambda: bind(f, body, changed, linked, image), 'source symbol')
    rejected(lambda: bind(f, body[:-1], operands, linked, image), 'extent')
    # A branch to another legitimate FDE must fail, including a different helper
    # of the same family. These are stronger controls than out-of-range byte flips.
    for off, (kind, address, _, _) in f['fields'].items():
        changed = bytearray(linked)
        alternative = 0x64e5980 if kind == 9 and address != 0x64e5980 else (0x64e8048 if kind == 9 else 0x580a260)
        struct.pack_into('<i', changed, off, alternative - (f['start'] + off + 4))
        rejected(lambda: bind(f, body, operands, changed, image), 'linked operand')
    return dict(byte_flips=len(linked), symbol_substitutions=len(operands),
                valid_destination_redirects=len(operands), truncated_body=1)


def external_import(image):
    plt = r.read(image, 0x63f0a50, 6)
    require(plt[:2] == b'\xff\x25', 'unwind PLT')
    slot = 0x63f0a56 + struct.unpack_from('<i', plt, 2)[0]
    require(slot == 0x64ee178, 'unwind slot')
    elf = ELFFile(io.BytesIO(image.blob))
    matches = [x for x in elf.get_section_by_name('.rela.plt').iter_relocations() if x['r_offset'] == slot]
    require(len(matches) == 1 and matches[0]['r_info_type'] == 7, 'unwind relocation')
    sym = elf.get_section_by_name('.dynsym').get_symbol(matches[0]['r_info_sym'])
    require(sym.name == '_Unwind_Resume' and sym['st_shndx'] == 'SHN_UNDEF', 'unwind import')


def callers(image):
    require(r.direct_callers(image, FUNCS[0]['start']) == sorted(CALLERS), 'caller census')
    closure = json.loads((HERE.parent / 'RE-010-i3919-exchange-upper-closure/ranges.json').read_text())
    by_start = {int(x['start'], 16): x for x in closure['rows']}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = []
    for site, start in CALLERS.items():
        _, end = image.exact_fde(start)
        body = r.read(image, start, end-start)
        require(digest(body) == by_start[start]['sha256'], 'caller body hash')
        instructions = {a: (size, op, args) for a, size, op, args in md.disasm_lite(body, start)}
        require(instructions[site] == (5, 'call', '0x4dbf780'), 'caller instruction')
        refs = by_start[start]['location_leas']
        require(refs, 'exchange caller Location')
        for va, loc, ins in refs:
            require(r.read(image, int(va, 16), len(bytes.fromhex(ins))).hex() == ins, 'Location instruction')
            path, line, col = image.location(int(loc, 16), image.relative())
            require('/exchange/' in path, 'exchange source path')
        result.append(dict(site=hex(site), fde_start=hex(start), fde_end=hex(end),
                           body_sha256=digest(body), location_leas=refs))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = r.load_image(expected=TARGET)
    external_import(image)
    sites = callers(image)
    print(HERE.name, 'node115', TARGET)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    first, second = build('a'), build('b')
    require(first == second, 'two clean builds differ')
    records, rebuilt = [], b''
    for f in FUNCS:
        require(image.exact_fde(f['start']) == (f['start'], f['end']), 'FDE')
        body, ops, symbol = first[f['start']]
        linked = r.read(image, f['start'], len(body))
        bindings, masks, metrics = bind(f, body, ops, linked, image)
        negative = controls(f, body, ops, linked, image)
        record = dict(start=f['start'], end=f['end'], claimed=f['claim'], source_symbol=symbol,
                      source_body_sha256=digest(body), target_body_sha256=digest(linked),
                      source_offset=len(rebuilt), target_hex=linked.hex(), relocations=masks,
                      bindings=bindings, comparison=metrics, corruptions_rejected=negative)
        records.append(record)
        rebuilt += body
        print(hex(f['start']), len(body), 'bytes;', metrics['equal_non_relocation_bytes'], '/',
              metrics['non_relocation_bytes'], 'outside', len(masks), 'bound RELA operands;',
              'claimed' if f['claim'] else 'unclaimed library control')
        print('  controls', negative)
    print('Two clean offline locked builds agree; caller sites:', ', '.join(hex(s) for s in CALLERS))
    proof = dict(target_sha256=TARGET, compiler='rustc 1.95.0', callers=sites, records=records)
    for name, data in [('bindings.json', json.dumps(proof, indent=2)), ('rebuilt.hex', rebuilt.hex())]:
        if args.save:
            (HERE / name).write_text(data + '\n')
        require((HERE / name).read_text() == data + '\n', 'archive differs: ' + name)


if __name__ == '__main__':
    main()
