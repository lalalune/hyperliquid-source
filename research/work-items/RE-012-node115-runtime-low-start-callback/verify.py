"""Issue #3927. Follow the three lang_start method slots and compare unwind programs."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/fde_extents.py').exists())
HELPER = ROOT / 'research/work-items/RE-012-node115-runtime-low-sampler-key/verify.py'
spec = importlib.util.spec_from_file_location('sampler', HELPER)
linked = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linked)
from fde_extents import eh_frame_records
from byte_progress import digest, require

BUILD = linked.BUILD[:-1] + ['startup.rs']
ENTRY = 0x2cef8f0
TABLE = 0x6440b48
METHODS = (0x292e230, 0x292c5c0, 0x292c5c0)
CALLBACK = 0x2c7bb70


def build():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / 'startup.rs').write_bytes((HERE / 'startup.rs').read_bytes())
        subprocess.run(BUILD, cwd=path, check=True)
        return (path / 'startup').read_bytes()


def descriptor(image, entry, methods):
    code = linked.body(image, entry, 39)
    table = linked.resolve(code, entry, 21, bytes.fromhex('488d35'))
    header = linked.read(image, table, 48)
    require(header == struct.pack('<6Q', 0, 8, 8, 0, 0, 0), 'closure layout')
    slots = [(p, k, a, sym) for p, k, a, sym in image.relocations()
             if table <= p < table + 48]
    expected = [(table + 24 + i * 8, 8, addr, 0) for i, addr in enumerate(methods)]
    require(sorted(slots) == expected, 'descriptor destinations')
    return dict(address=table, header=header.hex(), slots=slots)


def unwind(image, functions):
    def record(va):
        size, = struct.unpack('<I', linked.read(image, va, 4))
        return linked.read(image, va, size + 4)

    entries = {}
    for row in eh_frame_records(image.blob, image.sections)[1]:
        pc = row['start']
        if pc not in functions:
            continue
        require(pc not in entries and row['lsda'] is None, 'duplicate FDE or LSDA')
        cie = record(row['cie'])
        fde = record(row['fde'])
        require(cie.hex() == '1400000000000000017a5200017810011b0c070890010000', 'CIE')
        size = row['end'] - pc
        # No augmentation payload. At +1 the stack grows by 8, then
        # the pop immediately before ret restores the entry CFA.
        expected = bytes([0, 0x41, 0x0e, 16, 0x40 + size - 2, 0x0e, 8])
        require(fde[16:23] == expected and not any(fde[23:]), 'CFA program')
        entries[pc] = dict(**row, raw_cie=cie.hex(), raw_fde=fde.hex())
    require(set(entries) == set(functions), 'unwind coverage')
    return [entries[pc] for pc in functions]


def audit(elf, node):
    im = linked.Image(elf)
    syms = list(linked.symbols(im))

    def function(token, n):
        (pc,) = [a for name, a, size, kind in syms
                 if token in name and kind == 2 and size == n]
        return pc

    entry = function('main', 39)
    once = function('FnOnce40call_once', 13)
    shared = function('rt10lang_start', 13)
    callback = function('28__rust_begin_short_backtrace', 5)
    methods = (once, shared, shared)
    src = descriptor(im, entry, methods)
    dst = descriptor(node, ENTRY, METHODS)
    require(dst['address'] == TABLE, 'node descriptor')
    # The descriptor reference is a .data.rel.ro section symbol plus addend.
    [(info, add)] = [(info, add) for addr, info, add in
                     struct.iter_unpack('<QQq', linked.section(im, '.rela.text'))
                     if addr == entry + 21]
    require(info & 0xffffffff == 2 and syms[info >> 32][1] + add + 4 == src['address'],
            'descriptor PC32')
    static = [(pc, info & 0xffffffff, syms[info >> 32][1] + add)
              for pc, info, add in struct.iter_unpack('<QQq', linked.section(im, '.rela.data.rel.ro'))
              if src['address'] <= pc < src['address'] + 48]
    require(static == [(p, 1, method) for p, _, method, _ in src['slots']], 'descriptor R_X86_64_64')
    src.update(static_slots=static, pc32_addend=add)
    source = linked.body(im, callback, 5)
    target = linked.body(node, CALLBACK, 5)
    require(source == target == bytes.fromhex('50ffd758c3'), 'indirect callback')
    for addr, info, add in struct.iter_unpack('<QQq', linked.section(im, '.rela.text')):
        require(not callback <= addr < callback + 5, 'unexpected callback relocation')
    pair = [(5, b'\xe8', 4, callback, CALLBACK)]
    callers = [linked.compare_function(im, node, syms, a, b, 13, pair)
               for a, b in zip(methods[:2], METHODS[:2])]
    for row in callers:
        raw = bytes.fromhex(row['raw_source'])
        require(raw[:5] == bytes.fromhex('50488b3fe8') and raw[9:] == bytes.fromhex('31c059c3'),
                'closure invocation')
    return dict(target_sha256=linked.SHA256, elf_sha256=digest(elf), command=BUILD,
                compiled_descriptor=src, target_descriptor=dst, callers=callers,
                compiled_frames=unwind(im, (entry, once, shared, callback)),
                target_frames=unwind(node, (ENTRY, *METHODS[:2], CALLBACK)),
                start=CALLBACK, end=CALLBACK+5, compiled_va=callback, body=source.hex(),
                body_sha256=digest(source), relocations=[])


def controls(elf, node, result):
    image = linked.Image(elf)
    table = result['compiled_descriptor']['address']
    tests = [image.offset(result['compiled_va']) + i for i in range(5)]
    tests += [image.offset(table + 8), image.offset(table + 16)]
    tests += [image.offset(r['compiled_va'] + 5) for r in result['callers']]
    tests += [image.offset(r['fde'] + 19) for r in result['compiled_frames']]
    dyn = image.named['.rela.dyn']
    changes = [dyn['offset'] + i*24 + 16 for i, (pc, *_) in enumerate(image.relocations())
               if table + 24 <= pc < table + 48]
    require(len(changes) == 3, 'slot controls')
    for offset in tests + changes:
        mutated = bytearray(elf)
        mutated[offset] ^= 1
        try:
            audit(bytes(mutated), node)
        except ValueError:
            continue
        raise ValueError(f'accepted mutation at {offset:#x}')
    return len(tests + changes)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(BUILD[:2] + ['-V'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    elf = build()
    require(elf == build(), 'build disagreement')
    node = linked.load_image()
    result = audit(elf, node)
    result.update(rejected=controls(elf, node, result), compiler=version)
    for name, data in [('records.json', json.dumps(result, indent=2, sort_keys=True)+'\n'),
                       ('compiled.hex', result['body']+'\n')]:
        if args.record:
            (HERE / name).write_text(data)
        require((HERE / name).read_text() == data, name)
    print(linked.SHA256, version, 'two identical ELFs', digest(elf))
    print('node descriptor', result['target_descriptor'])
    print('linked descriptor', result['compiled_descriptor'])
    for row in result['callers']:
        print(hex(row['start']), row['comparison'])
    print(hex(CALLBACK), result['body'], 'raw equal, four CFI programs, mutations rejected',
          result['rejected'])


if __name__ == '__main__':
    main()
