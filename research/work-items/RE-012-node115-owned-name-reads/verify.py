"""RE-012 #3921. Three lock-scope closures that own a DEX name, and a harness that does not reach them yet.

  verify.py              check the #115 facts the README states (no build)
  verify.py --explore    rebuild the harness with cargo +1.95.0 and compare each closure with #115

The ELF, relocation and comparison helpers come from the transaction-count packet.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / 'research/work-items/RE-011-i3922-transaction-count-read/verify.py'
spec = importlib.util.spec_from_file_location('transaction_count_verify', BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

# start, end, LSDA, the two calls in the lock scope, reader
READS = {
    'r_2a44610': (0x2a44610, 0x2a44f34, 0x25258c, [0x29c3c4b, 0x29c43ec], 0x297b8c0),
    'r_2a48550': (0x2a48550, 0x2a48e74, 0x252884, [0x29b13eb, 0x29b1b8c], 0x297bfa0),
    'r_2a54310': (0x2a54310, 0x2a54c34, 0x253208, [0x29b56eb, 0x29b5e8c], 0x297b760),
}
# Offsets of the two reader calls and of the four result cleanups, the same in all three closures.
READER_CALLS = (0x1a4, 0x59c)
CLEANUP_CALLS = (0x823, 0x83b, 0x856, 0x870)


def build(harness, target):
    from contextlib import ExitStack
    from elftools.elf.elffile import ELFFile
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                    '-q', '--', '-Csave-temps'], cwd=harness, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    result = {}
    with ExitStack() as stack:
        objects = [ELFFile(stack.enter_context(p.open('rb'))) for p in
                   sorted((target / 'release/deps').glob('*.rcgu.o'))
                   if '.owned_read.' in p.name or '.sampler-' in p.name or '.sampler.' in p.name]
        extern = {s.name: (obj, s) for obj in objects for s in obj.get_section_by_name('.symtab').iter_symbols()
                  if s.name and isinstance(s['st_shndx'], int) and s['st_info']['bind'] == 'STB_GLOBAL'}
        for elf in objects:
            for sec in elf.iter_sections():
                for name in READS:
                    if sec.name.startswith(f'.text._ZN10owned_read5reads9{name}28_$u7b$$u7b$closure'):
                        base.check(name not in result, 'duplicate body')
                        result[name] = base.extract(elf, sec, extern)
    base.check(result.keys() == READS.keys(), 'missing body')
    return result


def explore(sources):
    raw = base.target()[0]
    for name, (start, end, *_rest) in READS.items():
        code, meta = sources[name]
        body = raw(start, end - start)
        print(name, 'compiled', len(code), 'target', len(body))
        if os.environ.get('OWNED_DUMP'):
            Path(os.environ['OWNED_DUMP'], name + '.bin').write_bytes(code)
            Path(os.environ['OWNED_DUMP'], name + '.json').write_text(json.dumps(meta, sort_keys=True))
        if len(code) != len(body):
            continue
        stats = base.compare(code, body, meta['fields'])
        print('  qualified', stats['relocation_qualified'], 'raw equal', stats['raw_equal_bytes'],
              'differences', stats['raw_difference_offsets'][:20])
        for f in meta['fields']:
            dest = start + f['offset'] + struct.unpack_from('<i', body, f['offset'])[0] - f['addend']
            print(f"  +{f['offset']:#x} type {f['type']} -> {dest:#x} {f['symbol'][:150]}")


def masked(code, start):
    """Instruction bytes with every rel32 call or branch target and every rip-relative displacement zeroed."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out, pos = bytearray(code), 0
    for i in md.disasm(code, start):
        at = i.address - start
        base.check(at == pos, 'decoding gap')
        pos += i.size
        if i.mnemonic == 'call' or i.mnemonic.startswith('j'):
            if i.op_str.startswith('0x') and i.size >= 5:
                out[at + i.size - 4:at + i.size] = bytes(4)
        if 'rip' in i.op_str:
            d = i.disp_offset
            out[at + d:at + d + 4] = bytes(4)
    base.check(pos == len(code), 'decoding gap')
    return bytes(out)


def static(image=None):
    """#115 facts of the README: extents, LSDA, callers, reader calls, identical code outside operands."""
    raw, fdes, _ = image or base.target()
    shapes = set()
    for name, (start, end, lsda, callers, reader) in READS.items():
        body = raw(start, end - start)
        base.check(fdes[start]['end'] == end and fdes[start]['lsda'] == lsda, 'FDE extent or LSDA')
        for site in callers:
            base.check(raw(site, 5) == b'\xe8' + struct.pack('<i', start - site - 5), 'caller')
        for off in READER_CALLS:
            base.check(body[off] == 0xe8 and start + off + 5 + struct.unpack_from('<i', body, off + 1)[0] == reader,
                       'reader call')
        for off in CLEANUP_CALLS:
            base.check(body[off] == 0xe8, 'cleanup call')
        shapes.add(masked(body, start))
        print(f'{name} {start:#x}..{end:#x}: {end - start} B, LSDA {lsda:#x}, reader {reader:#x} at '
              f'+{READER_CALLS[0]:#x} and +{READER_CALLS[1]:#x}')
    base.check(len(shapes) == 1, 'closures differ outside operands')
    print('the three closures are identical outside call targets and rip-relative displacements')
    return shapes.pop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--explore', action='store_true')
    args = parser.parse_args()
    static()
    if args.explore:
        with tempfile.TemporaryDirectory() as td:
            explore(build(HERE / 'harness', Path(td) / 'target'))
    print('PASS static', base.SHA)


if __name__ == '__main__':
    main()
