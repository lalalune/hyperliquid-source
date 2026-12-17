"""Static linked-ELF comparison of the numeric sampler callback, issue #3927."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import Image, load_image, SHA256
from byte_progress import compare, digest, require

SOURCE = 'src/node-runtime/src/aux/steps.rs'
KEY, DEC, WRITE, PAD = 0x44e99a0, 0x46dd620, 0x1680500, 0x167e9d0
BUILD = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
         '-Coverflow-checks=true', '-Clto=thin', '-Ccodegen-units=1',
         '-Clink-arg=-Wl,--emit-relocs', 'driver.rs']


def build():
    source = (ROOT / SOURCE).read_bytes()
    start = source.index(b'struct BeginBlockKey(')
    snippet = source[start:source.index(b'\n}', start) + 2] + b'\n'
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / 'key.rs').write_bytes(snippet)
        (d / 'driver.rs').write_bytes((HERE / 'driver.rs').read_bytes())
        subprocess.run(BUILD, cwd=d, check=True)
        return (d / 'driver').read_bytes(), digest(snippet)


def section(image, name):
    s = image.named[name]
    return image.blob[s['offset']:s['offset'] + s['size']]


def read(image, addr, size):
    p = image.offset(addr)
    return image.blob[p:p + size]


def body(image, addr, size):
    require(image.exact_fde(addr) == (addr, addr + size), 'FDE extent')
    return read(image, addr, size)


def symbols(image):
    strings = section(image, '.strtab')
    for off, info, _, _, va, size in struct.iter_unpack('<IBBHQQ', section(image, '.symtab')):
        name = strings[off:strings.index(0, off)].decode()
        yield name, va, size, info & 15


def resolve(raw, va, offset, opcode):
    require(raw[offset-len(opcode):offset] == opcode, 'operand kind')
    return va + offset + 4 + struct.unpack_from('<i', raw, offset)[0]


def check_pair(left, right, base, target, refs, bindings):
    require(len(refs) == len(bindings), 'relocation count')
    for ref, (off, op, kind, src, dst) in zip(refs, bindings):
        require((ref['offset'], ref['kind']) == (off, kind), 'relocation kind or offset')
        require(resolve(left, base, off, op) == src, 'linked destination')
        require(resolve(right, target, off, op) == dst, 'target destination')
    result = compare(left, right, refs)
    require(result['relocation_qualified'], 'non-relocation difference')
    return result


def compare_function(im, node, syms, base, target, size, bindings):
    left = body(im, base, size)
    right = body(node, target, size)
    refs = []
    for pc, info, add in struct.iter_unpack('<QQq', section(im, '.rela.text')):
        if base <= pc < base + size:
            name, value, _, _ = syms[info >> 32]
            kind = info & 0xffffffff
            refs.append(dict(offset=pc-base, width=4, kind=kind, addend=-4,
                             elf_symbol=name, elf_symbol_value=value, elf_addend=add))
    refs.sort(key=lambda r: r['offset'])
    result = check_pair(left, right, base, target, refs, bindings)
    for r, (_, _, kind, src, dst) in zip(refs, bindings):
        # Section-symbol relocations fold the section-relative offset into A.
        destination = im.relative()[src] if kind == 9 else src
        require(r['elf_symbol_value'] + r['elf_addend'] + 4 == destination, 'RELA expression')
        r.update(compiled_operand=src, target_operand=dst)
        if kind == 9:
            r.update(compiled_callee=destination, target_callee=node.relative()[dst])
    return dict(start=target, end=target+size, compiled_va=base, source_offset=0,
                source_body_sha256=digest(left), target_body_sha256=digest(right),
                raw_source=left.hex(), raw_target=right.hex(), relocations=refs,
                comparison=result)


def audit(elf, node):
    im = Image(elf)
    syms = list(symbols(im))

    def function(token, n):
        (addr,) = [a for name, a, size, kind in syms
                   if token in name and kind == 2 and size == n]
        return addr

    key = function('BeginBlockKey$u20$as$u20$core..fmt..Display', 58)
    dec = function('RF$T$u20$as$u20$core..fmt..Display', 249)
    write = function('core3fmt5write', 448)
    pad = function('9Formatter12pad_integral', 1265)
    require(body(im, write, 448) == body(node, WRITE, 448), 'fmt::write')
    require(digest(body(node, PAD, 1265)) ==
            '4c1a5f84160e486d6fb9804e611712e67eb56a94fa48b6f95b2f91c49364c154', 'pad_integral')
    require(node.fde(0x4da5de1)[0] == 0x4da5d60, 'sampler owner')
    user = read(node, 0x4da5de1, 7)
    slot = resolve(user, 0x4da5de1, 3, b'\x48\x8b\x05')
    require(slot == 0x64eaaf8 and node.relative()[slot] == KEY, 'callback slot')

    def got(caller, offset, callee, target_slot, target_callee):
        pos = resolve(read(im, caller, offset+4), caller, offset, b'\xff\x15')
        require(im.relative()[pos] == callee and node.relative()[target_slot] == target_callee,
                'GOT R_X86_64_RELATIVE')
        return offset, b'\xff\x15', 9, pos, target_slot

    def literal(caller, offset, target_addr, expected):
        opcode = b'\x48\x8d\x15' if caller == key else bytes.fromhex('488d3d')
        addr = resolve(read(im, caller, offset+4), caller, offset, opcode)
        require(read(im, addr, len(expected)) == expected == read(node, target_addr, len(expected)),
                'literal contents')
        return offset, opcode, 2, addr, target_addr

    bindings = [(19, b'\x48\x8d\x05', 2, dec, DEC),
                literal(key, 38, 0x43b857, b'\xc0\0'), got(key, 49, write, 0x64df6f0, WRITE)]
    top = compare_function(im, node, syms, key, KEY, 58, bindings)
    digits = ''.join(f'{i:02}' for i in range(100)).encode()
    decimal = compare_function(im, node, syms, dec, DEC, 249, [
        literal(dec, 19, 0x46ea12, digits), got(dec, 239, pad, 0x64dfa00, PAD)])
    left, right = bytes.fromhex(top['raw_source']), bytes.fromhex(top['raw_target'])
    for side in range(2):
        for i in range(58):
            pair = [bytearray(left), bytearray(right)]
            pair[side][i] ^= 1
            try:
                check_pair(*pair, key, KEY, top['relocations'], bindings)
            except ValueError:
                continue
            raise ValueError(f'accepted mutation side={side} byte={i}')
    return dict(records=[top], decimal_witness=decimal, write_sha256=digest(body(im, write, 448)),
                caller_load=user.hex(), callback_slot=slot, rejected_mutations=116)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(BUILD[:2] + ['-V'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    elf, snippet = build()
    require((elf, snippet) == build(), 'two-build disagreement')
    report = audit(elf, load_image())
    report.update(target_sha256=SHA256, compiler=version, command=BUILD,
                  source=SOURCE, snippet_sha256=snippet, elf_sha256=digest(elf))
    row = report['records'][0]
    for name, data in [('records.json', json.dumps(report, indent=2)+'\n'),
                       ('compiled.hex', row['raw_source']+'\n')]:
        if args.record:
            (HERE / name).write_text(data)
        require((HERE / name).read_text() == data, name)
    print(HERE.name, SHA256)
    print(version, 'two identical ELFs', digest(elf))
    print(hex(KEY), row['comparison'])
    for r in row['relocations']:
        print(r)
    print('decimal witness', report['decimal_witness']['comparison'])
    print('fmt::write raw equal 448 bytes, rejected mutations', report['rejected_mutations'])


if __name__ == '__main__':
    main()
