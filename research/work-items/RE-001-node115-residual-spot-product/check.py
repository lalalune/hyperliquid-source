"""RE-001 #3929. Resolve the four-limb multiply in the spot transfer path."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

BASE = Path('research/work-items/RE-010-node115-evm-action-product')
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
product = runpy.run_path(str(BASE/'census.py'))
sha, unwind = product['sha'], product['unwind']
import vaults_registry_i3925 as registry
import fees_credit_distribution_115 as xrefs

START = 0x2ccddc0
CALLER = 0x2bfd360
SITES = [0x2bfedf8, 0x2bfee62, 0x2bfef39]
BINDINGS = [(0x451, 2, 0x60ebf1), (0x458, 2, 0x644ee20), (0x463, 9, 0x64df6b8)]


def context(image, source):
    elf = ELFFile(io.BytesIO(image.data))

    def read(va, size):
        pos, = elf.address_offsets(va, size)
        return image.data[pos:pos+size]

    slots = {0x644ee20: 0x442c71, 0x64df6b8: 0x1680e80, 0x64768d8: 0x432b6f}
    found = [(r['r_offset'], r['r_info_type'], r['r_info_sym'], r['r_addend'])
             for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] in slots]
    assert sorted(found) == sorted((k, 8, 0, v) for k, v in slots.items())
    assert read(0x60ebf1, 9) == source['literal'] == b'mid > len'
    assert struct.unpack('<QQII', read(0x644ee20, 24)) == (0, 65, source['line'], source['column'])
    path = read(0x442c71, 65)
    assert path.endswith(b'/ruint/src/algorithms/mul.rs')
    assert image.frame(0x1680e80)['range'] > 0
    assert struct.unpack('<QQII', read(0x64768d8, 24)) == (0, 19, 119, 33)
    assert read(0x432b6f, 19) == b'l1/src/spot_meta.rs'
    img = xrefs.Image(image.data)
    assert xrefs.callers(img, xrefs.Fdes(img), START) == [CALLER]
    code = image.body(CALLER, image.frame(CALLER)['range'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    incoming = [(0x283ca00, 0x283caf6), (0x2c00460, 0x2c005d7)]
    for parent, site in incoming:
        buf = image.body(parent, image.frame(parent)['range'])
        assert (site, 5, 'call', hex(CALLER)) in md.disasm_lite(buf, parent)
    ins = {pc: op+' '+args for pc, _, op, args in md.disasm_lite(code, CALLER)}
    assert [pc for pc, op in ins.items() if op == 'call '+hex(START)] == SITES
    # Retain instruction boundaries and bytes for the loop and the following product.
    checks = {0x2bfed61: 'pxor xmm0, xmm0', 0x2bfed65: 'movdqu xmmword ptr [rsp + 0x2b8], xmm0',
              0x2bfed6e: 'mov qword ptr [rsp + 0x2c8], 0',
              0x2bfed8d: 'movaps xmmword ptr [rsp + 0x3d0], xmm0',
              0x2bfed9d: 'movdqa xmmword ptr [rsp + 0x3c0], xmm0',
              0x2bfed7a: 'mov qword ptr [rsp + 0x2b0], 0xa', 0x2bfeda6: 'mov dl, 0xa',
              0x2bfedac: 'movzx r15d, dl', 0x2bfedb2: 'lea r14, [rsp + 0xa0]',
              0x2bfedba: 'lea r13, [rsp + 0x2e0]', 0x2bfedc4: 'test r15b, 1',
              0x2bfedc8: 'je 0x2bfee34', 0x2bfeded: 'lea rsi, [rsp + 0x3c0]',
              0x2bfedf5: 'mov rdx, r13', 0x2bfee18: 'or bpl, byte ptr [rsp + 0xc0]',
              0x2bfee57: 'mov rsi, r13', 0x2bfee5a: 'lea rdx, [rsp + 0x2b0]',
              0x2bfee8b: 'or bl, byte ptr [rsp + 0xc0]', 0x2bfee92: 'shr r15, 1',
              0x2bfee95: 'jne 0x2bfedc4', 0x2bfef21: 'lea rdi, [rsp + 0xa0]',
              0x2bfef3e: 'cmp byte ptr [rsp + 0xc0], 0'}
    for pc, op in checks.items():
        assert ins[pc] == op, (hex(pc), ins[pc])
    for pc, ref in [(0x2bfed86, 0x457d30), (0x2bfed95, 0x457d20), (0x2bfef8a, 0x64768d8)]:
        assert pc in ins and 'rip' in ins[pc]
        end = pc+(8 if pc == 0x2bfed95 else 7)
        assert end+struct.unpack('<i', read(end-4, 4))[0] == ref
    assert int.from_bytes(read(0x457d20, 32), 'little') == 1
    return dict(incoming=incoming, caller=CALLER, sites=SITES, slots=found, path_sha256=sha(path),
                instructions=checks, loop_start=0x2bfed61, loop_hex=read(0x2bfed61, 0x2bfef4c-0x2bfed61).hex())


def check():
    image = unwind.load_target()
    assert sha(image.data) == product['x86_115'].SHA256
    ledger = BASE.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    row, = [s.split('\t') for s in ledger.read_text(encoding="utf-8").splitlines() if s.startswith(hex(START)+'\t')]
    assert not row[-1] and int(row[1], 16) == START+1127
    crate = product['CRATE']
    out = Path('work/RE-010-node115-evm-action-product').resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '-j', '4', '-p', 'ruint', '--target-dir', str(out)], cwd=crate, check=True)
    build = product['build'](out/'release/deps')
    assert build == product['build'](out/'release/deps')
    key = 'overflowing_mul'
    section, body, refs, cfi = build[key]
    want = image.frame(START)
    assert want['range'] == len(body) == 1127 and want['lsda'] is None
    assert unwind.cause(cfi, want) == 'equal'
    raw = image.body(START, len(body))
    placed = bytearray(body)
    for f, (off, kind, dest) in zip(refs, BINDINGS, strict=True):
        assert (f['offset'], f['width'], f['kind'], f['addend']) == (off, 4, kind, -4)
        assert body[off:off+4] == bytes(4)
        struct.pack_into('<i', placed, off, dest-START-off-4)
    stats = product['byte_progress'].compare(body, raw, refs)
    assert stats['relocation_qualified'] and placed == raw
    assert placed != raw[:-1] and placed != raw+b'\0'
    for pos in range(len(raw)):
        bad = bytearray(raw)
        bad[pos] ^= 1
        assert placed != bad
    # The previously measured EVM destinations must fail despite identical code shape.
    try:
        product['compare'](START, key, body, refs, raw)
    except ValueError as e:
        assert 'binding' in str(e)
    else:
        raise AssertionError('accepted EVM placement')
    doc = dict(target_sha256=sha(image.data), start=START, end=START+len(body),
               inputs={str(p): sha(p.read_bytes()) for p in
                       [BASE/'price.rs', BASE/'census.py', product['SOURCE'].relative_to(Path.cwd()),
                        (crate/'Cargo.lock').relative_to(Path.cwd())]},
               flags=product['FLAGS'], section=section, source_sha256=sha(body), target_body_sha256=sha(raw),
               relocations=refs, bindings=BINDINGS, compiled_frame=cfi, target_frame=want,
               source_data=build['data'], context=context(image, build['data']), comparison=stats)
    print('node #115', doc['target_sha256'])
    print(hex(START), hex(doc['end']), stats['raw_equal_bytes'], 'raw,',
          stats['equal_non_relocation_bytes'], 'outside fields, CFI equal, three calls, two builds')
    print('1127 bit flips, two length changes and wrong EVM bindings rejected')
    return doc, body


def register(doc, body, files):
    assert HERE.parent == BASE.parent
    key = 'node115-residual-spot-product-2ccddc0'
    path = str(HERE/'comparison.json')
    window = dict(id=key, component='action-dispatch', dependency='vendored-crates', target='node115',
                  label='ruint four-limb overflowing multiply on the spot transfer path (0x2ccddc0)',
                  start=START, end=doc['end'], target_body_sha256=doc['target_body_sha256'],
                  source_kind='Rust 1.95.0 ruint addmul projection',
                  boundary_basis='Whole #115 FDE and post-LTO STT_FUNC with matching unwind',
                  source=dict(path=str(HERE/'body.bin'), offset=0, length=len(body), encoding='binary',
                              body_sha256=sha(body)), evidence=path,
                  relocations=dict(path=path, pointer=['relocations']))
    for w in registry.load()['windows']:
        if w['target'] == 'node115' and START < w['end'] and doc['end'] > w['start']:
            assert w['id'] == key
    for p, data in files.items():
        p.write_bytes(data)
    registry.upsert_windows([window], shard='research/byte-windows/dep-vendored-crates-06.json',
                            evidence={str(p): sha(b) for p, b in files.items()})


if __name__ == '__main__':
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, body = check()
    files = {HERE/'comparison.json': (json.dumps(doc, default=bytes.hex, indent=2)+'\n').encode(),
             HERE/'body.bin': body}
    if sys.argv[1:]:
        register(doc, body, files)
    else:
        for p, data in files.items():
            assert p.read_bytes() == data
