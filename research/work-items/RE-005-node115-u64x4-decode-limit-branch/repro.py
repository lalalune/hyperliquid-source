#!/usr/bin/env python3
"""RE-005: reproduce the `<[u64; 4] as Decode>::decode` limit-branch residual for node #115.

Offline (`--self-test`): authenticate the target and check the observed tag-check bytes in
both target FDEs. `--rebuild` (needs `rustc +1.95.0`): build the fork primitives from
RE-005-node115-bincode-fork-cross-cgu-identity plus array_decode.rs in a ThinLTO binary
and compare the out-of-line `[T; N]::decode` against FDE 0x5821540 (479 B).
Static analysis only: the captured binary is never executed.
"""
import argparse, hashlib, importlib.util, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDES = ((0x2CD7D90, 0x2CD7FAC), (0x5821540, 0x582171F))
# Observed target bytes: first limit check (claim, merged with first unclaim) and the
# second-element unclaim check in the 479 B copy.
CLAIM_CHECK = bytes.fromhex('833e0175')        # cmp dword [rsi],1 ; jne
UNCLAIM_CHECK = bytes.fromhex('49833e0074')    # cmp qword [r14],0 ; je
REBUILD_CLAIM = bytes.fromhex('803e0074')      # cmp byte [rsi],0 ; je (is_some rebuild)
IFLET_UNCLAIM = bytes.fromhex('41833e0175')    # cmp dword [r14],1 ; jne (if-let rebuild)
EXPECT = dict(
    is_some=(479, 448, [20, 22, 23]),
    if_let=(479, 442, [125, 128, 129, 192, 195, 196, 255, 258, 259]),
)
IFLET_EDIT = ('if self.config.limit().is_some() ' + chr(123), 'if let Some(_) = self.config.limit() ' + chr(123))
SYM = 'u5b' + chr(36) + 'T' + chr(36) + 'u3b'


def elf_sections(data):
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3A)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            '<IIQQQQIIQQ', data, shoff + i * shentsize)
        secs.append(dict(name=name, type=typ, addr=addr, off=off, size=size, link=link, info=info))
    return secs


def target_bytes(data, va, n):
    for s in elf_sections(data):
        if s['type'] != 8 and s['addr'] <= va < s['addr'] + s['size']:
            o = s['off'] + va - s['addr']
            return data[o:o + n]
    raise SystemExit('VA %#x not mapped' % va)


def object_function(data, needle):
    secs = elf_sections(data)
    symtab = next(s for s in secs if s['type'] == 2)
    strs = secs[symtab['link']]
    for i in range(symtab['size'] // 24):
        nm, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, symtab['off'] + 24 * i)
        name = data[strs['off'] + nm:data.index(b'\0', strs['off'] + nm)].decode()
        if (info & 0xF) == 2 and needle in name and size:
            sec = secs[shndx]
            body = data[sec['off'] + value:sec['off'] + value + size]
            masked = set()
            for r in secs:
                if r['type'] == 4 and r['info'] == shndx:
                    for j in range(r['size'] // 24):
                        off, rinfo, addend = struct.unpack_from('<QQq', data, r['off'] + 24 * j)
                        if value <= off < value + size:
                            masked.update(range(off - value, off - value + 4))
            return name, body, masked
    raise SystemExit('symbol containing %r not found' % needle)


def self_test():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit('target digest mismatch')
    for start, end in FDES:
        got = target_bytes(data, start + 20, 4)
        assert got == CLAIM_CHECK, (hex(start), got.hex())
    got = target_bytes(data, 0x5821540 + 125, 5)
    assert got == UNCLAIM_CHECK, got.hex()
    # negative controls: the rebuild encodings must not occur at those coordinates
    assert target_bytes(data, 0x5821540 + 20, 4) != REBUILD_CLAIM
    assert target_bytes(data, 0x5821540 + 125, 5) != IFLET_UNCLAIM
    print('self-test: target authenticated; claim check %s at +20 in both FDEs; unclaim %s at 0x5821540+125'
          % (CLAIM_CHECK.hex(), UNCLAIM_CHECK.hex()))
    return data


def fork_lib_source():
    path = ROOT / 'research/work-items/RE-005-node115-bincode-fork-cross-cgu-identity/verify.py'
    spec = importlib.util.spec_from_file_location('xcgu', path)
    sys.dont_write_bytecode = True
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.BINCODE_FORK_LIB_RS.replace('#![forbid(unsafe_code)]', '')


def build_variant(src):
    with tempfile.TemporaryDirectory(prefix='u64x4-') as td:
        td = Path(td)
        (td / 'bincode_fork.rs').write_text(src)
        shutil.copy(HERE / 'signature_caller.rs', td / 'sig.rs')
        common = ['-C', 'opt-level=3', '-C', 'overflow-checks=yes']
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib', '--crate-name=bincode_fork',
                        *common, '-C', 'embed-bitcode=yes', '-o', str(td / 'libbincode_fork.rlib'),
                        str(td / 'bincode_fork.rs')], check=True, capture_output=True)
        (td / 'out').mkdir()
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=bin', *common, '-C', 'lto=thin',
                        '-C', 'codegen-units=1', '-C', 'save-temps', '--extern',
                        'bincode_fork=' + str(td / 'libbincode_fork.rlib'), '--out-dir', str(td / 'out'),
                        str(td / 'sig.rs')], check=True, capture_output=True)
        objs = [p for p in (td / 'out').glob('*.rcgu.o') if SYM.encode() in p.read_bytes()]
        return object_function(objs[0].read_bytes(), SYM)


def rebuild(data):
    lib = fork_lib_source() + '\n' + (HERE / 'array_decode.rs').read_text()
    target = target_bytes(data, 0x5821540, 479)
    for variant in ('is_some', 'if_let'):
        src = lib if variant == 'is_some' else lib.replace(*IFLET_EDIT)
        name, body, masked = build_variant(src)
        n = min(len(body), len(target))
        raw = sum(1 for i in range(n) if body[i] == target[i])
        nonreloc = [i for i in range(n) if body[i] != target[i] and i not in masked]
        print('%-8s len=%d raw-equal=%d/%d reloc-masked-bytes=%d non-reloc diffs=%s'
              % (variant, len(body), raw, len(target), len(masked), nonreloc))
        if (len(body), raw, nonreloc) != EXPECT[variant]:
            raise SystemExit('unexpected result for ' + variant)
    print('rebuild: both variants reproduce the recorded residuals (neither is byte-identical)')


def llvm_tool(name):
    sysroot = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], check=True, capture_output=True,
                             text=True).stdout.strip()
    tool = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin' / name
    if not tool.exists():
        raise SystemExit('missing %s: rustup component add llvm-tools --toolchain 1.95.0' % tool)
    return str(tool)


def move_false_successor(ir, sym):
    start = ir.index('define internal fastcc void @"' + sym)
    end = ir.index('\n}\n', start) + 3
    head, rest = ir[start:end].split('\n', 1)
    blocks = rest[:-3].split('\n\n')
    names = [b.split(':', 1)[0].strip() for b in blocks]
    term = blocks[0].rstrip().split('\n')[-1].strip()
    _, true_bb, false_bb = term.split('label %')
    true_bb, false_bb = true_bb.rstrip(', '), false_bb.strip()
    moved = blocks.pop(names.index(false_bb))
    names.remove(false_bb)
    blocks.insert(names.index(true_bb) + 1, moved)
    return ir[:start] + head + '\n' + '\n\n'.join(blocks) + '\n}\n' + ir[end:], true_bb, false_bb


def block_order(data):
    lib = fork_lib_source() + '\n' + (HERE / 'array_decode.rs').read_text()
    target = target_bytes(data, 0x5821540, 479)
    with tempfile.TemporaryDirectory(prefix='u64x4-bo-') as td:
        td = Path(td)
        (td / 'bincode_fork.rs').write_text(lib)
        shutil.copy(HERE / 'signature_caller.rs', td / 'sig.rs')
        common = ['-C', 'opt-level=3', '-C', 'overflow-checks=yes']
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib', '--crate-name=bincode_fork',
                        *common, '-C', 'embed-bitcode=yes', '-o', str(td / 'libbincode_fork.rlib'),
                        str(td / 'bincode_fork.rs')], check=True, capture_output=True)
        (td / 'out').mkdir()
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=bin', *common, '-C', 'lto=thin',
                        '-C', 'codegen-units=1', '-C', 'save-temps', '--extern',
                        'bincode_fork=' + str(td / 'libbincode_fork.rlib'), '--out-dir', str(td / 'out'),
                        str(td / 'sig.rs')], check=True, capture_output=True)
        bc = [p for p in (td / 'out').glob('sig.sig.*-cgu.0.rcgu.thin-lto-after-pm.bc')][0]
        subprocess.run([llvm_tool('opt'), '-passes=instnamer', '-S', str(bc), '-o', str(td / 'named.ll')],
                       check=True, capture_output=True)
        ir = (td / 'named.ll').read_text()
        sym = [l for l in ir.splitlines() if l.startswith('define internal fastcc void @"') and SYM in l][0]
        sym = sym.split('@"', 1)[1].split('"', 1)[0]
        results = {}
        for label, text in (('as_optimized', ir), ('false_successor_after_true', None)):
            if text is None:
                text, tb, fb = move_false_successor(ir, sym)
                label += '(%s after %s)' % (fb, tb)
            (td / 'in.ll').write_text(text)
            subprocess.run([llvm_tool('llc'), '-O3', '-relocation-model=pic', '-filetype=obj', str(td / 'in.ll'),
                            '-o', str(td / 'in.o')], check=True, capture_output=True)
            name, body, masked = object_function((td / 'in.o').read_bytes(), SYM)
            n = min(len(body), len(target))
            diffs = [i for i in range(n) if body[i] != target[i] and i not in masked]
            calls = [i for i in range(n - 4) if body[i] == 0xe8 and target[i] == 0xe8]
            in_call = [i for i in diffs if any(c < i < c + 5 for c in calls)]
            other = [i for i in diffs if i not in in_call]
            print('%-45s len=%d diffs=%s call-rel32-only=%s other=%s' % (label, len(body), diffs, bool(diffs) and not other, other))
            results[label.split('(')[0]] = (len(body), other)
    if results['as_optimized'][1] != [20, 22, 23] or results['false_successor_after_true'] != (479, []):
        raise SystemExit('unexpected block-order result')
    print('block-order: moving only the entry false-successor block yields 0x5821540 up to direct-call rel32 fields')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--block-order', action='store_true')
    a = ap.parse_args()
    data = self_test()
    if a.rebuild:
        rebuild(data)
    if a.block_order:
        block_order(data)


if __name__ == '__main__':
    main()
