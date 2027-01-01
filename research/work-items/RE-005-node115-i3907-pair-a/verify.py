"""Static #115 comparison. Run from repo root. Builds and links only in ignored work/."""
import hashlib, json, mmap, os, struct, subprocess, sys, tempfile
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i3907-pair-a"
PRIOR = HERE.parent / "RE-005-ser-a-deque-size/harness"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PATH = "z_forks/bincode-fork/src/enc/write.rs"
D, W, S, C = 0x24e8860, 0x2788050, 0x29360e0, 0x2702730
A, B, SLOT, PANIC, FILE = 0x643b688, 0x6440bd8, 0x64df520, 0x1681da0, 0x439c31
# Operand offset, ELF relocation type, destination VA. Direct references follow Rust symbols.
FIELDS = {D: [(45, 4, S), (348, 4, W), (376, 4, W), (526, 2, A), (532, 9, SLOT)],
          W: [(i, 4, S) for i in (34, 57, 80, 103)], S: [(145, 2, B), (151, 9, SLOT)]}
NAMES = {D: "deque", W: "words", S: "scalar"}
SIZE = {D: 536, W: 151, S: 155, C: 205, PANIC: 25}
FLAGS = "--edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Cllvm-args=-threads=1".split()
LINK = "-flavor gnu --threads=1 --gc-sections --no-relax -pie --eh-frame-hdr -T layout.ld -o slice.elf".split()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def diff(x, y):
    return [i for i, (a, b) in enumerate(zip(x, y, strict=True)) if a != b]


class Elf:
    """Little-endian ELF64. Use section VAs, including for the focused zR FDEs."""
    def __init__(self, data):
        self.d = data
        assert data[:6] == b'\x7fELF\x02\x01' and data[18:20] == b'>\0'
        offset, = struct.unpack_from('<Q', data, 40)
        size, n, names = struct.unpack_from('<HHH', data, 58)
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', data, offset+i*size) for i in range(n)]
        strings = self.raw(self.sh[names])
        self.sections = {strings[s[0]:strings.index(0, s[0])].decode(): s for s in self.sh}

    def raw(self, s):
        return self.d[s[4]:s[4]+s[5]]

    def get(self, name, va, n):
        s = self.sections[name]
        assert s[1] != 8 and s[3] <= va and va+n <= s[3]+s[5]
        off = s[4]+va-s[3]
        return self.d[off:off+n]

    def fde(self, va):
        h = self.sections['.eh_frame_hdr']
        base = h[3]
        assert self.get('.eh_frame_hdr', base, 4) == b'\x01\x1b\x03\x3b'
        count, = struct.unpack_from('<I', self.d, h[4]+8)
        lo, hi = 0, count
        while lo < hi:
            i = (lo+hi)//2
            pc, f = struct.unpack_from('<ii', self.d, h[4]+12+8*i)
            if pc+base == va:
                break
            if pc+base < va:
                lo = i+1
            else:
                hi = i
        else:
            raise ValueError(hex(va))
        f += base
        n, back, rel, length = struct.unpack('<IIiI', self.get('.eh_frame', f, 16))
        cie = self.get('.eh_frame', f+4-back, 24)
        assert cie.hex() == '1400000000000000017a5200017810011b0c070890010000'
        assert f+8+rel == va and length == SIZE[va]
        return self.get('.eh_frame', f, n+4)


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def build(out, variant, lld):
    lib, probe = (PRIOR/PATH).read_text(), (PRIOR/'probe.rs').read_text()
    assert sha(lib.encode()) == '45f2db4b2c0a381635a19c2e161fd1d2764d854f162a096f2efaffb3f41bcdd4'
    assert sha(probe.encode()) == '69f43b0fe176c2e2292c509ccaca3e87bcfba191f448806f5959d19f5f3b99da'
    probe = probe[:probe.index('#[global_allocator]')] + probe[probe.index('pub mod deque_sig'):]
    if variant == 'shared':
        # Same operations. Move InlineAddr to the library, keep the scalar at crate root.
        i = probe.index('    #[repr(C)]')
        j = probe.index('    #[repr(C)]', i+1)
        lib += probe[i:j]
        probe = probe[:i] + probe[j:]
    else:
        # Keep the original write.rs:78:9 source coordinate.
        i = lib.index('#[inline(never)]')
        j = lib.index('#[inline]\npub fn length_ordered')
        lib = lib[:i]+'pub mod compact { use super::*; '+lib[i:j].rstrip()+' } pub use compact::*;\n'+lib[j:]
    assert lib.splitlines()[77].startswith('        self.bytes_written +=')
    (out/PATH).parent.mkdir(parents=True)
    (out/PATH).write_text(lib)
    (out/'probe.rs').write_text(probe)
    (out/'layout.ld').write_bytes((HERE/'layout.ld').read_bytes())
    units = 3 if variant == 'three' else 2
    run('rustc', '+1.95.0', *FLAGS, '--crate-name', 'size_model', '--crate-type', 'rlib',
        '-Cembed-bitcode=yes', PATH, cwd=out)
    run('rustc', '+1.95.0', *FLAGS, '--emit=obj', '-Csave-temps', f'-Ccodegen-units={units}',
        '--extern', 'size_model=libsize_model.rlib', 'probe.rs', '--out-dir', '.', cwd=out)
    objs = sorted(out.glob('probe.probe.*.rcgu.o'))
    assert len(objs) == units
    run(lld, *LINK, *(p.name for p in objs), cwd=out)
    return Elf((out/'slice.elf').read_bytes()), [Elf(p.read_bytes()) for p in objs], [sha(x.encode()) for x in (lib, probe)]


def sections(objs):
    # Match the concrete compiler sections, and read the relocation symbol indices.
    result = {}
    for va, part in [(D, 'count_rows'), (W, '5LimbsyENt'), (S, '18varint_u64_ordered')]:
        (index, obj, name), = [(i, obj, n) for i, obj in enumerate(objs) for n in obj.sections
                               if n.startswith('.text.') and part in n]
        symtab = obj.sections['.symtab']
        strings = obj.raw(obj.sh[symtab[6]])
        rows = []
        for off, info, add in struct.iter_unpack('<QQq', obj.raw(obj.sections['.rela'+name])):
            pos, _, _, idx = struct.unpack_from('<IBBH', obj.d, symtab[4]+(info>>32)*24)
            symbol = strings[pos:strings.index(0, pos)].decode()
            if not symbol:
                symbol, = [n for n, s in obj.sections.items() if s == obj.sh[idx]]
            rows.append((off, info & 0xffffffff, add, symbol))
        result[va] = dict(cgu=index, symbol=name[6:], relocations=rows, raw=obj.raw(obj.sections[name]).hex())
    return result


def edges(code, va):
    ins = list(md.disasm(code, va))
    assert sum(i.size for i in ins) == SIZE[va] == len(code)
    refs = {}
    for i in ins:
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                off, dest = i.disp_offset, i.address+i.size+op.mem.disp
                assert i.disp_size == 4 and i.mnemonic in ('lea', 'call')
            elif op.type == X86_OP_IMM and i.mnemonic == 'call':
                off, dest = i.imm_offset, op.imm
                assert i.imm_size == 4
            else:
                continue
            refs[i.address-va+off] = [hex(dest), hex(i.address), i.bytes.hex(), i.mnemonic]
    return refs


def check_edges(code, va):
    refs = edges(code, va)
    assert {k: int(v[0], 16) for k, v in refs.items()} == {i: dest for i, _, dest in FIELDS[va]}
    for i, kind, _ in FIELDS[va]:
        assert refs[i][3] == ('lea' if kind == 2 else 'call')
    return refs


def baseline(va, target):
    shard = {D: 'serialization-a-deque-size', S: 'dep-vendored-crates-01'}.get(va, 'fp-serialization')
    # Only the focused registry shards. Never load byte-coverage.json.
    with (ROOT/'research/byte-windows'/f'{shard}.json').open() as f:
        row, = [r for r in json.load(f, object_pairs_hook=_strict_object_pairs_262_2234)['windows'] if r['start'] == va]
    assert row['target'] == 'node115' and row['end'] == va+SIZE[va] and row['target_body_sha256'] == sha(target)
    src = row['source']
    with (ROOT/src['path']).open('rb') as f:
        f.seek(src['offset'])
        b = f.read(src['length'])
    assert sha(b) == src['body_sha256']
    return dict(id=row['id'], sha256=sha(b), differences=diff(b, target))


def relative(elf):
    return {hex(a): [info, hex(add)] for a, info, add in struct.iter_unpack('<QQq', elf.raw(elf.sections['.rela.dyn']))
            if a in (A, B, SLOT)}


def measure(t, linked, objects, hashes):
    obj = sections(objects)
    dynamic = relative(linked)
    assert relative(t) == dynamic == {hex(A): [8, hex(FILE)], hex(B): [8, hex(FILE)], hex(SLOT): [8, hex(PANIC)]}
    result = dict(source_sha256=hashes, dynamic=dynamic, data={}, code={})
    for va, name, target, data in [(FILE, '.rodata', '.rodata', PATH.encode()+b'\0'),
                                   (A, '.deque_loc', '.data.rel.ro', struct.pack('<QQII', 0, len(PATH), 78, 9)),
                                   (B, '.scalar_loc', '.data.rel.ro', struct.pack('<QQII', 0, len(PATH), 78, 9)),
                                   (SLOT, '.got', '.got', bytes(8))]:
        assert linked.get(name, va, len(data)) == t.get(target, va, len(data)) == data
        result['data'][hex(va)] = data.hex()
    for va, name in NAMES.items():
        s = linked.sections['.'+name]
        assert s[3] == va and s[5] == SIZE[va] and s[2] & 4
        code = linked.raw(s)
        original = t.get('.text', va, SIZE[va])
        old, new = t.fde(va), linked.fde(va)
        assert old[:4] == new[:4] and old[12:] == new[12:]
        assert original == code
        refs = check_edges(original, va)
        assert refs == check_edges(code, va)
        raw = bytes.fromhex(obj[va]['raw'])
        exclude = set()
        for (i, typ, add, sym), (off, kind, dest) in zip(obj[va]['relocations'], FIELDS[va], strict=True):
            assert (i, typ, add) == (off, kind, -4) and raw[i:i+4] == bytes(4)
            if typ == 4:
                assert sym == obj[dest]['symbol']
            elif typ == 9:
                assert sym.endswith('24panic_const_add_overflow')
            else:
                assert sym.startswith('anon.' if dest == A else '.data.rel.ro..Lanon.')
            exclude.update(range(i, i+4))
        before = diff(raw, original)
        assert set(before) <= exclude
        result['code'][hex(va)] = dict(**obj[va], end=hex(va+len(code)), target_fde=old.hex(),
            linked_fde=new.hex(), linked=code.hex(), sha256=sha(code), xrefs=refs,
            raw_differences=before, fixed=len(code)-len(exclude), registry=baseline(va, original))
    return result


def main():
    if not __debug__ or Path.cwd() != ROOT:
        raise SystemExit('Run from repository root without Python optimization')
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ['TMPDIR'] = str(WORK)
    lld = Path(run('rustc', '+1.95.0', '--print', 'target-libdir')).parent/'bin/rust-lld'
    print(HERE.name, SHA, flush=True)
    print(sys.version.split()[0], 'Capstone', cs.__version__, run('rustc', '+1.95.0', '-V'), run(lld, '-flavor', 'gnu', '--version'))
    print('rustc +1.95.0', *FLAGS)
    print('rust-lld', *LINK, 'probe.probe.*.rcgu.o')
    with NODE.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        assert sha(blob) == SHA
        t = Elf(blob)
        caller = t.get('.text', C, SIZE[C])
        refs = edges(caller, C)
        assert refs[162][:2] == [hex(D), '0x27027d1'] and refs[80][0] == '0x24e82a0'
        assert refs[195][0] == hex(A) and refs[201][0] == hex(SLOT)
        report = dict(target=SHA, caller=dict(va=hex(C), raw=caller.hex(), xrefs=refs,
            fde=t.fde(C).hex(), registry=baseline(C, caller)), panic_fde=t.fde(PANIC).hex(), controls={})
        for variant in ['split', 'repeat', 'shared', 'three']:
            with tempfile.TemporaryDirectory(dir=WORK) as tmp:
                linked, objs, hashes = build(Path(tmp), variant, lld)
                if variant in ('split', 'repeat'):
                    measured = measure(t, linked, objs, hashes)
                    if variant == 'split':
                        report['split'] = measured
                    else:
                        assert report['split'] == measured
                    print(variant, 'full FDEs, xrefs, CIE/CFA, two Locations and GOT OK')
                    continue
                ctrl = sections(objs)
                changes, differing_bytes = {}, {}
                for va, name in NAMES.items():
                    code = linked.raw(linked.sections['.'+name])
                    changes[hex(va)] = diff(code, t.get('.text', va, SIZE[va]))
                    differing_bytes[hex(va)] = bytes(code[i] for i in changes[hex(va)]).hex()
                    if variant == 'shared':
                        assert ctrl[va]['raw'] == measured['code'][hex(va)]['raw']
                assert changes == {hex(D): [] if variant == 'shared' else list(range(408, 417)),
                                   hex(W): [], hex(S): [145, 146]}
                code = linked.raw(linked.sections['.scalar'])
                assert edges(code, S)[145][0] == hex(A) and hex(B) not in relative(linked)
                report['controls'][variant] = dict(source_sha256=hashes, differences=changes,
                    scalar_reference=edges(code, S)[145], dynamic=relative(linked), linked_difference_bytes=differing_bytes)
                print(variant, 'rejected', changes)
        # Exercise the independent operand checks below the digest and body comparisons.
        rejected = 0
        for va, fields in FIELDS.items():
            for off, _, _ in fields:
                for i in range(off, off+4):
                    bad = bytearray.fromhex(measured['code'][hex(va)]['linked'])
                    bad[i] ^= 1
                    try:
                        check_edges(bytes(bad), va)
                    except AssertionError:
                        rejected += 1
                    else:
                        raise AssertionError((hex(va), i))
        assert rejected == 44
        print('displacement byte corruptions rejected by edge check', rejected)
        report['controls']['bad_displacements'] = rejected
        raw = fixed = prior = 0
        for va, item in measured['code'].items():
            n = len(bytes.fromhex(item['linked']))
            a, b = n-len(item['raw_differences']), n-len(item['registry']['differences'])
            print(va, 'bytes', n, 'registry equal', b, 'object equal', a, 'fixed', item['fixed'], 'linked', n)
            raw += a
            fixed += item['fixed']
            prior += b
        nbytes = sum(SIZE[v] for v in NAMES)
        report['metrics'] = dict(fdes=len(NAMES), bytes=nbytes, registry_equal=prior,
            object_equal=raw, fixed_equal=fixed, linked_equal=nbytes, raw_equal_bodies=len(NAMES), normalized_only=0, unmatched=0)
        print(report['metrics'])
        payload = json.dumps(report, indent=2)+'\n'
        if sys.argv[1:] == ['--record']:
            (HERE/'records.json').write_text(payload)
        else:
            assert not sys.argv[1:] and payload == (HERE/'records.json').read_text()
        print('records.json', sha(payload.encode()), 'OK')


if __name__ == '__main__':
    main()
