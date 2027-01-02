"""RE-001 #3914. Follow Decibps and PriorityRate Debug through the PadAdapter."""
import csv
import hashlib
import lzma
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]/'tools'))
import unwind_compare_115 as u
import unwind_registry as registry
import x86_115 as x

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Entry, name address, field formatter. The reference forms have an extra load.
SITES = {
    0x2c7c7e0: (0x60e186, 0x24a6610), 0x2e21fb0: (0x617353, 0x24a6610),
    0x50d8a20: (0x91c245, 0x5615840), 0x51f5840: (0x91fda9, 0x5615840),
    0x53d4ce0: (0x925483, 0x5615db0), 0x5960b20: (0x93846d, 0x5615db0),
}
REFS = {0x2c7c7e0, 0x50d8a20, 0x53d4ce0}
METHODS = (0x1686bd0, 0x1686b70, 0x168aa10)
PAD, VTABLE = 0x167e9d0, 0x64078f8
BASE = x.HEAP_BASE
WORD, REF, FMT, OBJ, VT, WR = (BASE+i for i in (0, 8, 32, 64, 96, 144))


def need(ok, what):
    if not ok:
        raise ValueError(what)


def writer_harness(image, refs):
    m = x.Machine(image)
    m.real = image.fde_ends.keys()
    mem = m.memory
    mem.statics = refs

    def run(entry, value, flags, fail=0):
        mem.reset(256)
        m.seen.clear()
        m.steps = 0
        mem.put_bytes(WORD, struct.pack('<2Q', value, WORD))
        mem.put_bytes(FMT, struct.pack('<3Q', OBJ, VT, flags))
        mem.write(VT+24, 8, WR)
        out = []

        def write(cpu):
            p, s, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
            need(p == OBJ and n <= 20, 'writer arguments')
            out.append(mem.bytes_at(s, n))
            cpu.regs[x.RAX] = int(len(out) == fail)

        m.slots[WR] = write
        ret = m.run(entry, {x.RDI: REF if entry in REFS else WORD, x.RSI: FMT})
        return ret & 255, out, m.seen, m.steps
    return run


def replay(image):
    rel = image.relative()
    for table, entry in ((0x64526c0, 0x2c7c7e0), (0x6452ba8, 0x2e21fb0)):
        need(rel[table+24] == entry, 'fmt slot')
    run = writer_harness(image, rel)
    lines = ['entry\tflags\tvalue\twrites_hex\tsteps\tfailures_checked']
    cases = failures = 0
    for entry, (_, helper) in SITES.items():
        small = helper == 0x5615840
        label = b'PriorityRate' if small else b'Decibps'
        for bits, fmt in ((0, 'd'), (1 << 25, 'x'), (1 << 26, 'X')):
            for pretty in (False, True):
                flags = 32 | bits | (pretty << 23)
                for n in (0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, 9999999, 10000000,
                          (1 << 32)-1, 1 << 32, (1 << 63)+42, (1 << 64)-1):
                    digits = format(n & 0xffffffff if small else n, fmt).encode()
                    if pretty:
                        want = [label, b'(\n', b'    '] + ([b'0x'] if bits else []) + [digits, b',\n', b')']
                    else:
                        want = [label, b'(', digits, b')']
                    status, writes, seen, steps = run(entry, n, flags)
                    need(status == 0 and writes == want, f'{entry:#x} {n} {flags:#x} {writes}')
                    need({entry, helper, PAD} <= seen and (METHODS[0] in seen) == pretty, 'path')
                    cases += 1
                    for j in range(1, len(writes)+1):
                        status, partial, _, _ = run(entry, n, flags, j)
                        need(status == 1 and partial == want[:j], 'failed write')
                        failures += 1
                    lines.append(f'{entry:#x}\t{flags:#x}\t{n}\t'+','.join(w.hex() for w in writes)
                                 +f'\t{steps}\t{len(writes)}')
    print(cases, 'successful formats and', failures, 'writer failures')
    return '\n'.join(lines)+'\n'


def probe():
    with tempfile.TemporaryDirectory() as folder:
        d = Path(folder)
        shutil.copyfile(HERE/'probe.rs', d/'probe.rs')
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                        '-Coverflow-checks=yes', '-Clto=thin', '-Csave-temps',
                        '-Clink-arg=-Wl,--emit-relocs', 'probe.rs'], cwd=d, check=True)
        for tag in ('probe', 'core-*'):
            path, = sorted(d.glob(f'probe.{tag}.*.rcgu.o'))
            yield u.Object(path.read_bytes())


def compare(t, image):
    app, core = probe()
    rel = image.relative()
    defs = {core.text(k): (s, v, n) for k, _, s, v, n in core.syms if k and s}
    records = ['address\tsize\traw_equal\tfixed\tframe_digest\tobject_sha256\tfields']
    fields = ['entry\toffset\tkind\tdestination\tcontent']
    methods = {}
    checked = set()
    prior = set()
    with lzma.open(HERE.parent/'RE-001-node115-five-operand-audit/findings.tsv.xz', 'rt') as f:
        for row in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
            va = int(row['window'], 16)
            if va in SITES and row['class'] == 'not recorded in the evidence':
                prior.add((va, int(row['field'])))
    need(len(prior) == 24, 'audit scope')

    def check_body(obj, s, at, n, va):
        body, mask = obj.body(s, at, n)
        target = t.body(va, n)
        need(t.fdes[va]['end'] == va+n and u.same_code(body, mask, target)
             and obj.relaxed(s, at, body, target), f'body at {va:#x}')
        frame = obj.frame(s, at)
        need(u.cause(frame, t.frame(va)) == 'equal', 'frame')
        raw = sum(a == b for a, b in zip(body, target, strict=True))
        fixed = n - sum(width for _, width in mask)
        records.append(f'{va:#x}\t{n}\t{raw}\t{fixed}\t{registry.frame_digest(frame)}\t'
                       + hashlib.sha256(body).hexdigest()+'\t'+','.join(f'{o}+{w}' for o, w in mask))
        checked.add(va)
        return target

    def resolve(s, va, n, expected):
        target = check_body(app, s, 0, n, va)
        rows = sorted(app.relocations(s).items())
        for (off, (kind, idx, add)), address in zip(rows, expected, strict=True):
            dest = va+off+4+struct.unpack_from('<i', target, off)[0]
            need(add == -4 and address == dest, 'operand')
            name, _, sec, start, size = app.syms[idx]
            if kind == 4:
                need(va in SITES and dest == SITES[va][1] and target[off-1] == 0xe8, 'call')
                need(start == 0 and sec == numbers[dest], 'number section')
                label = 'integer Debug'
            elif kind == 9:
                need(dest == 0x64dfa00 and rel[dest] == PAD and target[off-2:off] == b'\xff\x15',
                     'padding slot')
                need(defs[app.text(name)] == methods[PAD], 'pad_integral binding')
                label = 'pad_integral'
            else:
                need(kind == 2, 'PC32')
                if va in SITES and SITES[va][1] != 0x5615840:
                    prior.remove((va, off))
                if sec:
                    literal = app.section(sec)
                    need(not name and start == 0 and literal in (b'PriorityRate', b'Decibps'), 'name')
                else:
                    sec, start, size = defs[app.text(name)]
                    literal = core.section(sec)[start:start+size]
                if dest == VTABLE:
                    need(literal == struct.pack('<6Q', 0, 24, 8, 0, 0, 0) and
                         t.data[image_offset:image_offset+48] == literal, 'vtable bytes')
                    for (offset, (k, j, a)), fn in zip(sorted(core.relocations(sec).items()), METHODS,
                                                       strict=True):
                        sym, _, part, pos, length = core.syms[j]
                        need(k == 1 and a == 0 and rel[dest+offset] == fn and
                             'PadAdapter' in core.text(sym), 'method')
                        need(methods.setdefault(fn, (part, pos, length)) == (part, pos, length),
                             'same methods')
                    label = 'PadAdapter'
                else:
                    pos = t._offset('.rodata', dest)
                    need(literal and t.data[pos:pos+len(literal)] == literal, 'literal')
                    if va in SITES:
                        need(target[off+4:off+9] == b'\xba'+struct.pack('<I', len(literal)), 'length')
                    label = repr(literal)
            fields.append(f'{va:#x}\t{off}\t{kind}\t{dest:#x}\t{label}')

    image_offset = t._offset('.data.rel.ro', VTABLE)
    methods[PAD], = [(s, i, n) for names, s, i, n in core.functions()
                     if any(name.endswith('12pad_integral') for name in names)]
    candidates = [(s, n) for _, s, i, n in app.functions() if not i]
    numbers = {}
    for va in sorted({helper for _, helper in SITES.values()}):
        n = 419 if va == 0x5615840 else 421
        numbers[va], = [s for s, size in candidates if size == n]
        resolve(numbers[va], va, n, [0x46ea12, 0x64dfa00, 0x455d40, 0x450b60, 0x4790cd, 0x64dfa00])
    for va, (label, helper) in SITES.items():
        n = 296 if va in REFS else 293
        want = b'PriorityRate' if helper == 0x5615840 else b'Decibps'
        sec, = [s for s, size in candidates if size == n and
                app.section(app.syms[min(app.relocations(s).items())[1][1]][2]) == want]
        resolve(sec, va, n, [label, 0x46e7c4, helper, 0x46e7c5, VTABLE, helper, 0x46e7c2, 0x46e84d])
    for va, source in methods.items():
        check_body(core, *source, va)
    need(not prior and len(checked) == 13 and len(fields) == 67, 'coverage')
    print(len(checked), 'compiled bodies and frames,', len(fields)-1, 'resolved operands')
    return {'dispatch.tsv': '\n'.join(records)+'\n', 'dispatch-fields.tsv': '\n'.join(fields)+'\n'}


def run():
    image = x.load_image(x.BINARY, SHA)
    tables = compare(u.load_target(), image)
    tables['dispatch-writes.tsv'] = replay(image)
    return tables


if __name__ == '__main__':
    for name, data in run().items():
        need((HERE/name).read_text() == data, name)
