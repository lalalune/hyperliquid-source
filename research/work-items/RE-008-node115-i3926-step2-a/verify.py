"""MIT. Offline RE-008 #3926. From repository root, read #115 only as ELF data."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path("research/work-items/RE-008-node115-i3926-step2-a")
W = Path("work/i3926-step2-a")
BASE = "08e782023b18634e8586235b0457bd5b641c9e5c"
ALLOC = "research/work-items/RE-001-node115-foundation-drop-layouts/probe/base.rs"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARC, LOG, TREE = 0x5a8cdb0, 0x5a5b1e0, 0x5245460
FREE, REG, OBS, WRITE = 0x64df4a0, 0x64e1088, 0x5a39fb0, 0x5a4d200
RESUME, PANIC, LOC, UNWRAP = 0x63f0a50, 0x64df4c0, 0x64a36e8, 0x64df830
LENGTH = {ARC: 395, LOG: 97, TREE: 845}
SLOTS = {0x64e7250: ARC, FREE: 0x635de30, REG: 0x15516f0, PANIC: 0x1680cab,
         LOC: 0x43a956, UNWRAP: 0x1680c10, 0x64efa28: 0x5cad7b0}
# (object field offset, hypothesized destination or slot). No displacements
# are read from the capture to construct the compiler body or its placement.
FIELDS = {
    ARC: [(0x29, TREE), (0x47, FREE), (0x5c, FREE), (0x69, REG),
          (0x75, OBS), (0x81, OBS), (0xcd, FREE), (0xd6, WRITE),
          (0xfa, FREE), (0x11f, FREE), (0x12c, REG), (0x147, OBS),
          (0x153, OBS), (0x15c, LOG), (0x179, FREE), (0x181, RESUME), (0x187, PANIC)],
    LOG: [(0x50, FREE), (0x5d, WRITE)],
    TREE: [(0x33, FREE), (0x2b2, FREE), (0x30d, FREE), (0x338, FREE),
           (0x33f, LOC), (0x345, UNWRAP)],
}
TAGS = {ARC: '9drop_slow', LOG: 'watch..Logger', TREE: 'btree..map..BTreeMap',
        FREE: '_rjem_sdallocx', REG: 'up..Registration', OBS: 'watch..Release',
        WRITE: 'watch..Release', RESUME: '_Unwind_Resume', PANIC: 'panic_in_cleanup',
        LOC: '.data.rel.ro.', UNWRAP: 'unwrap_failed'}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def need(test, msg):
    if not test:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def u32(b, pos=0):
    return struct.unpack_from('<I', b, pos)[0]


def pc(b, pos, va):
    return va + pos + struct.unpack_from('<i', b, pos)[0]


def put(b, pos, va, dest, add=0):
    struct.pack_into('<i', b, pos, dest + add - (va + pos))


def record(b, pos):
    return b[pos:pos+4+u32(b, pos)]


def decode(raw, va):
    ins = {i.address-va: i for i in md.disasm(raw, va)}
    need(sum(i.size for i in ins.values()) == len(raw), 'incomplete instruction stream')
    return ins


def target():
    global node, sections, headers, hdrva
    node = Path("artifacts/node/115/hl-node").read_bytes()
    need(sha(node) == SHA, 'target digest')
    elf = ELFFile(io.BytesIO(node))
    sections = {s.name: s for s in elf.iter_sections() if s['sh_addr']}
    hdr = sections['.eh_frame_hdr']
    hdrva = hdr['sh_addr']
    h = hdr.data()
    need(h[:4] == bytes.fromhex('011b033b') and len(h) == 12+8*u32(h, 8), 'FDE header')
    headers = {a+hdrva: f+hdrva for a, f in struct.iter_unpack('<ii', h[12:])}
    need(len(headers) == u32(h, 8), 'duplicate PC')
    slots = {}
    for va, kind, dest in struct.iter_unpack('<QQq', sections['.rela.dyn'].data()):
        if va in SLOTS:
            need(va not in slots and kind == 8 and dest == SLOTS[va], 'RELATIVE')
            slots[va] = dest
    need(slots == SLOTS, 'missing slot')
    plt = read('.plt', RESUME, 6)
    need(plt[:2] == b'\xff\x25' and pc(plt, 2, RESUME)+4 == 0x64ee178, 'resume PLT')
    rela, = [r for r in sections['.rela.plt'].iter_relocations() if r['r_offset'] == 0x64ee178]
    need(rela['r_info_type'] == 7 and rela['r_addend'] == 0 and
         sections['.dynsym'].get_symbol(rela['r_info_sym']).name == '_Unwind_Resume', 'resume slot')
    callers = []
    for va, length, site, field in [(0x2ac2bf0, 201, 0x2ac2c4d, 24),
                                    (0x2ca66b0, 201, 0x2ca670d, 24),
                                    (0x5a794a0, 642, 0x5a796fb, 208)]:
        fde(va, length)
        body = read('.text', va, length)
        code = list(decode(body, va).values())
        idx, = [j for j, i in enumerate(code) if i.address == site]
        seq = code[idx-4:idx+1]
        ops = [(i.mnemonic, i.op_str) for i in seq]
        need(ops[:2] == [('mov', f'rax, qword ptr [rbx + {field:#x}]'),
                         ('lock dec', 'qword ptr [rax]')] and
             ops[2] == ('jne', hex(site+6)) and ops[3] == ('lea', f'rdi, [rbx + {field:#x}]')
             and ops[4][0] == 'call' and seq[4].bytes[:2] == b'\xff\x15'
             and site + 6 + seq[4].operands[0].mem.disp == 0x64e7250, 'caller last-owner branch')
        callers.append(dict(fde=hex(headers[va]), start=hex(va), end=hex(va+length),
                            site=hex(site), body_sha256=sha(body), operations=ops,
                            bytes=b''.join(i.bytes for i in seq).hex()))
    return dict(sha256=SHA, callers=callers, relative={hex(k): hex(v) for k, v in slots.items()},
                resume_plt=plt.hex(), resume_jump_slot='0x64ee178', endpoints=[
                    dict(start=hex(a), length=n, fde=hex(headers[a]), sha256=sha(read('.text', a, n)))
                    for a, n in [(OBS, 414), (WRITE, 360), (SLOTS[REG], 1790),
                                 (SLOTS[FREE], 165), (SLOTS[PANIC], 20), (SLOTS[UNWRAP], 25),
                                 (SLOTS[0x64efa28], 1439)] if fde(a, n)])


def read(name, va, n):
    s = sections[name]
    off = va-s['sh_addr']
    need(0 <= off <= s['sh_size']-n, ('out of section', name, hex(va)))
    start = off+s['sh_offset']
    return node[start:start+n]


def frame_at(va):
    return read('.eh_frame', va, 4+u32(read('.eh_frame', va, 4)))


def fde(va, n):
    p = headers[va]
    f = frame_at(p)
    need(pc(f, 8, p) == va and u32(f, 12) == n and f[16] in (0, 4), 'target FDE')
    return f


def relas(elf, name):
    rela = elf.get_section_by_name('.rela'+name)
    need(rela and elf.get_section(rela['sh_info']).name == name, 'object RELA section')
    tab = elf.get_section(rela['sh_link'])
    rows = []
    for r in rela.iter_relocations():
        y = tab.get_symbol(r['r_info_sym'])
        symbol = y.name or elf.get_section(y['st_shndx']).name
        rows.append((r['r_offset'], r['r_info_type'], symbol, r['r_addend']))
    return sorted(rows)


def unwind(elf, name, va):
    eh = elf.get_section_by_name('.eh_frame').data()
    fields = relas(elf, '.eh_frame')
    pos, = [o-8 for o, k, s, a in fields if (k, s, a) == (2, name, 0)]
    raw = record(eh, pos)
    p = headers[va]
    dst = fde(va, LENGTH[va])
    ciepos = pos+4-u32(raw, 4)
    cie = record(eh, ciepos)
    c = p+4-u32(dst, 4)
    actual_cie = frame_at(c)
    frame, common = bytearray(raw), bytearray(cie)
    struct.pack_into('<I', frame, 4, p+4-c)
    put(frame, 8, p, va)
    lsda = b''
    addr = None
    if dst[16]:
        section = name.replace('.text.', '.gcc_except_table.')
        need((pos+17, 2, section, 0) in fields and
             (ciepos+19, 2, 'DW.ref.rust_eh_personality', 0) in fields, 'EH PC32')
        ref = '.data.DW.ref.rust_eh_personality'
        need(relas(elf, ref) == [(0, 1, 'rust_eh_personality', 0)] and
             elf.get_section_by_name(ref).data() == read('.data', 0x64efa28, 8), 'DW.ref')
        addr = pc(dst, 17, p)
        lsda = elf.get_section_by_name(section).data()
        need(lsda == read('.gcc_except_table', addr, len(lsda)), 'LSDA')
        put(frame, 17, p, addr)
        put(common, 19, c, 0x64efa28)
    need(common == actual_cie, 'placed CIE')
    extra = len(frame)-len(dst)
    need(frame == dst or (va == TREE and extra == 4 and frame[4:-4] == dst[4:]
                          and frame[-4:] == bytes(4)), ('placed frame', hex(va), extra))
    return dict(fde=hex(p), cie=hex(c), object_cie=cie.hex(), target_cie=actual_cie.hex(),
                object_fde=raw.hex(), target_fde=dst.hex(), placed_fde=frame.hex(),
                exact_frame=frame == dst, extra_nops=extra, lsda_va=addr, lsda=lsda.hex())


def location(elf, name):
    data = elf.get_section_by_name(name).data()
    need(data == read('.data.rel.ro', LOC, 24), 'tree Location')
    _, n, line, col = struct.unpack('<QQII', data)
    (o, k, path, add), = relas(elf, name)
    text = elf.get_section_by_name(path).data()[add:add+n]
    need((o, k, line, col) == (0, 1, 600, 48) and text == read('.rodata', SLOTS[LOC], n),
         'Location path')
    return dict(bytes=data.hex(), path=text.decode(), line=line, column=col,
                pointer_relocation=[o, k, path, add])


def extract(directory):
    funcs = {}
    hashes = {}
    for file in sorted(directory.glob('*.o')):
        raw = file.read_bytes()
        hashes[file.name] = sha(raw)
        elf = ELFFile(io.BytesIO(raw))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not isinstance(sym['st_shndx'], int):
                continue
            if not any(tag in sym.name for tag in TAGS.values()):
                continue
            sec = elf.get_section(sym['st_shndx'])
            need(sym['st_value'] == 0 and sym['st_size'] == sec['sh_size'] and
                 sec.name == '.text.'+sym.name and sym.name not in funcs, 'complete STT_FUNC')
            funcs[sym.name] = (file.name, elf, sec)
    return funcs, hashes


def select(funcs, va):
    sym, = [s for s in funcs if TAGS[va] in s]
    return sym


def compare(funcs, va, bindings):
    sym = select(funcs, va)
    obj, elf, sec = funcs[sym]
    src = sec.data()
    need(len(src) == LENGTH[va], ('extent', hex(va), len(src)))
    dest = read('.text', va, len(src))
    placed = bytearray(src)
    mask, rows = set(), []
    for (o, k, name, add), (off, a) in zip(relas(elf, sec.name), FIELDS[va], strict=True):
        expect = 2 if a == LOC else 9 if a in SLOTS else 4
        need((o, k, add) == (off, expect, -4) and TAGS[a] in name and
             src[o:o+4] == bytes(4), (hex(va), o, k, name))
        need(bindings.setdefault(a, name) == name, 'inconsistent symbol')
        if a in (TREE, LOG):
            need(name.removeprefix('.text.') == select(funcs, a), 'wrong nested function')
        if a in (REG, WRITE, OBS):
            need(name in funcs, 'missing external model')
        put(placed, o, va, a, add)
        mask.update(range(o, o+4))
        rows.append(dict(offset=o, kind=k, width=4, addend=add, symbol=name,
                         destination=hex(a), local_size=funcs[name][2]['sh_size'] if name in funcs
                         else None, captured_endpoint=hex(pc(dest, o, va)-add)))
    need(len(mask) == 4*len(rows) and placed == dest, ('full placement', hex(va)))
    diffs = [i for i in range(len(src)) if src[i] != dest[i]]
    need(set(diffs) <= mask, 'non-relocation difference')
    for i in range(len(src)):
        bad = bytearray(dest)
        bad[i] ^= 1
        need(placed != bad, 'accepted mutation')
    need(placed != dest[:-1] and placed != dest+b'\0', 'extent controls')
    if va == ARC:
        # Even a redirect wholly inside a real field must fail placement.
        redirect = bytearray(placed)
        put(redirect, 0x15c, ARC, WRITE, -4)
        need(redirect != dest and pc(redirect, 0x15c, ARC)+4 == WRITE, 'direct writer bypass')
    return dict(start=va, end=va+len(src), source_offset=0, symbol=sym, object=obj,
                source_body_sha256=sha(src), target_body_sha256=sha(dest),
                source=src.hex(), target=dest.hex(), raw_difference_offsets=diffs,
                raw_equal=len(src)-len(diffs), equal_outside_fields=len(src)-len(mask),
                placed_equal=len(src), relocations=rows, rejected_low_bit_flips=len(src),
                rejected_bad_lengths=[len(src)-1, len(src)+1], unwind=unwind(elf, sec.name, va))


def call_sites(lsda):
    # The only supported layout here has omitted LPStart, indirect type table
    # and a ULEB128 call-site table. Offsets are relative to the function.
    need(lsda[:2] == b'\xff\x9b', 'LSDA encoding')
    pos = 2

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            x = lsda[pos]
            pos += 1
            value |= (x & 127) << shift
            if x < 128:
                return value
        raise ValueError('long ULEB')

    types = uleb()+pos
    need(types <= len(lsda) and uleb() == 1, 'LSDA type or table encoding')
    end = uleb()+pos
    rows = []
    while pos < end:
        off, size, pad, action = (uleb() for _ in range(4))
        rows.append((off, size, pad, action))
    need(pos == end and lsda[end:end+2] == b'\x7f\x00', 'LSDA actions')
    return rows


def paths(lsda):
    # A narrow static walk. Only the four observable releases are projected.
    # The table-free branch (empty/nonempty) rejoins before the writer call.
    table = call_sites(lsda)
    arc = decode(read('.text', ARC, LENGTH[ARC]), ARC)
    log = decode(read('.text', LOG, LENGTH[LOG]), LOG)
    need(log[0].op_str == 'dword ptr [rdi + 0x100], 0x3b9aca00' and
         log[10].mnemonic == 'jne' and log[12].mnemonic == 'ret' and
         log[0x58].op_str == 'rdi, 8' and log[0x5c].op_str == hex(WRITE),
         'optional release from pad')
    need(arc[0x85].op_str == 'dword ptr [rbx + 0x138], 0x3b9aca00', 'empty option')
    labels = {0x140: 1, 0x168: 2, 0x410: 3, 0x40: 4}
    rows = []
    for present in (0, 1):
        for fail in range(4+present):
            at, event, pad, seen = 0x60, [], 0, []
            while at not in (0xda, 0x160):
                need(len(seen) < 40, 'path loop')
                i = arc[at]
                seen.append(at)
                after = at+i.size
                if i.mnemonic == 'lea':
                    field = i.operands[1].mem.disp
                elif i.mnemonic == 'call':
                    if at == 0x15b:
                        need(field == 0x38 and i.op_str == hex(LOG), 'cleanup log call')
                        if present:
                            event.append(4)
                    else:
                        label = labels[field]
                        if label == 1:
                            need(i.address+i.size+i.operands[0].mem.disp == REG, 'registration call')
                        else:
                            need(i.op_str == hex(WRITE if label == 4 else OBS), 'callback address')
                        event.append(label)
                        if label == fail:
                            _, n, pad, action = next(row for row in table if row[0] == at)
                            need(n == i.size and action == 0 and pad in arc, 'pad')
                            after = pad
                    if at >= 0x13f:
                        need(any(a <= at < a+n and (p, x) == (0x185, 1)
                                 for a, n, p, x in table), 'second unwind')
                elif i.mnemonic == 'je':
                    need(at in (0x8f, 0x9b), 'unhandled branch')
                    if at == 0x9b or not present:
                        after = i.operands[0].imm-ARC
                elif i.mnemonic == 'jmp':
                    after = i.operands[0].imm-ARC
                else:
                    need(i.mnemonic in ('mov', 'test', 'cmp'), 'unhandled instruction')
                at = after
            need((fail == 0) == (at == 0xda), 'normal/unwind exit')
            rows.append(dict(present=present, fail=fail, pad=pad, offsets=seen,
                             events=''.join(map(str, event))))
    return dict(call_sites=table, paths=rows)


def run(d, *cmd):
    return subprocess.check_output(cmd, cwd=d, env={**os.environ, 'TMPDIR': str(d.resolve()),
                                                   'LC_ALL': 'C', 'RUST_BACKTRACE': '0'})


def build(d, allocator, oracle):
    d.mkdir()
    (d/'base.rs').write_bytes(allocator)
    for name in ('watch.rs', 'up.rs', 'cases.rs'):
        (d/name).write_bytes((P/name).read_bytes())
    rc = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=y',
          '-Crelocation-model=pie', '--remap-path-prefix='+str(d.resolve())+'=/probe']
    lib = rc + ['--crate-type=rlib']
    for part in ('base', 'up'):
        run(d, *lib, '-Ccodegen-units=1', part+'.rs')
    run(d, 'ar', 'x', 'libup.rlib')
    flags = [*lib, '-Ccodegen-units=4', '--extern', 'base=libbase.rlib',
             '--extern', 'up=libup.rlib', 'watch.rs']

    def compile_model(*extra):
        run(d, *flags, *extra)
        run(d, 'ar', 'x', 'libwatch.rlib')
        return extract(d)

    funcs, hashes = compile_model()
    bindings = {}
    records = [compare(funcs, va, bindings) for va in (ARC, LOG, TREE)]
    need(bindings[OBS] != bindings[WRITE], 'two distinct opaque releases')
    _, tree_obj, _ = funcs[select(funcs, TREE)]
    data = location(tree_obj, bindings[LOC])
    bodies = {hex(va): funcs[select(funcs, va)][2].data() for va in LENGTH}
    report = dict(objects=hashes, records=records, location=data, archives={
        f.name: sha(f.read_bytes()) for f in sorted(d.glob('*.rlib'))})

    # Rust tests use only the system allocator and synthetic fixtures.
    (d/'paths.txt').write_text(''.join(f"{r['present']} {r['fail']} {r['events']}\n"
                                     for r in oracle['paths']), encoding="utf-8")
    test = [*rc, '--test', '--extern', 'up=libup.rlib', 'watch.rs', '-o', 'cases']
    run(d, *test)
    tests = run(d, './cases', '--test-threads=1').decode()
    need('1 passed; 0 failed' in tests, 'Rust release cases')
    print(tests.strip().split('finished in')[0].strip(), '180 scenarios')

    other, _ = compile_model('--cfg=alternate')
    alt = other[select(other, TREE)][2]
    need(other[select(other, ARC)][2].data() == bodies[hex(ARC)] and
         len(alt.data()) == 849, 'tree counterexample')
    report['alternate_tree'] = dict(symbol=select(other, TREE), size=849, source=alt.data().hex(),
        relocations=relas(other[select(other, TREE)][1], alt.name), parent_raw_identical=True)
    # A declaration-order mutation that preserves offsets and the full extent.
    src = (d/'watch.rs').read_text(encoding="utf-8")
    line = '    log: UnsafeCell<Option<Logger>>,\n'
    need(src.count(line) == 1, 'field control')
    (d/'watch.rs').write_text(src.replace(line, '').replace('    registration:', line+'    registration:'), encoding="utf-8")
    bad, _ = compile_model()
    _, obj, sec = bad[select(bad, ARC)]
    raw = sec.data()
    need(len(raw) == LENGTH[ARC], 'order mutant length')
    bad_fields = relas(obj, sec.name)
    excluded = {j for off, _, _, _ in bad_fields for j in range(off, off+4)}
    unequal = [i for i, (x, y) in enumerate(zip(raw, read('.text', ARC, len(raw))))
               if x != y and i not in excluded]
    need(unequal and unequal[0] == 0x60, 'order mutant escaped')
    run(d, *test)
    failure = subprocess.run(['./cases', '--test-threads=1'], cwd=d, capture_output=True,
                             env={**os.environ, 'RUST_BACKTRACE': '0'}, text=True)
    need(failure.returncode == 101 and 'left: 4123' in failure.stdout and
         'right: 1234' in failure.stdout, 'Rust order control')
    report['wrong_order'] = dict(symbol=select(bad, ARC), source=raw.hex(), relocations=bad_fields,
        non_field_differences=unequal, rust_counterexample='4123 vs 1234')
    print('Rejected order mutant, first fixed-byte difference +0x60, Rust 4123 vs 1234')
    print('Rejected alternate tree 849 vs 845, same raw Arc parent')
    return report


def main():
    W.mkdir(parents=True, exist_ok=True)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    version = run(W, 'rustc', '+1.95.0', '-vV').decode()
    need('59807616e1fa2540724bfbac14d7976d7e4a3860' in version and
         'host: x86_64-unknown-linux-gnu' in version, 'rustc')
    allocator = run(Path('.'), 'git', 'show', BASE+':'+ALLOC)
    need(sha(allocator) == 'c4fa489604d74f958e20f410d2aa0711d7e29c08cf629bba32fd43e77f35e3ab',
         'allocator')
    capture = target()
    print(P.name, SHA, BASE)
    print(version.strip())
    lsda = read('.gcc_except_table', 0x3eb128, 52)
    oracle = paths(lsda)
    # A wrong first-observer landing pad skips the other observer. Keep
    # the failure observable independently of any byte-digest check.
    bad_lsda = lsda.replace(bytes.fromhex('7405b70200'), bytes.fromhex('7405b20200'))
    corrupted = paths(bad_lsda)
    wrong, = [r for r in corrupted['paths'] if r['fail'] == 2 and r['present']]
    need(wrong['events'] == '124' and wrong not in oracle['paths'], 'pad control')
    oracle['wrong_first_observer_pad'] = wrong
    print('First observer pad +0x137 changed to +0x132, lost event 3:', wrong['events'])
    need(pc(fde(ARC, 395), 17, headers[ARC]) == 0x3eb128, 'LSDA address')
    results = []
    for j in range(2):
        print('Serial build', j+1)
        with tempfile.TemporaryDirectory(dir=W) as root:
            results.append(build(Path(root)/'build', allocator, oracle))
    need(results[0] == results[1], 'two-build disagreement')
    result = results[0]
    result.update(target=capture, oracle=oracle, source_base=BASE, rustc=version,
                  sources={ALLOC: sha(allocator), **{p.name: sha(p.read_bytes()) for p in sorted(P.glob('*.rs'))}})
    arc = result['records'][0]
    for row in result['records']:
        n = row['end']-row['start']
        print(hex(row['start']), 'raw', row['raw_equal'], '/', n, 'RELA', len(row['relocations']),
              'fixed', row['equal_outside_fields'], 'placed', row['placed_equal'], '/', n,
              'frame exact', row['unwind']['exact_frame'], 'LSDA bytes', len(row['unwind']['lsda'])//2)
    body = bytes.fromhex(arc['source'])
    (W/'body.bin').write_bytes(body)
    evidence = str(P/'records.json')
    item = dict(id='node115-re008-watch-arc-5a8cdb0', component='consensus', dependency='rust-alloc',
                label='Arc::drop_slow for 0x708-byte allocation shared by startup futures and override watcher (layout representative)',
                target='node115', start=ARC, end=ARC+len(body), target_body_sha256=arc['target_body_sha256'],
                source=dict(path=str(P/'body.bin'), encoding='binary', offset=0, length=len(body),
                            body_sha256=sha(body)), evidence=evidence,
                source_kind='Rust 1.95.0 alloc monomorphization with opaque registry, observer and writer releases',
                boundary_basis='Whole #115 FDE and whole Rust STT_FUNC, matching placed frame and raw LSDA',
                relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    print('Rejected all 1337 low-bit changes, six bad lengths and direct writer bypass')
    for name, value in [('records', result), ('candidate', dict(schema_version=1, windows=[item]))]:
        (W/(name+'.json')).write_text(json.dumps(value, sort_keys=True, indent=2)+'\n', encoding="utf-8")
    print('Two equal builds. Only 0x5a8cdb0 is proposed, as rust-alloc.')


if __name__ == '__main__':
    main()
