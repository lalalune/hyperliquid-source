"""RE-001 3906: relocation-qualified identity of the node 115 named-launch wrapper at 0x5a7b160.

Static reads of the pinned node and one local cargo +1.95.0 build of crate/ only; the captured
binary is never executed. Run from the repository root:
    python3 research/work-items/RE-001-node115-foundation-spawn-wrapper-w2/replay.py [--write]
--write regenerates windows.json and bodies.bin (the rebuilt body); without it they are checked.
"""
from hashlib import sha256
from pathlib import Path
import bisect, json, os, re, subprocess, sys
import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(Path.cwd())
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5a7b160, 0x5a7b2b2
SYM = '26spawn_consensus_out_recver17h'


def run(*args, **kw):
    return subprocess.check_output([str(a) for a in args], text=True, **kw)


def segments(path):
    out = []
    for line in run('readelf', '-lW', path).splitlines():
        p = line.split()
        if p and p[0] == 'LOAD':
            out.append((int(p[1], 16), int(p[2], 16), int(p[4], 16)))
    return out


def reader(path):
    data = Path(path).read_bytes()
    segs = segments(path)

    def va(addr, n):
        for off, vaddr, filesz in segs:
            if vaddr <= addr < vaddr + filesz:
                return data[off + addr - vaddr:off + addr - vaddr + n]
        raise KeyError(hex(addr))
    return data, va


def relative(path):
    rela = run('readelf', '-rW', path)
    return dict((int(m.group(1), 16), int(m.group(2), 16)) for m in
                re.finditer(r'^([0-9a-f]+) +[0-9a-f]+ +R_X86_64_RELATIVE +([0-9a-f]+)$', rela, re.M))


def imports(path):
    rela = run('readelf', '-rW', path)
    return dict((int(m.group(1), 16), m.group(2)) for m in
                re.finditer(r'^([0-9a-f]+) +[0-9a-f]+ +R_X86_64_GLOB_DAT +[0-9a-f]+ +(\S+)', rela, re.M))


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def fields(code, base):
    """(offset, destination, kind, addend) of every 4-byte field that encodes a destination outside the body.
    kind follows ELF numbering: 2 PC32 (rip-relative data), 4 PLT32 (direct call or jump), 9 GOTPCREL
    (rip-relative operand of an indirect call through a slot)."""
    out = []
    end = base + len(code)
    for i in md.disasm(code, base):
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                kind = 9 if i.mnemonic in ('call', 'jmp') else 2
                out.append((i.address - base + i.disp_offset, i.address + i.size + op.mem.disp, kind,
                            i.disp_offset - i.size))
            elif op.type == x86.X86_OP_IMM and i.group(capstone.CS_GRP_JUMP) or op.type == x86.X86_OP_IMM and i.group(capstone.CS_GRP_CALL):
                if not base <= op.imm < end:
                    if not (i.size - i.imm_offset == 4):
                        raise AssertionError(i)
                    out.append((i.address - base + i.imm_offset, op.imm, 4, -4))
    if not (sum(i.size for i in md.disasm(code, base)) == len(code)):
        raise AssertionError()
    return out


image, tva = reader(NODE)
if not (sha256(image).hexdigest() == SHA):
    raise AssertionError()
print('RE-001 3906 Linux x86-64 node 115', SHA)
frames = run('readelf', '-wf', NODE)
row, = [r for r in frames.splitlines() if 'pc=%016x..%016x' % (START, END) in r]
print('FDE', row.strip())
fde_starts = set(int(m.group(1), 16) for m in re.finditer(r'pc=([0-9a-f]{16})\.\.', frames))
trel = relative(NODE)
timp = imports(NODE)
NAME = 0x93b6f3
EXPECTED = [0x64df508, 0x64df480, 0x64df508, 0x64f03d8, 0x93b6f3, 0x64b8eb0, 0x15d6730, 0x64df490, 0x64f03d8, 0x6401200,
            0x6401480, 0x64df9f0, 0x64b8eb0, 0x15dacd0, 0x64df4c0, 0x5a5cd10, 0x63f0a50, 0x64df4c0]
target = tva(START, END - START)
print('target', hex(START), hex(END), len(target), 'B sha256', sha256(target).hexdigest())

crate = REL / 'crate'
for name in ('src/main.rs', 'Cargo.toml', 'Cargo.lock'):
    print(crate / name, sha256((crate / name).read_bytes()).hexdigest())
scheduled = Path('src/node115-base/src/scheduled.rs')
print(scheduled, sha256(scheduled.read_bytes()).hexdigest())
print(run('rustc', '+1.95.0', '-V').strip())
tdir = Path('work/re001-spawn-wrapper-w2-target')
cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
       '--manifest-path', str(crate / 'Cargo.toml'), '--target-dir', str(tdir)]
env = dict(os.environ, RUSTFLAGS='-C relocation-model=pie')
print('RUSTFLAGS="-C relocation-model=pie" ' + ' '.join(cmd))
subprocess.check_call(cmd, env=env, stderr=subprocess.DEVNULL)
exe = tdir / 'release/foundation_spawn_wrapper_w2'
_, ova = reader(exe)
orel = relative(exe)
oimp = imports(exe)
syms = []
for line in run('nm', '-S', exe).splitlines():
    p = line.split()
    if len(p) == 4:
        syms.append((int(p[0], 16), int(p[1], 16), p[3]))
syms.sort()
starts = [s[0] for s in syms]


def name_at(addr):
    i = bisect.bisect_right(starts, addr) - 1
    if i >= 0 and syms[i][0] <= addr < syms[i][0] + max(syms[i][1], 1):
        return re.sub(r'17h[0-9a-f]{16}E$', '', syms[i][2]) + ('' if syms[i][0] == addr else '+%#x' % (addr - syms[i][0]))
    return '(unnamed)'


(oaddr, osize, oname), = [s for s in syms if SYM in s[2]]
ours = ova(oaddr, osize)
print('ours', oname, hex(oaddr), osize, 'B')
tf, of = fields(target, START), fields(ours, oaddr)
if not (len(ours) == len(target) and [f[0] for f in tf] == [f[0] for f in of]):
    raise AssertionError()
if not ([f[2:] for f in tf] == [f[2:] for f in of]):
    raise AssertionError()
mask = set(f[0] + k for f in tf for k in range(4))
equal = sum(ours[i] == target[i] for i in range(len(ours)) if i not in mask)
print('size', len(ours), '/', len(target), 'relocation fields', len(tf),
      'non-relocation bytes equal', equal, '/', len(ours) - len(mask))
if not (equal == len(ours) - len(mask)):
    raise AssertionError()
rows = []
relocs = []
for (off, td, kind, addend), (_, od, _, _) in zip(tf, of):
    if td == NAME:
        tnote = 'bytes %r' % tva(td, 20).decode()
        if not (tnote == "bytes 'consensus out_recver'"):
            raise AssertionError()
    elif td == 0x6401480:
        ln, line_col = int.from_bytes(tva(td + 8, 8), 'little'), tva(td + 16, 8)
        tnote = 'Location %s:%d:%d' % (tva(trel[td], ln).decode(), int.from_bytes(line_col[:4], 'little'),
                                       int.from_bytes(line_col[4:], 'little'))
    elif td in timp:
        tnote = 'slot -> ' + timp[td]
    elif td in trel:
        tnote = 'slot -> %#x' % trel[td]
    elif td in fde_starts:
        tnote = 'FDE start'
    else:
        tnote = 'data %s' % tva(td, 8).hex()
    onote = name_at(od)
    if od in orel:
        onote = 'slot -> ' + name_at(orel[od])
    elif od in oimp:
        onote = 'slot -> ' + oimp[od]
    print('  +%#05x kind %d target %#x %-22s ours %s' % (off, kind, td, tnote, onote))
    rows.append(dict(offset=off, target=hex(td), target_note=tnote, ours=onote))
    relocs.append(dict(offset=off, kind=kind, width=4, addend=addend))
if not ([int(r['target'], 16) for r in rows] == EXPECTED):
    raise AssertionError()
print('destinations', [r['target'] for r in rows])
rejected = 0
for i in range(len(ours)):
    if i in mask:
        continue
    for bit in range(8):
        if not (ours[i] ^ (1 << bit) != target[i]):
            raise AssertionError()
        rejected += 1
print('all', rejected, 'single-bit mutations of non-relocation bytes rejected')
doc = dict(target_sha256=SHA, rustc=run('rustc', '+1.95.0', '-V').strip(),
           build='RUSTFLAGS="-C relocation-model=pie" cargo +1.95.0 build --release --offline --locked',
           records=[dict(label='base/src/lu.rs named launch of "consensus out_recver" (boxed 552-byte future)',
                         symbol=re.sub(r'17h[0-9a-f]{16}E$', '', oname), start=START, end=END, source_offset=0,
                         source_body_sha256=sha256(ours).hexdigest(),
                         target_body_sha256=sha256(target).hexdigest(), relocations=relocs,
                         fields=rows)])
text = json.dumps(doc, indent=1) + '\n'
if '--write' in sys.argv:
    (HERE / 'windows.json').write_text(text)
    (HERE / 'bodies.bin').write_bytes(ours)
if not ((HERE / 'windows.json').read_text() == text and (HERE / 'bodies.bin').read_bytes() == ours):
    raise AssertionError()
print('windows.json', sha256(text.encode()).hexdigest())
print('1 FDE, %d target bytes; all non-relocation bytes equal; %d relocation fields' % (END - START, len(tf)))
