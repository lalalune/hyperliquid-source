"""MIT. Run from repository root. Only the newly compiled Rust tests execute."""
import hashlib, json, os, struct, subprocess as sp, sys, tempfile
from pathlib import Path

P = Path("research/work-items/RE-008-node115-i3926-pair-a")
H = P.parent / "RE-008-node115-vote-quorum-variants/harness"
W = Path("work/i3926-pair-a")
N = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
Q, C, I = 0x28aa050, 0x2738a80, 0x2387b20
# VA -> (byte extent, offset within .eh_frame, LSDA section size).
FRAMES = {Q: (798, 0x4adac4, 52), C: (511, 0xaa35c, 0), I: (534, 0x459060, 16)}
# In order of real object relocations. Destinations are hypotheses tested by placement.
EDGES = {
    Q: [(0xe7, 'from_iter', 0x22bdfa0), (0xf3, 'ext_weigh', 0x64e6a98),
        (0x167, 'dying_next', 0x2447f90), (0x254, 'from_iter', 0x22bdfa0),
        (0x262, 'share_has_quorum', C), (0x2d7, 'dying_next', 0x2447f90),
        (0x2fd, '4drop', 0x246e3a0), (0x30c, '4drop', 0x246e3a0),
        (0x314, '_Unwind_Resume', 0x63f0a50), (0x31a, 'panic_in_cleanup', 0x64df4c0)],
    C: [(0x87, 'memcmp', 0x64dfb50), (0xb1, '4next17h', I),
        (0x196, '.LCPI', 0x451210), (0x1a2, '.LCPI', 0x450170),
        (0x1f5, '.data.rel.ro', 0x643b488), (0x1fb, 'panic_const_add_overflow', 0x64df520)],
    I: [(0x1fb, '.data.rel.ro', 0x642fbc0), (0x201, 'unwrap_failed', 0x64df830),
        (0x20a, '.data.rel.ro', 0x642e318), (0x210, 'unwrap_failed', 0x64df830)]}
RELA = {0x64e6a98: 0x4d3e1a0, 0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0,
        0x64df830: 0x1680c10, 0x643b488: 0x43dae7, 0x642fbc0: 0x43a956, 0x642e318: 0x43a956,
        0x64dfb50: 'GLOB_DAT 0000000000000000 memcmp@GLIBC_2.2.5 + 0',
        0x64ee178: 'JUMP_SLOT 0000000000000000 _Unwind_Resume@GCC_3.0 + 0'}
os.environ['LC_ALL'] = 'C'

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def run(*args, **kw):
    return sp.check_output(args, text=True, **kw)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def sections(f):
    return {t[1]: tuple(int(t[i], 16) for i in (2, 3, 5))
            for l in run('objdump', '-h', f).splitlines()
            if len(t := l.split()) >= 7 and t[0].isdigit()}

def read(name, addr, size):
    length, start, offset = node_sections[name]
    need(start <= addr <= start+length-size, (name, addr))
    with N.open('rb') as f:
        f.seek(offset+addr-start)
        return f.read(size)

def build(d, units):
    d.mkdir()
    src = (H/'src/lib.rs').read_text()
    start = src.index('#[inline(never)]\npub fn share_has_quorum')
    end = src.index('impl Quorum<Digest', start)
    (d.parent/'joined.rs').write_text(src[:start] + (P/'count.rs').read_text() + '\n' + src[end:])
    flags = [rc, '--remap-path-prefix='+str(d.parent.resolve())+'=/probe', '--remap-path-prefix='+str(Path.cwd())+'=/repo', '--crate-type=rlib', '-O', '-Coverflow-checks=yes']
    run(*flags, '-Ccodegen-units=8', '--edition=2024', '--crate-name=base',
        H/'base/src/lib.rs', '-o', d/'libbase.rlib')
    run(*flags, f'-Ccodegen-units={units}', '-Crelocation-model=pie',
        '-Cllvm-args=-import-instr-limit=60', '--edition=2021', '--crate-name=vote_quorum_probe',
        'joined.rs', '--extern', f'base={d.name}/libbase.rlib', '-o', d.name+'/libvote.rlib', cwd=d.parent)
    run('ar', 'x', 'libvote.rlib', cwd=d)
    return {p.name: sha(p.read_bytes()) for p in sorted(d.iterdir()) if p.suffix != '.rmeta'}

def functions(d):
    return {t[-1]: (f, t[3], int(t[4], 16)) for f in d.glob('*.o')
            for l in run('objdump', '-t', f).splitlines()
            if len(t := l.split()) >= 6 and t[2] == 'F' and int(t[0], 16) == 0}

def relocs(f, sec):
    block = run('objdump', '-r', '-j', sec, f).split('FOR ['+sec+']:')[1].strip().split('\n\n')[0]
    return [(int(o,16), k.removeprefix('R_X86_64_'), v) for o,k,v in
            (l.split() for l in block.splitlines()[1:])]

def section(f, sec):
    n, _, off = sections(f)[sec]
    return f.read_bytes()[off:off+n]

def unwind(f, sec, va):
    size, off, length = FRAMES[va]
    eh = section(f, '.eh_frame')
    rows = relocs(f, '.eh_frame')
    pos, = [o-8 for o,k,v in rows if k == 'PC32' and v == sec]
    src = eh[pos:pos+4+struct.unpack_from('<I', eh, pos)[0]]
    ptr = node_sections['.eh_frame'][1]+off
    dst = read('.eh_frame', ptr, len(src))
    need(ptr+8+struct.unpack_from('<i',dst,8)[0] == va, 'FDE address')
    need(src[:4] == dst[:4] and src[12:17] == dst[12:17] == struct.pack('<IB',size,4 if length else 0)
         and src[17+dst[16]:] == dst[17+dst[16]:], 'extent or CFI')
    result = dict(offset=hex(off), object=src.hex(), target=dst.hex())
    if length:
        name = sec.replace('.text.', '.gcc_except_table.')
        lsda = section(f,name)
        at = ptr+17+struct.unpack_from('<i',dst,17)[0]
        need((pos+17,'PC32',name) in rows and len(lsda) == length
             and lsda == read('.gcc_except_table',at,length), 'LSDA')
        result.update(lsda_va=hex(at), lsda=lsda.hex())
    return result

def data_check(f, symbol, dest):
    if symbol.startswith('.LCPI'):
        offset, = [int(l.split()[0],16) for l in run('objdump','-t',f).splitlines()
                   if l.endswith(' '+symbol) and '.rodata.cst16' in l]
        cell = section(f,'.rodata.cst16')[offset:offset+16]
        need(cell == read('.rodata',dest,16), 'constant')
        return dict(constant=cell.hex())
    cell = section(f,symbol)
    (off, kind, expr), = relocs(f,symbol)
    name, _, add = expr.partition('+')
    need((off,kind,name) == (0,'64','.rodata.str1.1') and cell == read('.data.rel.ro',dest,24), 'Location')
    _, length, line, col = struct.unpack('<QQII',cell)
    pos = int(add or '0',16)
    path = section(f,name)[pos:pos+length]
    need(path == read('.rodata',RELA[dest],length), 'Location filename')
    return dict(location=cell.hex(), reference=expr, path=path.decode(), line=line, column=col)

def compare(funcs, sym, va, calls):
    f, sec, size = funcs[sym]
    src = section(f,sec)
    need(len(src) == size == FRAMES[va][0], 'STT_FUNC / FDE extent')
    dst = read('.text',va,size)
    fields, mask, placed = [], set(), bytearray(src)
    for (o,kind,expr),(offset,tag,addr) in zip(relocs(f,sec), EDGES[va], strict=True):
        name, add = expr.split('-')
        mode = 'PC32' if tag.startswith('.') else 'GOTPCREL' if addr >= 0x64df458 else 'PLT32'
        need(o == offset and tag in name and int(add,16) == 4 and kind == mode
             and src[o:o+4] == bytes(4), (o,expr))
        need(calls.setdefault(addr,name) == name, 'inconsistent binding')
        data = data_check(f,name,addr) if mode == 'PC32' else {}
        if mode == 'PLT32':
            need(src[o-1] == 0xe8, 'direct call')
        placed[o:o+4] = struct.pack('<i', addr-(va+o+4))
        mask.update(range(o,o+4))
        fields.append(dict(offset=o,type=kind,symbol=name,addend=-4,dest=hex(addr),
                           local_size=funcs[name][2] if name in funcs else None,**data))
    diff = [i for i in range(size) if src[i] != dst[i]]
    def matches(candidate):
        return len(candidate) == size and candidate == placed
    need(set(diff) == mask and matches(dst), 'raw difference or resolved body')
    if va in (Q,C):
        off, wrong = (0x262,0x2738c80) if va == Q else (0xb1,0x37c5980)
        redirected = bytearray(dst)
        struct.pack_into('<i',redirected,off,wrong-(va+off+4))
        need(not matches(redirected), 'wrong destination accepted')
        log('Rejected alternate call target',hex(va+off-1),'->',hex(wrong))
    # Exercise the full comparison after authentication, including every displacement byte.
    for i in range(size):
        bad = bytearray(dst)
        bad[i] ^= 1
        need(not matches(bad), 'undetected corruption')
    return dict(start=hex(va),end=hex(va+size),symbol=sym,section=sec,object=f.name,
                aliases=sorted(k for k,v in funcs.items() if v == funcs[sym]),source=src.hex(),
                target=dst.hex(),source_sha256=sha(src),target_sha256=sha(dst),differences=diff,
                relocations=fields,raw_equal=size-len(diff),outside_equal=size-len(mask),
                resolved_equal=size,rejected_flips=size,unwind=unwind(f,sec,va))

def focused(option, pattern):
    with sp.Popen(['readelf',option,N],stdout=sp.PIPE) as p:
        lines = run('grep','-E',pattern,stdin=p.stdout).splitlines()
        need(p.wait() == 0, 'readelf')
        return lines

def anchors():
    vas = [Q,C,I,0x28b1ab0,0x22bdfa0,0x2447f90,0x246e3a0,0x1680c10,0x1681da0,0x1680cab,0x4d3e1a0]
    frames = focused('-wf', 'pc=0+('+'|'.join(f'{a:x}' for a in vas)+r')\.')
    need(len(frames) == len(vas) and any('028b1ab0..00000000028b2f10' in l for l in frames), 'FDEs')
    dyn = focused('-Wr', '^0+('+'|'.join(f'{a:x}' for a in RELA)+') ')
    for addr, ref in RELA.items():
        line, = [s for s in dyn if s.startswith(f'{addr:016x} ')]
        suffix = f'RELATIVE {ref:x}' if isinstance(ref,int) else ref
        need(' '.join(line.split()).endswith('R_X86_64_'+suffix),line)
    need(read('.plt',0x63f0a50,6) == b'\xff\x25'+struct.pack('<i',0x64ee178-0x63f0a56),'PLT')
    refs = {}
    for site,to in [(0x28b28b9,Q),(0x28b296e,Q),(0x28aa2b1,C),(0x2738b30,I)]:
        code = read('.text',site,5)
        need(code == b'\xe8'+struct.pack('<i',to-site-5),'xref')
        refs[hex(site)] = [code.hex(),hex(to)]
    return dict(fdes=frames,dynamic=dyn,calls=refs)

def registry():
    root = json.loads(Path('research/byte-windows.json').read_bytes())
    def matches():
        for path in [None,*root['shards']]:
            blob = Path(path).read_bytes() if path else b''
            if path and not any(str(v).encode() in blob for v in FRAMES):
                continue
            for row in (json.loads(blob) if path else root)['windows']:
                if row['start'] in FRAMES and row['target'] == 'node115':
                    va = row['start']
                    need(row['target_body_sha256'] == sha(read('.text',va,FRAMES[va][0])), 'registry digest')
                    yield hex(va), row['id']
    return dict(matches())

def log(*args):
    print(*args,file=sys.stderr,flush=True)

W.mkdir(parents=True,exist_ok=True)
os.environ['TMPDIR'] = str(W.resolve())
rc = run('rustup','which','rustc','--toolchain','1.95.0').strip()
log(P.name,sys.version.split()[0],run(rc,'-Vv').strip())
for tool in ('ar','objdump','readelf'):
    log(run(tool,'--version').splitlines()[0])
need(run('sha256sum',N).split()[0] == SHA,'node115')
node_sections = sections(N)
result = dict(target_sha256=SHA,anchors=anchors(),registry=registry(),
              inputs={str(f):sha(f.read_bytes()) for f in
                      (H/'src/lib.rs',H/'base/src/lib.rs',H/'Cargo.lock',P/'count.rs',P/'tests.rs')})
log('node115',SHA,'registry',result['registry'])
with tempfile.TemporaryDirectory(dir=W) as tmp:
    d = Path(tmp)/'a'
    result['build'] = build(d,6)
    again = build(Path(tmp)/'b',6)
    need(result['build'] == again, 'non-reproducible archives or objects')
    result['joined_sha256'] = sha((Path(tmp)/'joined.rs').read_bytes())
    log('Per-run vote archive SHA256 (includes scratch-dependent metadata)',result['build'].pop('libvote.rlib'))
    log('Two identical builds including base, probe and extracted objects')
    funcs = functions(d)
    caller, = [s for s,(_,_,n) in funcs.items() if '6quorum17h' in s and n == 798]
    calls = {Q:caller}
    rows = result['records'] = []
    for va in FRAMES:
        row = compare(funcs,calls[va],va,calls)
        rows.append(row)
        log(hex(va),'raw',row['raw_equal'],'outside',row['outside_equal'],
            'placed',row['resolved_equal'],'rejected flips',row['rejected_flips'])
    need('btree..map..Iter' in calls[I], 'map iterator')
    # Same predicate, but another compiler partition. Follow the actual symbol.
    other = Path(tmp)/'control'
    build(other,8)
    alt = functions(other)
    f,sec,n = alt[calls[C]]
    sym, = [v.split('-')[0] for o,k,v in relocs(f,sec) if o == 0xb1 and k == 'PLT32']
    it,step,m = alt[sym]
    need(section(f,sec).hex() == rows[1]['source'] and m == 502, 'control')
    result['control'] = dict(units=8,predicate=n,iterator=m,symbol=sym,source=section(it,step).hex(),
                             relocations=relocs(it,step))
    log('8-unit control: same predicate, rejected iterator extent',m,'vs 534')
    run(rc,'--edition=2021','--test','-O',P/'tests.rs','--extern',f'base={d}/libbase.rlib',
        '--extern',f'vote_quorum_probe={d}/libvote.rlib','-L',f'dependency={d}','-o',d/'tests')
    log(run(d/'tests','--test-threads=1').strip())
print(json.dumps(result,indent=2, sort_keys=True))
