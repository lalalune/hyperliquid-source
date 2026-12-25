"""Run from repository root. Only the local source test is executed."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import tomllib

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = 'e8d61d4090f66da55ed02bff67f3455ed7042660890242ad8650721ea29cfea3'
RMP = Path('src/node-runtime/vendor/rmp-serde-1.3.0')
EOF = b'failed to fill whole buffer'
MARKERS = (199, 200, 201, 212, 213, 214, 215, 216)
CALLERS = {
    0x1c3f8c0: (0x1c53790, '545dfbf9de9a55ca87b10dec71353c5cce508f8f17a470322ce2f904e4db5a21'),
    0x326d210: (0x34a3440, '0b009bfe3dafd080deef08fd2a6d8f206b5c1259a7a46ceff61aa78fb35aa796'),
    0x4b7c150: (0x4c296c0, 'c072ff498bf5b1f8fff96b6040093cc2152c0f3ae702153c9f4ae75bebfb3709'),
}
RUST = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Ccodegen-units=1']
# Appended only to a scratch copy, in the module containing private ext_len.
HARNESS = """
#[inline(never)]
pub fn first(rd: &mut ReadRefReader<'static,[u8]>, m: Marker) -> u32 {
    ext_len(rd,m).unwrap_or(123)
}
#[inline(never)]
pub fn second(rd: &mut ReadRefReader<'static,[u8]>, m: Marker) -> u32 {
    ext_len(rd,m).unwrap_or(321)
}
pub fn check_lengths() {
    let input: &[u8] = &[0x81,0x23,0x45,0x67,0xaa];
    for (m,n,want) in [(199,1,0x81u32),(200,2,0x8123),(201,4,0x81234567),
                        (212,0,1),(213,0,2),(214,0,4),(215,0,8),(216,0,16)] {
        let mut r = ReadRefReader::new(input);
        assert_eq!(ext_len(&mut r,Marker::from_u8(m)).unwrap(),want);
        assert_eq!(r.buf,&input[n..]);
        for k in 0..n {
            let mut short = ReadRefReader::new(&input[..k]);
            assert!(matches!(ext_len(&mut short,Marker::from_u8(m)),
                Err(Error::InvalidDataRead(e)) if e.kind()==std::io::ErrorKind::UnexpectedEof));
            assert!(short.buf.is_empty());
        }
    }
}
"""


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode:
        raise RuntimeError(proc.stderr[-1800:])
    return proc.stdout.strip()


def relocs(obj, section):
    symbols = obj.get_section_by_name('.symtab')
    for r in obj.get_section_by_name('.rela' + section.name).iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        assert sym['st_value'] == 0
        yield (r['r_offset'], r['r_info_type'], r['r_addend'], obj.get_section(sym['st_shndx']))


def extract(obj):
    sec, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and '7ext_len' in s.name]
    raw = sec.data()
    assert len(raw) == 263 and sha(raw) == SOURCE
    (p, t, a, table), (q, u, b, desc) = relocs(obj, sec)
    assert (p,t,a,q,u,b) == (16,2,-4,170,2,-4)
    assert desc.data() == struct.pack('<QQQ', 0, len(EOF), 37)
    (o, kind, add, literal), = relocs(obj, desc)
    assert (o, kind, add, literal.data()) == (0,1,0,EOF)
    offsets = []
    for o, kind, add, target in relocs(obj, table):
        assert o == len(offsets)*4 and kind == 2 and target.name == sec.name
        offsets.append(add-o)
    assert len(offsets) == 18 and table.data() == bytes(72)
    return raw, struct.pack('<18i', *offsets)


def build(root, version, tmp):
    # Keep the real patch graph, permitting only the known missing shlex pin.
    root = Path(root).resolve()
    manifest = (root/'Cargo.toml').read_text()
    (tmp/'Cargo.toml').write_text(manifest.replace('path = "', f'path = "{root}/'))
    (tmp/'src').symlink_to(root/'src')
    lock = tmp/'Cargo.lock'
    shutil.copy(root/'Cargo.lock', lock)
    old = lock.read_text().splitlines()
    cargo = ['cargo', '+1.95.0', 'build', '--offline', '--release', '-j2',
             '--manifest-path', tmp/'Cargo.toml', '--target-dir', tmp/'out', '-p', 'rmp-serde']
    run(cargo)
    import difflib
    changes = [s for s in difflib.ndiff(old, lock.read_text().splitlines()) if s[:2] in ('+ ','- ')]
    assert all(s in ('+  "shlex",','+  "shlex 1.3.0",','+ ','+ [[package]]',
                     '+ name = "shlex"','+ version = "1.3.0"') for s in changes), changes
    pkgs = tomllib.loads(lock.read_text())['package']
    def pin(name):
        item, = [p for p in pkgs if p['name'] == name]
        return item['version']
    assert pin('byteorder') == version and pin('rmp-serde') == '1.3.0'
    vendor = (root/tomllib.loads(manifest)['patch']['crates-io']['byteorder']['path']).resolve()
    deps = tmp/'out/release/deps'
    cmd = RUST + ['--crate-name=rmp_serde', '-Cllvm-args=-inline-threshold=100',
                  '-L', f'dependency={deps}', '-Awarnings']
    for name in ('rmp','serde','byteorder'):
        lib, = deps.glob(f'lib{name}-*.rlib')
        cmd += ['--extern', f'{name}={lib}']
        if name == 'byteorder':
            dep, = deps.glob('byteorder-*.d')
            assert str(vendor/'src/io.rs') in dep.read_text()
    print(root.name, 'byteorder', version, 'rmp', pin('rmp'), 'serde', pin('serde'),
          'lock additions', len(changes))
    for f in ('Cargo.toml','src/lib.rs','src/io.rs'):
        print(f, sha((vendor/f).read_bytes()))
    rs = tmp/'copy'
    shutil.copytree(RMP, rs)
    with (rs/'src/decode.rs').open('a') as f:
        f.write(HARNESS)
    lib = rs/'src/lib.rs'
    with lib.open('a') as f:
        f.write('\nfn main(){std::hint::black_box(decode::first as *const ());'
                'std::hint::black_box(decode::second as *const ());}\n')
    run(cmd + ['--emit=obj', lib, '-o', tmp/'code.o'])
    with (tmp/'code.o').open('rb') as f:
        result = extract(ELFFile(f))
    # Separate executable, built from the vendored sources alone.
    lib.write_text(lib.read_text().rsplit('fn main()',1)[0]+'fn main(){decode::check_lengths()}\n')
    run(cmd + ['-Cpanic=abort',lib,'-o',tmp/'check'])
    run([tmp/'check'])
    run(RUST + ['--crate-type=rlib','--crate-name=byteorder',vendor/'src/lib.rs',
                '-o',tmp/'libnostd.rlib'])
    bad = cmd.copy()
    bad[-1] = f'byteorder={tmp}/libnostd.rlib'
    fail = subprocess.run(bad + ['--emit=metadata',lib,'-o',tmp/'bad.rmeta'], capture_output=True)
    assert fail.returncode and b'unresolved import' in fail.stderr and b'ReadBytesExt' in fail.stderr
    print('8 lengths + 7 truncated reads PASS, byteorder without std rejected at ReadBytesExt')
    return result


def inspect(raw, table):
    elf = ELFFile(open('artifacts/node/115/hl-node','rb'))
    sections = [(s['sh_addr'],s.data()) for s in elf.iter_sections()
                if s.name in ('.text','.rodata','.data.rel.ro','.eh_frame')]
    def read(addr,n):
        return next(b[addr-a:addr-a+n] for a,b in sections if a <= addr <= a+len(b)-n)
    relative = {p:v for p,t,v in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data())
                if t == 8}
    index = {}
    for l in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
        start,end,_,_,fde,cie,*_ = l.split()
        index[int(start,16)] = int(end,16),int(fde,16),int(cie,16)
    rows = {w['start']:w for w in json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True

    def body(addr, size, label=None):
        end, fde, cie = index[addr]
        _, back, delta, span = struct.unpack('<IIiI', read(fde,16))
        assert (fde+4-back,fde+8+delta,span,end) == (cie,addr,size,addr+size)
        code = read(addr,size)
        if label:
            assert label in rows[addr]['label'] and rows[addr]['target_body_sha256'] == sha(code)
        ins = {i.address-addr:i for i in md.disasm(code,addr)}
        assert sum(i.size for i in ins.values()) == size
        return code,ins

    def rip(i):
        assert i.mnemonic == 'lea' and i.reg_name(i.operands[1].mem.base) == 'rip'
        return i.address+i.size+i.disp

    def branch(i,op):
        assert i.mnemonic == op and i.operands[0].type == capstone.CS_OP_IMM
        return i.operands[0].imm

    def eof(i):
        addr = rip(i)
        assert read(addr+8,16) == struct.pack('<QQ',27,37)
        assert read(relative[addr],27) == EOF
        return hex(addr)

    def visitor(i, literal):
        va = branch(i,'call')
        size = 116 if literal == b'struct Reserve' else 105
        _,v = body(va,size,'visit_newtype_struct')
        vt = rip(v[0x1b if size==116 else 0x17])
        fmt = relative[vt+24]
        _,f = body(fmt,25)
        assert f[18].mnemonic == 'mov' and f[18].operands[1].imm == len(literal)
        assert read(rip(f[11]),len(literal)) == literal
        print('visitor',hex(va),'vtable',hex(vt),'fmt',hex(fmt),literal.decode())

    def selectors(data, base, dest):
        return [m for m,x in enumerate(struct.unpack('<224i',data)) if base+x == dest]

    for addr,(h,digest) in CALLERS.items():
        code,c = body(addr,6824)
        assert sha(code) == digest
        assert not any(w['start'] < addr+6824 and w['end'] > addr for w in rows.values())
        print('caller',hex(addr),'fde',hex(index[addr][1]),sha(code))
        for off,dest in [(0x87,0xb2),(0x5b3,0x647)]:
            base = rip(c[off])
            data = read(base,896)
            assert c[off+14].mnemonic == 'jmp'
            assert selectors(data,base,addr+dest) == list(MARKERS)
            assert all(base+x-addr in c for x in struct.unpack('<224i',data))
            print('dispatch',hex(base),'c7-c9,d4-d8 ->',hex(addr+dest))
        base = rip(c[0xc5])
        inline = struct.unpack('<18i',read(base,72))
        targets = [base+x-addr for x in inline]
        assert targets == [0xd6,0xe55,0xe96]+[0xeb9]*10+[0xed3,0xedd,0xe4b,0xe82,0xe8c]
        assert all(x in c for x in targets)
        assert c[0xb4].operands[1].imm & 0xffffffff == 0xffffff39 and c[0xbb].operands[1].imm == 17
        for off,op in [(0xe5d,'cmp rdx, 2'),(0xe6a,'rol ax, 8'),(0xe9e,'cmp rdx, 4'),
                       (0xfd2,'bswap eax'),(0xea8,'add rcx, rdx'),(0xeb7,'mov cl, 1'),
                       (0xfdc,'movzx ecx, word ptr [rsi + 0x22]'),(0x663,'cmp al, 9'),
                       (0x67c,'mov edx, dword ptr [rsp + 0x84]'),
                       (0x1017,'mov dword ptr [rsp + 0x28], eax'),
                       (0x696,'mov dword ptr [rsp + 0x28], edx')]:
            assert c[off].mnemonic+' '+c[off].op_str == op, hex(off)
        for off,op,d in [(0xe61,'jb',0xea8),(0xea2,'jae',0xfc8),(0xe7d,'jmp',0xfdc),
                         (0xff0,'jne',0x1012),(0x665,'jne',0x1509)]:
            assert branch(c[off],op) == addr+d
        for off,op in [(0xe63,'add rdx, -2'),(0xe6e,'add rcx, 2'),
                       (0xfc8,'add rdx, -4'),(0xfce,'add rcx, 4'),
                       (0xeaf,'mov qword ptr [rsi + 0x18], 0'),
                       (0x66b,'movzx ecx, word ptr [r13 + 0x22]')]:
            assert c[off].mnemonic+' '+c[off].op_str == op
        assert rip(c[0xec0]) in relative
        print('inline table',hex(base),'offsets',targets,'EOF',eof(c[0xec0]))
        assert branch(c[0x656],'call') == h
        linked,ins = body(h,263,'ext_len')
        diff = [n for n,(x,y) in enumerate(zip(raw,linked)) if x!=y]
        assert set(diff) == set(range(16,20)) | set(range(170,174))
        assert rip(ins[167]) == rip(c[0xec0])
        jt = rip(ins[13])
        assert [jt+x-h for x in struct.unpack('<18i',read(jt,72))] == list(struct.unpack('<18i',table))
        assert all(x in ins for x in struct.unpack('<18i',table))
        print('call',hex(addr+0x656),'->',hex(h),sha(linked),'raw differences',diff,
              'table',hex(jt),'EOF',eof(ins[167]))
        visitor(c[0x1033],b'struct Reserve')
        visitor(c[0x6ac],b'field identifier')
        damaged = bytearray(data)
        damaged[200*4:201*4] = data[202*4:203*4]
        assert selectors(damaged,base=rip(c[0x5b3]),dest=addr+0x647) == [m for m in MARKERS if m != 200]
    print('3 corrupted field tables (Ext16 redirected to float32) rejected')


if __name__ == '__main__':
    image = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(image) == TARGET
    assert image.count(b'byteorder') == 0 and image.count(b'rmp-serde/src/decode.rs') == 1
    print('ELF byteorder occurrences 0, rmp-serde/src/decode.rs occurrences 1')
    del image
    print('node115',TARGET,run(['rustc','+1.95.0','--version']))
    print('capstone',capstone.__version__,'pyelftools',elftools.__version__)
    print('rmp-serde decode.rs',sha((RMP/'src/decode.rs').read_bytes()))
    results = []
    for path,ver in [('src/node-runtime','1.5.0'),('src/node115-db/archive-block','1.5.1')]:
        with tempfile.TemporaryDirectory(dir='work') as scratch:
            results.append(build(path,ver,Path(scratch)))
    assert results[0] == results[1]
    raw,table = results[0]
    print('ext_len',sha(raw),raw.hex())
    print('R_X86_64_PC32 +16 table -4, +170 descriptor -4; descriptor +0 R_X86_64_64 literal +0')
    print('table PC32 text addends', [4*i+x for i,x in enumerate(struct.unpack('<18i',table))])
    inspect(raw,table)
