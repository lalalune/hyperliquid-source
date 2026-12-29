"""Static Linux startup comparison. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output, check_call
from struct import unpack_from
import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP, X86_REG_FS

here = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
start = 0x5c99970
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
work = Path('work/rt91/deps')
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def run(*args):
    return check_output(args, text=True).splitlines()


def read(file, pc, size):
    row, = [l.partition(']')[2].split() for l in run('readelf','-WS',file)
            if '] .text ' in l]
    base, offset, length = [int(v,16) for v in row[2:5]]
    assert base <= pc <= base+length-size
    with file.open('rb') as f:
        f.seek(offset+pc-base)
        return f.read(size)


def fields(pc, raw):
    out = {}
    for i in md.disasm(raw,pc):
        pos = i.address-pc
        kind = None
        for op in i.operands:
            if op.type == X86_OP_MEM and i.disp_size == 4:
                if op.mem.base == X86_REG_RIP:
                    kind = 'rip'
                elif op.mem.segment == X86_REG_FS:
                    kind = 'tls'
        off = i.disp_offset
        if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
            kind, off = 'call', i.imm_offset
            assert i.imm_size == 4 and not pc <= i.operands[0].imm < pc+len(raw)
        if pos == 23 and i.bytes[:3].hex() == '49c7c0':
            assert i.imm_size == 4 and raw[30:34].hex() == '644d8b08'
            kind, off = 'tls', i.imm_offset
        if kind:
            val, = unpack_from('<i',raw,pos+off)
            out[pos+off] = (kind, val if kind=='tls' else val+i.address+i.size)
    assert pos+i.size == len(raw)
    return out


def build():
    (work/'src').mkdir(parents=True,exist_ok=True)
    for ext,name in [('rs','src/main.rs'),('lock','Cargo.lock'),('toml','Cargo.toml')]:
        content = (here/('probe.'+ext)).read_bytes()
        if not (work/name).exists() or (work/name).read_bytes()!=content:
            (work/name).write_bytes(content)
    check_call(['cargo','build','-j4','--locked','--offline','--release'],cwd=work)
    deps = Path('target/release/deps')
    lib, = (work/deps).glob('libtikv_jemallocator-*.rlib')
    src = (here/'probe.rs').read_text(encoding="utf-8")
    for name,code,mode in [
            ('jem',src,'thin'),('off',src,'off'),
            ('system',src[src.index('fn main'):],'thin'),
            ('no-process',src[:src.index('    let _ = std::hint::black_box(std::process')]+'}\n','thin')]:
        (work/'driver.rs').write_text(code, encoding="utf-8")
        check_call(['rustc','-O','-Ccodegen-units=16','-Coverflow-checks=yes','-Clto='+mode,
                    '-L','dependency='+str(deps),'--extern','tikv_jemallocator='+str(deps/lib.name),
                    'driver.rs','-o',name],cwd=work)
        yield work/name


def body(file):
    row, = [l.split() for l in run('nm','-S',file) if l.endswith('19lang_start_internal')]
    pc, n = [int(v,16) for v in row[:2]]
    assert any(f'pc={pc:016x}..{pc+n:016x}' in l for l in run('readelf','-wf',file))
    return pc,read(file,pc,n)


def main():
    assert __debug__ and sha256(node.read_bytes()).hexdigest()==digest
    print(digest,cs.__version__)
    for tool in ['cargo','rustc','gcc','nm','readelf']:
        print(run(tool,'--version')[0])
    row, = [l for l in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()
            if l.startswith(hex(start)+'\t')]
    print(row)
    assert row.split()[1:4]==['0x5c9a045','1749','.text']
    target = read(node,start,1749)
    assert sha256(target).hexdigest()=='85c321c5ef4dd64cd999ac133e97a170ffa7d088eab3fe7fcb64f31768181111'
    print('target',target.hex())
    ref = fields(start,target)
    for file in build():
        pc, raw = body(file)
        print(file.name,hex(pc),len(raw),sha256(raw).hexdigest(),raw.hex())
        assert 'Linker: LLD 22.1.2' in '\n'.join(run('readelf','-p','.comment',file))
        if len(raw)!=len(target):
            assert file.name in ('off','system')
            print('extent rejected')
            continue
        cand = fields(pc,raw)
        def fixed(data,slots):
            return bytes(b for i,b in enumerate(data) if all(i-k not in range(4) for k in slots))
        if file.name=='no-process':
            assert fixed(raw,cand)!=fixed(target,ref)
            print('same extent rejected',len(cand),len(ref))
            continue
        assert file.name=='jem'
        mapping = {}
        for k,(kind,value) in cand.items():
            typ,dest = ref[k]
            assert typ==kind and mapping.setdefault(value,dest)==dest
            print(k,kind,hex(value),hex(dest))
        assert ref.keys()==cand.keys() and fixed(raw,cand)==fixed(target,ref)
        for k in (0,0x5c99e23-start,1744):
            broken = bytearray(raw)
            broken[k] ^= 1
            assert fixed(broken,cand)!=fixed(target,ref)
        print('raw equal',sum(a==b for a,b in zip(raw,target)),'of',len(raw),
              'fields',len(ref),'fixed equal',len(fixed(raw,cand)),'corruptions rejected 3')


if __name__ == '__main__':
    main()
