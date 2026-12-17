"""Static #115 support-slot witnesses and independent Rust differential."""
import hashlib
from pathlib import Path
import subprocess as sp
import tempfile
import capstone as cs
from capstone.x86 import X86_OP_MEM

binary = Path('artifacts/node/115/hl-node')
src = Path('src/node115-digest-vote-admission')
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def inputs():
    data = binary.read_bytes()
    assert hashlib.sha256(data).hexdigest() == sha
    print('RE-009 Linux x86-64 #115', sha, 'capstone', cs.__version__)
    frames = sp.check_output(['readelf', '-wf', binary])
    for lo, hi in [(0x28b2f10,0x28b46f9),(0x2dc0820,0x2dc0de7),(0x2dc0df0,0x2dc1399)]:
        bounds = f'pc={lo:016x}..{hi:016x}'
        assert bounds.encode() in frames
        print(bounds)
    section = next(s for s in sp.check_output(['readelf','-WS',binary], text=True).splitlines()
                   if ' .text ' in s)
    assert int(section.split()[3],16) - int(section.split()[4],16) == 4096
    print(section)
    return data


def span(data, lo, hi, verbose=True):
    result = list(md.disasm(data[lo-4096:hi-4096], lo))
    assert result[-1].address + result[-1].size == hi
    if verbose:
        for i in result:
            print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    return result


def copies(data, start, end, verbose=True):
    # Static byte provenance for the straight-line move sequence only.
    provenance = {}
    writes = {}
    for i in span(data, start, end, verbose):
        assert i.mnemonic in ('mov','movups')
        dst, source = i.operands
        if source.type == X86_OP_MEM:
            base = i.reg_name(source.mem.base)
            assert base in ('r13','rdx') and not source.mem.index
            provenance[dst.reg] = [(base, source.mem.disp+j) for j in range(source.size)]
        else:
            assert dst.type == X86_OP_MEM and not dst.mem.index
            assert len(provenance[source.reg]) == dst.size
            for j, origin in enumerate(provenance[source.reg]):
                writes[i.reg_name(dst.mem.base), dst.mem.disp+j] = origin
    n = len(writes)//2
    assert n == 72
    for j in range(n):
        assert writes.get(('rax',8+j)) == ('r13',j)
        assert writes.get(('r13',j)) == ('rdx',j)
    return n


def flat(data, verbose=True):
    args = []
    for key, call, callee, lookup, branch, hit, copy, end, tag in [
        (20,0x28b410e,0x2dc0820,0x2dc09b8,0x2dc0a72,0x2dc0b01,0x2dc0c84,0x2dc0cdb,0x2dc0d76),
        (32,0x28b415d,0x2dc0df0,0x2dc0f88,0x2dc1042,0x2dc10d2,0x2dc1234,0x2dc128b,0x2dc1328)]:
        def read(a,b):
            return span(data,a,b,verbose)
        assert read(call,call+5)[0].op_str == hex(callee)
        read(callee,callee+0x23)
        lookup_path = read(lookup,lookup+0x21)
        assert lookup_path[-1].op_str == hex(branch)
        assert read(branch,branch+17)[-1].op_str == hex(hit)
        path = read(hit,0x2dc0b38 if key==20 else 0x2dc1105)
        assert [i.mnemonic for i in path[:9]] == [
            'cmp','jae','mov','add','xor','cmp','cmovae','sub','mov']
        assert path[6].op_str == 'rdx, rcx'
        if key == 20:
            stride = (1 + path[9].operands[1].mem.scale) << path[10].operands[1].imm
        else:
            stride = path[9].operands[2].imm
        offset = path[-2].operands[1].imm
        assert path[-1].operands[0].imm == copy-10
        read(copy-10,copy)
        size = copies(data,copy,end,verbose)
        assert stride == offset+size
        ret = read(end,end+10)
        assert ret[0].op_str == 'ecx, 1' and ret[1].op_str == hex(tag)
        assert read(tag,tag+3)[0].op_str == 'qword ptr [rax], rcx'
        args.extend([key,stride,offset,size])
    return args


def differential(folder, args):
    with tempfile.TemporaryDirectory() as tmp:
        lib = tmp+'/libvotes.rlib'
        sp.run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=votes',
                src/'lib.rs','-O','-o',lib],check=True)
        sp.run(['rustc','--edition=2024',folder/'compare.rs','--extern','votes='+lib,
                '-O','-o',tmp+'/compare'],check=True)
        sp.run([tmp+'/compare',*map(str,args)],check=True)


if __name__ == '__main__':
    data = inputs()
    span(data,0x28b40cc,0x28b416b)
    args = flat(data)
    for va in [0x2dc0b2a,0x2dc10f7,0x2dc0cda,0x2dc128a,0x2dc0b18]:
        bad = bytearray(data)
        bad[va-4096] ^= 1
        try:
            flat(bad,False)
        except AssertionError:
            print('rejected mutation',hex(va))
        else:
            raise ValueError(hex(va))
    print('decoded key stride offset width',args,flush=True)
    differential(Path(__file__).parent,args)
