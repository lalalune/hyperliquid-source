"""Bind both linked collector call graphs, including the unwind PLT."""
import collections
import hashlib
from pathlib import Path
import runpy
import subprocess as sp

here = Path(__file__).resolve().parent
api = runpy.run_path(str(here.parent/'flat-support-replacement/verify.py'))
md = api['md']
node = api['binary']
target = api['inputs']()
probe = Path('work/i3923collect/target/release/prefix')
sha = lambda b: hashlib.sha256(b).hexdigest()


def output(*args):
    return sp.check_output(args, text=True)


def section(path, name):
    row, = [s.split() for s in output('readelf','-WS',path).splitlines() if ' '+name+' ' in s]
    index = row.index(name)
    return int(row[index+2],16)-int(row[index+3],16)


def relocations(path):
    return {int(r[0],16):r[2:] for line in output('readelf','-rW',path).splitlines()
            if len(r:=line.split()) >= 4 and r[2].startswith('R_X86_64_')}


def rip(i):
    assert i.operands[0].mem.base == api['cs'].x86.X86_REG_RIP
    return i.address+i.size+i.operands[0].mem.disp


def inspect(path, data, start, size, names):
    delta = section(path,'.text')
    plt = section(path,'.plt')
    rel = relocations(path)
    body = bytearray(data[start-delta:start-delta+size])
    bound = f'pc={start:016x}..{start+size:016x}'
    assert bound in output('readelf','-wf',path)
    print(bound, len(body), sha(body), body.hex())

    def edges(verbose):
        code = list(md.disasm(body,start))
        assert code[-1].address+code[-1].size == start+size
        calls = []
        for i in code:
            if i.mnemonic != 'call':
                continue
            if i.bytes[0] == 0xe8:
                dest = i.operands[0].imm
                kind = 'direct'
                if dest not in names:
                    jump = next(md.disasm(data[dest-plt:dest-plt+6],dest))
                    assert jump.mnemonic == 'jmp'
                    slot = rip(jump)
                    assert rel[slot][0]=='R_X86_64_JUMP_SLOT' and rel[slot][2].split('@')[0]=='_Unwind_Resume'
                    kind = 'plt'
                    name = 'resume'
                    if verbose:
                        print(hex(dest),jump.bytes.hex(),hex(slot),rel[slot])
                else:
                    name = names[dest]
            else:
                slot = rip(i)
                assert rel[slot][0]=='R_X86_64_RELATIVE'
                dest = int(rel[slot][1],16)
                name = names[dest]
                kind = 'got'
                if verbose:
                    print(hex(slot),rel[slot])
            calls.append((kind,name))
            if verbose:
                print(hex(i.address),i.bytes.hex(),hex(dest),kind,name)
        return collections.Counter(calls)

    graph = edges(True)
    for i in md.disasm(bytes(body),start):
        if i.mnemonic != 'call':
            continue
        k = i.address-start+i.size-1
        body[k] ^= 1
        try:
            assert edges(False)==graph
        except (AssertionError,KeyError,StopIteration):
            print('rejected call displacement',hex(start+k))
        else:
            raise ValueError(hex(i.address))
        body[k] ^= 1
    return graph


roles = {0x23874c0:'tree',0x231e050:'reserve',0x141e264:'error',
         0x6355830:'malloc',0x635de30:'sdallocx'}
symbols = [r.split() for r in output('nm','-S',probe).splitlines() if len(r.split())==4]
names = {}
for pattern,role in [('7history9tree_next','tree'),('_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle','reserve'),
                     ('12handle_error','error'),('_rjem_malloc','malloc'),('_rjem_sdallocx','sdallocx'),
                     ('7history12collect_keys','collector')]:
    row, = [r for r in symbols if (r[3]==pattern if pattern.startswith('_rjem') else pattern in r[3])]
    print(role,*row)
    if role=='collector':
        start,size = (int(x,16) for x in row[:2])
    else:
        names[int(row[0],16)] = role
expected = inspect(node,target,0x2376960,834,roles)
actual = inspect(probe,probe.read_bytes(),start,size,names)
assert expected==actual and expected.total()==8
print('same role and addressing-mode counts',dict(expected),'extent mismatch',size,834)
assert size != 834

# Verify the count floor and its two bypasses on this pinned implementation.
for a,b,raw in [(0x2376a0f,0x2376a26,'48c7030000000048c743080800000048c7431000000000'),
                (0x2376a2b,0x2376a33,'41bd04000000eb27'),
                (0x2376a37,0x2376a5a,'4839c8480f42c848ffc148c7c0ffffffff480f45c14883f80541bd040000004c0f43e8')]:
    assert target[a-4096:b-4096].hex()==raw
    api['span'](target,a,b)
