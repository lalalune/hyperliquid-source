"""MIT. Compare acyclic paths statically. No emulation or target execution."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
node = 'artifacts/node/115/hl-node'
blob = Path(node).read_bytes()
digest = sha256(blob).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-002 #11388', digest)
base = 0x232bd60
with open(node, 'rb') as f:
    text = ELFFile(f).get_section_by_name('.text')
    bias = text['sh_addr'] - text['sh_offset']
with open('work/index/node-115-fde.tsv') as f:
    next(f)
    bounds = {int(a,16): int(b,16) for a,b,*_ in map(str.split,f)}
assert bounds[base] == base + 295 and bounds[0x2cd7ac0] == 0x2cd7ba5
assert bounds[0x2e37230] == 0x2e37358
site = 0x2e37294
assert blob[site-bias] == 0xe8
assert site+5+struct.unpack_from('<i',blob,site-bias+1)[0] == base
target = blob[base-bias:bounds[base]-bias]
names = ['u64', 'handle_error', '_rjem_calloc', '_rjem_sdallocx', 'memcpy']
slots = [0x2cd7ac0, 0x64df498, 0x64df598, 0x64df4a0, 0x64df508]
with subprocess.Popen(['readelf','-rW',node],stdout=subprocess.PIPE,text=True) as proc:
    got = {}
    for line in proc.stdout:
        if line.startswith('00000000064df'):
            parts = line.split()
            got[int(parts[0],16)] = parts[2:]
assert proc.returncode == 0
for slot,addr in zip(slots[1:4], [0x141e264,0x6355900,0x635de30]):
    assert got[slot] == ['R_X86_64_RELATIVE',format(addr,'x')]
assert got[slots[4]][0] == 'R_X86_64_GLOB_DAT' and got[slots[4]][2].startswith('memcpy@')

def extract():
    for obj in sorted(Path(sys.argv[1]).glob('app-*.app.*rcgu.o')):
        with obj.open('rb') as f:
            elf = ELFFile(f)
            for sec in elf.iter_sections():
                if not sec.name.startswith('.text.') or 'decode_vec_with' not in sec.name:
                    continue
                rel = elf.get_section_by_name('.rela'+sec.name)
                syms = elf.get_section(rel['sh_link'])
                calls = {}
                for j,r in enumerate(sorted(rel.iter_relocations(), key=lambda r:r['r_offset'])):
                    sym = syms.get_symbol(r['r_info_sym']).name
                    assert names[j] in sym and (j or 'bincode_fork..Decode' in sym)
                    assert r['r_addend'] == -4 and r['r_info_type'] == (4 if j == 0 else 9)
                    calls[r['r_offset']] = names[j]
                yield sec.data(),calls

(source, reloc), = extract()
assert len(source) == 293 and len(reloc) == 5
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
def paths(data, original, verbose=False):
    ins = {i.address:i for i in md.disasm(data,0)}
    assert sum(i.size for i in ins.values()) == len(data)
    calls = {}
    for pc,i in ins.items():
        if i.mnemonic != 'call':
            continue
        direct = i.operands[0].type == cs.x86.X86_OP_IMM
        off = pc + (i.imm_offset if direct else i.disp_offset)
        assert direct == (pc == 25)
        if original:
            dest = base + (i.operands[0].imm if direct else pc+i.size+i.disp)
            assert dest in slots
            calls[pc] = names[slots.index(dest)]
        else:
            assert data[off:off+4] == bytes(4)
            calls[pc] = reloc[off]
    assert list(calls.values()) == names
    if verbose:
        print('target' if original else 'rust', len(data),sha256(data).hexdigest(),
              len(ins),'instructions',[(hex(k),v) for k,v in calls.items()])
    seen = set()
    def walk(pc, trace, route):
        assert pc not in route and pc in ins
        route = route+[pc]
        seen.add(pc)
        i = ins[pc]
        end = pc+i.size
        if original and pc == 0xea:
            # Only incoming path: test r14,r14; jns; je; mov r12d,1.
            assert route[-5:] == [0x8f,0x92,0xa3,0xe4,0xea]
            assert [(ins[k].mnemonic,ins[k].op_str) for k in route[-5:-1]] == [
                ('test','r14, r14'),('jns','0xa3'),('je','0xe4'),('mov','r12d, 1')]
            assert [(ins[k].mnemonic,ins[k].op_str) for k in (0xea,0xed,0xf0)] == [
                ('mov','rax, r14'),('sub','rax, rbp'),('ja','0xcd')]
            assert ins[0xed].size == 3 and ins[0xf0].size == 2
            # 0 > unsigned remaining is false. RAX and status flags are dead
            # through this fixed argument setup and clobbered by memcpy.
            assert [ins[k].op_str for k in (0xf2,0xf6,0xf9,0xfc)] == [
                'r13, qword ptr [r15 + 0x10]','rdi, r12','rsi, r13','rdx, r14']
            assert all(ins[k].mnemonic == 'mov' for k in (0xf2,0xf6,0xf9,0xfc))
            assert calls[0xff] == 'memcpy'
            seen.update([0xed,0xf0])
            return walk(0xf2,trace,route)
        if i.mnemonic == 'jmp':
            return walk(i.operands[0].imm,trace,route)
        if i.mnemonic.startswith('j'):
            return (walk(i.operands[0].imm,trace+[i.mnemonic+' taken'],route)
                    + walk(end,trace+[i.mnemonic+' fall'],route))
        if pc in calls:
            trace = trace+['call '+calls[pc]]
            if calls[pc] == 'handle_error':
                return [trace]
        else:
            trace = trace+[i.bytes.hex()]
        if i.mnemonic == 'ret':
            return [trace]
        return walk(end,trace,route)
    result = walk(0,[],[])
    assert seen == set(ins)
    return result

expected = paths(target,True,True)
actual = paths(source,False,True)
assert expected == actual
print(len(actual),'paths identical after CFG normalization',sha256(repr(actual).encode()).hexdigest())
for label,offset in [('guard accepts short slice',0x78), ('wrong tag',0x7c),
                     ('zero length recheck reversed',0xf0), ('wrong allocator slot',0xb5)]:
    corrupt = bytearray(target)
    corrupt[offset] ^= 1
    try:
        bad = paths(bytes(corrupt),True)
    except AssertionError:
        bad = None
    assert bad != actual
    print('rejected',hex(base+offset),label)
