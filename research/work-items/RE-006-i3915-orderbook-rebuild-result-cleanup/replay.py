#!/usr/bin/env python3
"""Static #115 checks and fresh offline Rust tests. Run from repository root."""
import hashlib, io, json, os, pathlib, struct, subprocess
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM, CS_OP_MEM
from capstone.x86 import X86_REG_RIP

ROOT = pathlib.Path(__file__).resolve().parents[3]
os.chdir(ROOT)
PACKET = pathlib.Path(__file__).resolve().parent
WORK = ROOT / 'work/round8-22/result-cleanup'
WORK.mkdir(parents=True, exist_ok=True)
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = pathlib.Path('artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
elf = ELFFile(io.BytesIO(data))
def read(va, n):
    for s in elf.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va and va+n <= s['p_vaddr']+s['p_filesz']:
            off = s['p_offset'] + va-s['p_vaddr']
            return data[off:off+n]
    raise AssertionError(hex(va))
start, end = 0x5a4a6f0, 0x5a4aa3a
fdes = {f['initial_location']: f['address_range'] for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
assert fdes[start] == end-start
md = Cs(CS_ARCH_X86,CS_MODE_64); md.detail = True
ins = list(md.disasm(read(start,end-start),start))
assert sum(i.size for i in ins)==end-start
addresses = {i.address for i in ins}
for i in ins:
    if i.group(CS_GRP_JUMP) and i.operands[0].type==CS_OP_IMM:
        a=i.operands[0].imm
        assert a in addresses or a in (0x5a4b8f0,0x5a543f0)
raw = '\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
assert raw == (PACKET/'body.txt').read_text(encoding="utf-8")
tables=[]
for va,count,bias in [(0x938fb4,156,61),(0x939224,26,240),(0x93928c,36,0),(0x93931c,7,0)]:
    blob=read(va,count*4)
    targets=[va+n for n in struct.unpack('<'+'i'*count,blob)]
    assert all(t in addresses for t in targets)
    tables.append({'va':hex(va),'bias':bias,'bytes':blob.hex(),'targets':[hex(t) for t in targets]})
relocs={r['r_offset']: dict(r.entry) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
assert relocs[0x64df4a0]['r_info_type']==8
assert relocs[0x64df4a0]['r_addend']==0x635de30
# Authenticate the earlier reducer edge and enclosing actual FDE, without executing it.
assert fdes[0x5a124d0]==0x679
call=next(md.disasm(read(0x5a12944,5),0x5a12944))
assert call.mnemonic=='call' and call.operands[0].imm==start
calls=[]
for i in ins:
    if i.mnemonic in ('call','jmp'):
        op=i.operands[0]
        if op.type==CS_OP_IMM and op.imm in addresses: continue
        rec={'va':hex(i.address),'bytes':i.bytes.hex(),'instruction':f'{i.mnemonic} {i.op_str}'}
        if op.type==CS_OP_MEM and op.mem.base==X86_REG_RIP:
            slot=i.address+i.size+op.mem.disp
            rec['slot']=hex(slot); rec['relocation']=relocs[slot]
        calls.append(rec)
observed={'target_sha256':SHA,'fde':[hex(start),hex(end)],'body_sha256':hashlib.sha256(read(start,end-start)).hexdigest(), 'instructions':len(ins),'tables':tables,'calls_and_indirect_branches':calls,'caller':{'va':hex(call.address),'bytes':call.bytes.hex(),'owner':['0x5a124d0','0x5a12b49']}}
assert observed==json.loads((PACKET/'static.json').read_text(encoding="utf-8"))
# Mutation checks run past file authentication and perturb the actual decoded
# contract: opcode, signed bound, scalar width, nested target and table entries.
byaddr={i.address:i for i in ins}
controls=[]
for va,off in [(0x5a4a7bc,1),(0x5a4a940,0),(0x5a4a765,2),(0x5a4a824,1),(0x5a4a77f,3),(0x5a4a9d2,3)]:
    bad=bytearray(byaddr[va].bytes);bad[off]^=1
    decoded=list(md.disasm(bytes(bad),va))
    assert not decoded or (decoded[0].mnemonic,decoded[0].op_str)!=(byaddr[va].mnemonic,byaddr[va].op_str)
    controls.append(hex(va))
# Use independently extracted native jump destinations as the Rust route oracle.
# Outside tables, immediate comparisons above route 352/367/381/392.
routes=[]
for tag in range(65536):
    dest=0x5a4a8aa
    if 61<=tag<=216: dest=int(tables[0]['targets'][tag-61],16)
    elif 240<=tag<=265: dest=int(tables[1]['targets'][tag-240],16)
    elif tag==352: dest=0x5a4a88c
    elif tag in (367,381):dest=0x5a4a7c9
    elif tag==392:dest=0x5a4a7b5
    if dest != 0x5a4a8aa: routes.append(f'{tag} {dest:x}')
assert (PACKET/'routes.txt').read_text(encoding="utf-8") == '\n'.join(routes)+'\n'
env=dict(os.environ, CARGO_BUILD_JOBS='2', CARGO_TARGET_DIR=str(WORK/'target'))
cmd=['cargo','+1.95.0','test','--offline','--locked','-j2','--manifest-path','src/node115-orderbook/Cargo.toml','--test','twap_result_cleanup']
for flags in ([],['--release']):subprocess.run(cmd+flags,check=True,env=env)
subprocess.run(cmd[:-2]+['--test','twap_result_reducer','--test','twap_take'],check=True,env=env)
controlled=subprocess.run(['python3',str(PACKET/'controls.py')],check=True,capture_output=True,text=True)
assert json.loads(controlled.stdout)==json.loads((PACKET/'controls.json').read_text(encoding="utf-8"))
subprocess.run(['rustfmt','+1.95.0','--edition','2024','--check','src/node115-orderbook/src/twap_result_cleanup.rs','src/node115-orderbook/tests/twap_result_cleanup.rs'],check=True)
subprocess.run(['git','diff','--check'],check=True)
print(json.dumps({'fde_bytes':end-start,'instructions':len(ins),'tables':4,'dispatch_cases':65536,'static_operand_controls':controls,'target_execution':False},sort_keys=True))
