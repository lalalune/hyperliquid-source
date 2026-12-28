"""MIT. Static constructor instructions and initialized-field contract checks."""
import json
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import io

# Original register dataflow: r10=tag, rdi=front cursor, rax=root/front end,
# rsi=height/back start, r14=back tag/end, r11=remaining count.
TARGET = {
 0x42053a4:('mov','rax, qword ptr [rsi]'),
 0x42053aa:('neg','r10'), 0x42053b5:('jno','0x42053dc'),
 0x42053b7:('mov','rax, qword ptr [rsi + 8]'),
 0x42053c4:('setne','r10b'), 0x42053c8:('je','0x42053ce'),
 0x42053ca:('mov','r11, qword ptr [rsi + 0x18]'),
 0x42053ce:('mov','rsi, qword ptr [rsi + 0x10]'),
 0x42053d5:('xor','edi, edi'),
 0x42053dc:('mov','r14, qword ptr [rsi + 0x18]'),
 0x42053e3:('je','0x420540f'),
 0x42053e5:('mov','r15, qword ptr [rsi + 0x10]'),
 0x42053ec:('cmp','r15, rax'), 0x42053ef:('cmovae','r10, rax'),
 0x42053f3:('sub','r15, r10'), 0x42053f9:('sub','r10, r15'),
 0x42053ff:('sub','r11, r10'), 0x4205402:('ja','0x4205417'),
 0x4205404:('add','r14, r15'), 0x4205407:('xor','r11d, r11d'),
 0x420540a:('mov','rax, r14'),
 0x420540f:('xor','r15d, r15d'), 0x4205412:('xor','eax, eax'),
 0x4205414:('xor','r11d, r11d'),
 0x4205417:('mov','rsi, qword ptr [rsi + 8]'),
 0x420541b:('lea','rdi, [r15 + r15*8]'),
 0x420541f:('lea','rdi, [rsi + rdi*8]'),
 0x4205423:('lea','rax, [rax + rax*8]'),
 0x4205427:('lea','rax, [rsi + rax*8]'),
 0x420542b:('lea','r10, [r11 + r11*8]'),
 0x420542f:('lea','r14, [rsi + r10*8]'),
 0x4205433:('mov','r10d, 2'),
 0x4205443:('mov','qword ptr [rsp + 0x70], r10'),
 0x4205448:('mov','qword ptr [rsp + 0x78], rdi'),
 0x420544d:('mov','qword ptr [rsp + 0x80], rax'),
 0x4205455:('mov','qword ptr [rsp + 0x88], rsi'),
 0x420545d:('mov','qword ptr [rsp + 0x90], r14'),
 0x4205465:('mov','qword ptr [rsp + 0x98], 0'),
 0x4205471:('mov','qword ptr [rsp + 0xa0], rax'),
 0x4205479:('mov','qword ptr [rsp + 0xa8], rsi'),
 0x4205481:('mov','qword ptr [rsp + 0xb0], r11'),
 0x42054fa:('lea','rdi, [rsp + 0x70]'),
}
SOURCE = {
 9:('neg','rdx'),12:('jno','0x54'),30:('setne','dil'),36:('mov','r8, qword ptr [rsi + 0x18]'),
 40:('mov','qword ptr [rax], rdi'),43:('mov','qword ptr [rax + 8], 0'),
 51:('mov','qword ptr [rax + 0x10], rcx'),55:('mov','qword ptr [rax + 0x18], rdx'),
 59:('mov','qword ptr [rax + 0x20], rdi'),63:('mov','qword ptr [rax + 0x28], 0'),
 71:('mov','qword ptr [rax + 0x30], rcx'),75:('mov','qword ptr [rax + 0x38], rdx'),
 79:('mov','qword ptr [rax + 0x40], r8'),
 0x66:('cmovae','rdi, rcx'),0x79:('ja','0x8b'),
 0x8f:('lea','rdx, [rdx + rdx*8]'),0x93:('lea','rdx, [rsi + rdx*8]'),
 0x97:('lea','rcx, [rcx + rcx*8]'),0x9b:('lea','rcx, [rsi + rcx*8]'),
 0x9f:('lea','rdi, [rdi + rdi*8]'),0xa3:('lea','rdi, [rsi + rdi*8]'),
 0xa7:('mov','qword ptr [rax + 8], rdx'),0xab:('mov','qword ptr [rax + 0x10], rcx'),
 0xaf:('mov','qword ptr [rax + 0x18], rsi'),0xb3:('mov','qword ptr [rax + 0x20], rdi'),
 0xb7:('mov','qword ptr [rax], 2'),
}
def check(api, target):
    def facts(body, base, expected):
        actual={i.address:(i.mnemonic,i.op_str) for i in api.rows(body,base)}
        for address,value in expected.items(): api.require(actual.get(address)==value,f'constructor fact {address:x}')
    native=target.raw(0x4205370,0x4205dde-0x4205370)
    facts(native,0x4205370,TARGET)
    bodies=[]
    for build in ['a','b']:
        e=ELFFile(io.BytesIO((api.WORK/build/'construction.o').read_bytes()))
        sym=e.get_section_by_name('.symtab').get_symbol_by_name('construct_positions')[0]
        section=e.get_section(sym['st_shndx']);body=section.data()
        api.require(sym['st_value']==0 and sym['st_size']==len(body)==191,'complete 191-byte constructor STT_FUNC')
        for s in e.iter_sections():
            if isinstance(s,RelocationSection) and s['sh_info']==sym['st_shndx']: api.require(s.num_relocations()==0,'constructor has no relocations')
        api.require(all(i.mnemonic not in ['call'] for i in api.rows(body,0)),'constructor has no calls')
        facts(body,0,SOURCE); bodies.append(body)
    api.require(bodies[0]==bodies[1],'two constructor bodies identical')
    controls=[]
    for label,addr,replacement in [
        ('compact tag one instead of two',0x4205435,b'\x01'),
        ('tree count from height slot',0x42053cd,b'\x10'),
        ('back-root store redirected',0x4205475,b'\xa8'),
    ]:
        mutated=bytearray(native);mutated[addr-0x4205370:addr-0x4205370+len(replacement)]=replacement
        controls.append(api.reject(label,lambda: facts(mutated,0x4205370,TARGET)))
    result={'source_sha256':api.sha((api.HERE/'construction.rs').read_bytes()),'source_length':191,'source_body_sha256':api.sha(bodies[0]),'native_inlined_region':['0x42053a4','0x4205489'],'native_fde':['0x4205370','0x4205dde'],'comparison':'initialized-field dataflow contract, not a whole-function byte match','source_relocations':[],'source_calls':[],'native_checked_facts':len(TARGET),'source_checked_facts':len(SOURCE),'controls':controls,'initialized_words':{'compact':[0,1,2,3,4],'tree_root_present':list(range(9)),'tree_root_absent':[0,1,2,4,5,6,8]},'compact_tail':'native writes words 5..8, but tag 2 iterator never reads them; Rust leaves this inactive payload unspecified','empty_tree_height':'words 3 and 7 contain absent Option payload, ignored; never read in owned controls'}
    out=json.dumps(result,indent=2)+'\n'
    observations='target inline construction (inside settlement FDE)\n'+'\n'.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in api.rows(native,0x4205370) if 0x42053a4<=i.address<0x4205489)+'\ncompiler complete constructor\n'+'\n'.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in api.rows(bodies[0],0))+'\n'
    for filename,data in [('construction.json',out),('construction.tsv',observations)]:
        (api.WORK/filename).write_text(data, encoding="utf-8")
        api.require((api.HERE/filename).read_text(encoding="utf-8")==data,'retained '+filename)
    print(f'PASS: constructor 191 bytes, {len(TARGET)} target / {len(SOURCE)} compiler facts, three constructor controls; only active initialized fields compared')
