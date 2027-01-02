"""RE-005 #3907. Offline, object-only comparison. Run from repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

P = Path(__file__).resolve().parent
A = 0x59d5ea0
B = 0x59d6516
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
target = Path('artifacts/node/115/hl-node')
assert sha(target.read_bytes()) == SHA
elf = ELFFile(target.open('rb'))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(a, n):
    elf.stream.seek(next(elf.address_offsets(a)))
    b = elf.stream.read(n)
    assert len(b) == n
    return b


def fde(f, a, end):
    # zR and zPLR CIEs in this capture use pcrel sdata4.
    length, cie, delta, size = struct.unpack('<IIiI', read(f, 16))
    c = f + 4 - cie
    assert c in (0xca6ed8, 0x103d604)
    assert f + 8 + delta == a and a + size == end and length >= 12
    return read(a, size)


def code(b, a):
    ins = list(md.disasm(b, a))
    assert ins[-1].address + ins[-1].size == a + len(b)
    return ins


def ref(i):
    if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    if i.disp_size and i.operands[-1].mem.base == X86_REG_RIP:
        return i.address + i.size + i.disp


def edges(ins):
    starts = {i.address for i in ins}
    result = []
    for i in ins:
        if i.group(CS_GRP_JUMP):
            dst = i.operands[0].imm
            assert dst in starts, 'branch into non-instruction'
            result.append((i.mnemonic, i.address - A, dst - A))
    return result


def lsda():
    f = 0x139e17c
    assert read(f + 16, 1) == b'\x04'
    l = f + 17 + struct.unpack('<i', read(f + 17, 4))[0]
    assert l == 0x3e1390
    return parse_table(read(l, 48))


def parse_table(b):
    assert b[:4] == bytes([255, 155, 45, 1])
    p = 5
    def leb():
        nonlocal p
        value = shift = 0
        while True:
            v = b[p]
            p += 1
            value |= (v & 127) << shift
            if v < 128:
                return value
            shift += 7
    rows = []
    while p < 5 + b[4]:
        rows.append(tuple(leb() for _ in range(4)))
    assert p == 5 + b[4]
    return rows


def check_cfg(b):
    ins = code(b, A)
    branches = edges(ins)
    by = {i.address: i for i in ins}
    assert by[0x59d5fa1].mnemonic == 'je' and by[0x59d5fa1].operands[0].imm == 0x59d60e4, 'bad tag one'
    assert by[0x59d5fa9].mnemonic == 'jne' and by[0x59d5fa9].operands[0].imm == 0x59d6127
    rows = lsda()
    # Resolve actual exception entries for each potentially throwing operation.
    landing = {}
    for start, length, pad, action in rows:
        assert start + length <= len(b)
        if pad:
            assert A + pad in by
            for i in ins:
                if start <= i.address-A < start + length and i.mnemonic == 'call':
                    landing[i.address] = A + pad
    assert landing == {0x59d5f3c:0x59d64f4, 0x59d5fb7:0x59d64e1,
                       0x59d60ec:0x59d64e1, 0x59d6275:0x59d64c9,
                       0x59d62be:0x59d64e1, 0x59d64d4:0x59d64db}
    pending = [A]
    seen = set()
    while pending:
        addr = pending.pop()
        if addr in seen:
            continue
        seen.add(addr)
        i = by[addr]
        if addr in landing:
            pending.append(landing[addr])
        if i.group(CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp','ret') and addr not in (0x59d64db,0x59d6511):
            pending.append(addr+i.size)
    assert seen == set(by)
    return ins, branches, rows


def compiler_table(out):
    for path in out.glob('header.header*.o'):
        with path.open('rb') as file:
            table = ELFFile(file).get_section_by_name('.gcc_except_table.decode_header')
            if table:
                return parse_table(table.data())
    raise ValueError('missing exception table')


def extract(out, needle):
    if not needle:
        raise ValueError("extract requires a non-empty needle")
    for path in sorted(out.glob('header.header*.o')):
        with path.open('rb') as file:
            obj = ELFFile(file)
            for sec in obj.iter_sections():
                if not sec.name.startswith('.text.') or needle not in sec.name:
                    continue
                reloc = obj.get_section_by_name('.rela'+sec.name)
                records = []
                if reloc:
                    symbols = obj.get_section(reloc['sh_link'])
                    for r in reloc.iter_relocations():
                        sym = symbols.get_symbol(r['r_info_sym'])
                        name = sym.name or obj.get_section(sym['st_shndx']).name
                        records.append([r['r_offset'],describe_reloc_type(r['r_info_type'],obj),
                                        r['r_addend'],name])
                return sec.data(), records
    raise ValueError(needle)


def compare(out, needle, start, body):
    src, rel = extract(out, needle)
    s, t = code(src,0), code(body,start)
    refs = [i for i in t if ref(i) is not None]
    assert len(refs) == len(rel)
    mask = set()
    for r,i in zip(rel,refs):
        assert r[2] == -4 and r[1] in ('R_X86_64_PLT32','R_X86_64_PC32','R_X86_64_GOTPCREL')
        assert any(x.address+x.size == r[0]+4 and ref(x) is not None for x in s)
        field = i.address + i.size - 4 - start
        r.extend([field,hex(ref(i))])
        if field == r[0]:
            mask.update(range(field,field+4))
    mismatches = [i for i,(x,y) in enumerate(zip(src,body)) if x!=y and i not in mask]
    summary = dict(va=hex(start),target_size=len(body),target_sha256=sha(body),
                   source_size=len(src),source_sha256=sha(src),source_hex=src.hex(),
                   relocations=rel,raw_equal=sum(x==y for x,y in zip(src,body)),
                   same_offset_relocation_bytes=len(mask),other_mismatches=mismatches,
                   unmatched_tail=abs(len(src)-len(body)))
    print(needle,hex(start),'source/target',len(src),len(body),'raw equal',summary['raw_equal'],
          'aligned relocation bytes',len(mask),'other differences',len(mismatches),
          'tail',summary['unmatched_tail'])
    return summary


def main():
    print('python3 research/work-items/' + P.name + '/verify.py')
    print('RE-005 #3907 node115',SHA)
    print(subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip())
    b = fde(0x139e17c,A,B)
    ins,branches,rows = check_cfg(b)
    print('full FDE',hex(A),hex(B),len(b),sha(b),'instructions',len(ins),'branches',len(branches))
    print('LSDA start,length,pad,action',rows)
    bad = bytearray(b)
    bad[0x59d5fa1-A+1] ^= 1  # JE -> JNE, still a valid instruction and destination
    try:
        check_cfg(bytes(bad))
    except AssertionError as e:
        assert str(e) == 'bad tag one'
        print('corrupt tag-one branch rejected:',e)
    else:
        raise AssertionError('accepted corrupt branch')
    for f,a,end,call in [(0x13135ec,0x4fb7760,0x4fb7b56,0x4fb77ff),
                         (0x1313920,0x4fbb010,0x4fbb2f7,0x4fbb0af),
                         (0x13be61c,0x5b56660,0x5b5694c,0x5b566ff)]:
        caller = code(fde(f,a,end),a)
        j = next(k for k,i in enumerate(caller) if i.address == call)
        assert ref(caller[j]) == A and caller[j+1].op_str.startswith('r14, qword ptr [rsp')
        assert any(i.op_str == 'r13, 0x8000000000000000' for i in caller[:j])
        assert caller[j+6].op_str == 'r14, r13' and caller[j+7].mnemonic == 'jne'
        print('caller',hex(a),hex(end),'call',hex(call),'checks high-bit niche')
    refs = [ref(i) for i in ins if ref(i) is not None]
    assert refs == [0x581fec0,0x4e182e0,0x5824340,0x4ece880,0x5821150,0x5968d20,
                    0x5968f10,0x938666,0x451270,0x64df4a0,0x4e05180,0x59532f0,
                    0x59532f0,0x64df4c0,0x64df4a0,0x63f0a50]
    assert read(0x938666,11) == b'BlockParent' and struct.unpack('<QII',read(0x451270,16)) == (0,0,1)
    print('BlockParent [0,1] references',*[hex(x) for x in refs])
    qc = fde(0xfbbc60,0x5968d20,0x5968f0e)
    tc = fde(0x1391950,0x5968f10,0x5969286)
    opt = fde(0xf255bc,0x4e05180,0x4e052e2)
    digest = fde(0xf28de4,0x4e182e0,0x4e18353)
    for a,data,want in [(0x5968d20,qc,[0x5821250]*5+[0x5821430,0x4de6470]),
                        (0x5968f10,tc,[0x5821250,0x5968d20,0x58258f0,0x4dbf950]),
                        (0x4e05180,opt,[0x5968d20]),(0x4e182e0,digest,[0x5821430]),
                        (0x4de6470,fde(0x12fb394,0x4de6470,0x4de6635),[0x5825e60,0x5b2d7c0]),
                        (0x5824340,fde(0x137ee7c,0x5824340,0x582456b),[0x5821250,None])]:
        calls = [ref(i) for i in code(data,a) if i.mnemonic=='call' and not i.op_str.startswith('qword')]
        assert calls[:len(want)] == want, calls
        print(hex(a),'calls prefix',*[hex(x) if x else 'indirect' for x in want])
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run(['bash',P/'build.sh',tmp],check=True)
        out = Path(tmp)
        results = {key:compare(out,key,a,data) for key,a,data in [
            ('decode_header',A,b),('Option',0x4e05180,opt),('6digest17h',0x4e182e0,digest),
            ('Qc$u20$as$u20$bincode_fork..Decode$GT$6decode17h',0x5968d20,qc)]}
        result = results['decode_header']
        assert result['source_size'] == 1644 and result['raw_equal'] == 1522
        assert len(result['other_mismatches']) == 68 and result['other_mismatches'][0] == 702
        for key in ['Option','6digest17h']:
            assert not results[key]['other_mismatches'] and not results[key]['unmatched_tail']
            assert all(r[0] == r[4] for r in results[key]['relocations'])
        # Both compiled option and parent dispatch must select the same QC symbol.
        rel = result['relocations']
        assert rel[5][3] == results['Option']['relocations'][0][3]
        assert rel[11][3] == rel[12][3] and 'drop_in_place' in rel[11][3]
        assert rel[9][3] == rel[14][3] == '_rjem_sdallocx'
        assert rel[15][3] == '_Unwind_Resume'
        name = b'core::option::Option<node::consensus::types::Qc>'
        assert read(0x917451,len(name)) == name
        compiled_rows = compiler_table(out)
        assert len(compiled_rows) == len(rows)
        assert compiled_rows[1] == (148,13,1603,0)
        assert compiled_rows[-1] == (1593,51,0,0)
        assert compiled_rows[0] == rows[0] and compiled_rows[2:-1] == rows[2:-1]
        results['compiler_lsda'] = compiled_rows
        assert all(x[0]==x[4] for x in result['relocations'][:14])
        source = code(bytes.fromhex(result['source_hex']),A)
        # Compare every normal-path instruction through the success exit.
        normal = [i for i in ins if i.address<0x59d64c9]
        other = [i for i in source if i.address<0x59d64c9]
        assert len(normal)==len(other)
        assert edges(normal)==edges(other)
        delta = [(hex(x.address),x.mnemonic+' '+x.op_str,y.mnemonic+' '+y.op_str)
                 for x,y in zip(normal,other) if ref(x) is None and x.bytes!=y.bytes]
        assert len(normal) == 297 and len(delta) == 10
        assert [(i.address, i.mnemonic) for i in normal if ref(i) is not None] == [
            (i.address, i.mnemonic) for i in other if ref(i) is not None]
        print('normal path instructions',len(normal),'same branch graph, non-reference deltas',delta)
        results['branches'] = branches
        results['lsda'] = rows
        print(json.dumps(results,sort_keys=True,indent=1))


if __name__ == '__main__':
    main()
