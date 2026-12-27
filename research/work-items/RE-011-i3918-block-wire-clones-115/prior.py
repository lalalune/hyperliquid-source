"""Audit the three already registered Reth115 writer and reader bodies. MIT."""
from pathlib import Path
import hashlib, json
import capstone
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ITEMS = Path('research/work-items')
SOURCES = [
    (0x4212780, 0x4212b48, 'RE-011-evm-pretty-4212780', 'records', 0, 0),
    (0x4212b50, 0x4212c4d, 'RE-011-node115-evm-block-wrapper', 'windows', 1, 0),
    (0x4212c50, 0x4212d5a, 'RE-011-node115-evm-seq-visitors', 'windows', 19, 7460),
]
def check_body(a, b, body, fields):
    assert len(a) == len(b)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    operands = {}
    for ins in md.disasm(a, body):
        for op in ins.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86_const.X86_REG_RIP:
                kind = 2 if ins.mnemonic == 'lea' else 9
                assert ins.disp_size == 4 and ins.disp_offset + 4 == ins.size
                operands[ins.address + ins.disp_offset - body] = kind, ins.address + ins.size + op.mem.disp
            elif ins.mnemonic in ('call','jmp') and op.type == capstone.CS_OP_IMM:
                if body <= op.imm < body+len(a):
                    continue
                assert ins.imm_size == 4 and ins.imm_offset + 4 == ins.size
                operands[ins.address + ins.imm_offset - body] = 4, op.imm
    assert ins.address + ins.size == body + len(a)
    assert len(operands) == len(fields)
    used = set()
    for r in fields:
        i, k = r['offset'], r.get('kind', r.get('type'))
        assert operands[i][0] == k and r.get('width',4) == 4 and r['addend'] == -4
        assert b[i:i+4] == bytes(4)
        used.update(range(i,i+4))
    assert len(used) == len(fields)*4
    diff = [i for i,(x,y) in enumerate(zip(a,b)) if x != y]
    assert set(diff) <= used
    return operands, diff

def prior():
    result = []
    with open('artifacts/node/115/hl-node', 'rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == SHA
        image = ELFFile(f)
        text = image.get_section_by_name('.text')
        for start, end, packet, key, idx, pos in SOURCES:
            d = ITEMS / packet
            row = json.loads((d/'census.json').read_text())[key][idx]
            f.seek(start - text['sh_addr'] + text['sh_offset'])
            target = f.read(end-start)
            candidate = (d / 'bodies.bin').read_bytes()[pos:pos+end-start]
            fields = row['relocations']
            ops, diff = check_body(target, candidate, start, fields)
            for mutation in (candidate[:-1], bytes([candidate[0]^1]) + candidate[1:]):
                try:
                    check_body(target, mutation, start, fields)
                except AssertionError:
                    continue
                raise ValueError('accepted corrupt prior body')
            result.append(dict(start=start, end=end, packet=packet, nrel=len(fields),
                               target_sha=hashlib.sha256(target).hexdigest(),
                               source_sha=hashlib.sha256(candidate).hexdigest(),
                               raw_equal=len(target)-len(diff), unmasked=len(target)-4*len(fields),
                               differences=diff, destinations=ops))
    return result

if __name__ == '__main__':
    for row in prior():
        print(hex(row['start']), row['raw_equal'], row['unmasked'], row['nrel'],
              ' '.join(hex(d) for k,d in row['destinations'].values()))
