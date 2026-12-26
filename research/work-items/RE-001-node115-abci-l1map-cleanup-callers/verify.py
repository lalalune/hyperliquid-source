"""Validate the #115 live-ABCI to L1Map cleanup call chain statically."""
import csv
import hashlib
import struct
import sys
from pathlib import Path
import capstone

sys.path.insert(0, str(Path('tools').resolve()))
from elf_index import sections

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE_SHA = 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
ANCHORS = {
    0x2d242e3: ('31d2', 'xor'),
    0x2d242e5: ('41837d0002', 'cmp'),
    0x2d242ea: ('0f94c2', 'sete'),
    0x2d242ed: ('488dbc24a0010000', 'lea'),
    0x2d242f5: ('488bb424f0010000', 'mov'),
    0x2d242fd: ('e8fe955cff', 'call'),
    0x22ee0bd: ('6681bc24b0000000a201', 'cmp'),
    0x22ee0c7: ('741b', 'je'),
    0x22ee0e4: ('488d7c2410', 'lea'),
    0x22ee0e9: ('e8923e0100', 'call'),
    0x22ee0ee: ('40b501', 'mov'),
    0x22ee0f9: ('4084ed', 'test'),
    0x22ee0fc: ('741f', 'je'),
    0x22ee0fe: ('488b842428010000', 'mov'),
    0x22ee106: ('4839842450010000', 'cmp'),
    0x22ee10e: ('740d', 'je'),
    0x22ee110: ('488dbc2450010000', 'lea'),
    0x22ee118: ('e8f35b0100', 'call'),
    0x22ee11d: ('488b842428010000', 'mov'),
    0x22ee125: ('48390424', 'cmp'),
    0x22ee129: ('0f95c0', 'setne'),
    0x22ee12c: ('8444240c', 'test'),
    0x22ee130: ('740d', 'je'),
    0x22ee132: ('488dbc2430010000', 'lea'),
    0x22ee13a: ('e8413e0100', 'call'),
    0x22ee142: ('e809291004', 'call'),
}
EDGES = {0x2d242fd: 0x22ed900, 0x22ee0c7: 0x22ee0e4,
         0x22ee0e9: 0x2301f80, 0x22ee0fc: 0x22ee11d,
         0x22ee10e: 0x22ee11d, 0x22ee118: 0x2303d10,
         0x22ee130: 0x22ee13f, 0x22ee13a: 0x2301f80,
         0x22ee142: 0x63f0a50}


def require(value, message):
    if not value:
        raise ValueError(message)


def verify(elf, fde):
    require(hashlib.sha256(elf).hexdigest() == SHA, 'target SHA mismatch')
    require(hashlib.sha256(fde).hexdigest() == FDE_SHA, 'FDE index SHA mismatch')
    rows = list(csv.DictReader(fde.decode().splitlines(), delimiter='\t'))
    spans = {(int(r['start_va'],16), int(r['end_va'],16)) for r in rows if r['section'] == '.text'}
    for pair in [(0x2d23610,0x2d2561c), (0x22ed900,0x22ee14d),
                 (0x2301f80,0x2301fab), (0x2303d10,0x2303d37)]:
        require(pair in spans, f'missing FDE extent {pair}')
    text, = [s for s in sections(elf) if s['name'] == '.text']
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    found = {}
    for lo,hi in [(0x2d23610,0x2d2561c),(0x22ed900,0x22ee14d)]:
        off = text['offset']+lo-text['address']
        raw = elf[off:off+hi-lo]
        decoded = list(md.disasm(raw,lo))
        require(sum(i.size for i in decoded)==len(raw), f'incomplete FDE decode at {lo:#x}')
        found.update({i.address:i for i in decoded if i.address in ANCHORS})
    for va,(raw,mnemonic) in ANCHORS.items():
        i=found.get(va)
        require(i is not None and i.bytes.hex()==raw and i.mnemonic==mnemonic, f'anchor mismatch {va:#x}')
    for va,target in EDGES.items():
        op=found[va].operands
        require(len(op)==1 and op[0].type==capstone.CS_OP_IMM and op[0].imm==target,
                f'edge mismatch {va:#x}')
    # Re-decode changed bytes and make sure each selected displacement control fails.
    for va,target in EDGES.items():
        ins=found[va]; changed=bytearray(ins.bytes); changed[-1]^=1
        bad=list(md.disasm(changed,va))
        require(len(bad)!=1 or not bad[0].operands or bad[0].operands[0].type!=capstone.CS_OP_IMM
                or bad[0].operands[0].imm!=target, f'edge corruption survived {va:#x}')
    for va in sorted(ANCHORS):
        ins=found[va]
        print(f'{va:#x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}')
    print(f'PASS {len(ANCHORS)} decoded anchors; {len(EDGES)} direct branch destinations and displacement controls')
    print('PASS pinned #115 ELF and four unwind extents; no captured code executed')


EXPECTED_OFFLINE_LOG_EXACT = ['0x22ee0bd 6681bc24b0000000a201 cmp word ptr [rsp + 0xb0], 0x1a2', '0x22ee0c7 741b je 0x22ee0e4', '0x22ee0e4 488d7c2410 lea rdi, [rsp + 0x10]', '0x22ee0e9 e8923e0100 call 0x2301f80', '0x22ee0ee 40b501 mov bpl, 1', '0x22ee0f9 4084ed test bpl, bpl', '0x22ee0fc 741f je 0x22ee11d', '0x22ee0fe 488b842428010000 mov rax, qword ptr [rsp + 0x128]', '0x22ee106 4839842450010000 cmp qword ptr [rsp + 0x150], rax', '0x22ee10e 740d je 0x22ee11d', '0x22ee110 488dbc2450010000 lea rdi, [rsp + 0x150]', '0x22ee118 e8f35b0100 call 0x2303d10', '0x22ee11d 488b842428010000 mov rax, qword ptr [rsp + 0x128]', '0x22ee125 48390424 cmp qword ptr [rsp], rax', '0x22ee129 0f95c0 setne al', '0x22ee12c 8444240c test byte ptr [rsp + 0xc], al', '0x22ee130 740d je 0x22ee13f', '0x22ee132 488dbc2430010000 lea rdi, [rsp + 0x130]', '0x22ee13a e8413e0100 call 0x2301f80', '0x22ee142 e809291004 call 0x63f0a50', '0x2d242e3 31d2 xor edx, edx', '0x2d242e5 41837d0002 cmp dword ptr [r13], 2', '0x2d242ea 0f94c2 sete dl', '0x2d242ed 488dbc24a0010000 lea rdi, [rsp + 0x1a0]', '0x2d242f5 488bb424f0010000 mov rsi, qword ptr [rsp + 0x1f0]', '0x2d242fd e8fe955cff call 0x22ed900', 'PASS 26 decoded anchors; 9 direct branch destinations and displacement controls', 'PASS pinned #115 ELF and four unwind extents; no captured code executed']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


if __name__=='__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    verify(Path('artifacts/node/115/hl-node').read_bytes(),Path('work/index/node-115-fde.tsv').read_bytes())
