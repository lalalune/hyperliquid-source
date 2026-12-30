"""Static dispatch and source-body checks. Run from the repository root."""
from pathlib import Path
import hashlib
import json
import runpy
import sys
import capstone

items = Path('research/work-items')
batch = items / 'RE-007-node115-dex-registry-identity-batch-4'
pin = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def load():
    if not __debug__:
        raise RuntimeError('assertions required')
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest() == pin
    print('RE-010 #3920 node115', pin, 'Capstone', capstone.__version__)
    helper = runpy.run_path(str(items / 'RE-001-node115-registry-row-labels/verify.py'))
    image = helper['Image'](data)
    _, fdes = helper['eh_frame_records'](data, image.sections)
    return image, {f['start']: f['end'] for f in fdes}


def body(image, ends, start, end):
    assert ends[start] == end
    raw = image.get(start, end-start)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    rows = {i.address: i for i in decoder.disasm(raw, start)}
    assert sum(i.size for i in rows.values()) == len(raw)
    print('FDE', hex(start), hex(end), hashlib.sha256(raw).hexdigest())
    for a, i in rows.items():
        print(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return rows


def compare(image, ends, start):
    """Retain unplaced bytes and bind every displacement to a decoded operand."""
    r, = (r for r in json.loads((batch/'records.json').read_text(encoding="utf-8"))['records'] if r['start']==start)
    end = ends[start]
    assert end == r['end']
    rows = body(image, ends, start, end)
    target = image.get(start, end-start)
    pos = r['source_offset']
    source = (batch/'bodies.bin').read_bytes()[pos:pos+len(target)]
    assert hashlib.sha256(source).hexdigest() == r['source_body_sha256']
    assert hashlib.sha256(target).hexdigest() == r['target_body_sha256']
    placed = bytearray(source)
    for rel in r['relocations']:
        offset = rel['offset']
        dest = int(rel['destination'],16)
        i, = (i for a,i in rows.items() if a <= start+offset < a+i.size)
        assert rel['addend']==-4 and i.address+i.size == start+offset+4
        if i.mnemonic=='call':
            assert i.imm_size==4 and i.operands[0].imm == dest and dest in ends
        else:
            assert i.mnemonic=='lea' and i.disp_size==4
            assert i.operands[1].mem.base == capstone.x86.X86_REG_RIP
            assert i.address+i.size+i.disp == dest
            if rel['role']=='switch':
                assert rel['entries']==4
                for n, expected in enumerate([0x2bc0825,0x2bc0859,0x2bc083d,0x2bc084b]):
                    word = image.get(dest+n*4,4)
                    assert dest+int.from_bytes(word,'little',signed=True)==expected in rows
                    print('switch',n,word.hex(),hex(expected))
            else:
                literal = rel['value'].encode()
                assert image.get(dest,len(literal)) == literal
        placed[offset:offset+4] = (dest-start-offset-4).to_bytes(4,'little',signed=True)
        print(hex(offset),hex(dest),rel.get('value',rel['role']))
    assert placed == target
    print('raw equal',sum(a==b for a,b in zip(source,target)), 'of',len(target),
          'placed equal',len(placed),'relocations',len(r['relocations']))
    return rows


def dispatch(rows, image, lines):
    def expect(a, text):
        i = rows[a]
        assert i.mnemonic+' '+i.op_str == text, hex(a)
    for a, text in {
        0x2bc1e51:'mov r14, rsi', 0x2bc1e57:'movabs rbp, 0x8000000000000004',
        0x2bc1e61:'lea r13, [rbp - 4]', 0x2bc1e65:'cmp qword ptr [rsi], r13',
        0x2bc1e68:'jne 0x2bc1eda', 0x2bc1eda:'mov r12, qword ptr [r14 + 0x30]',
        0x2bc1ede:'lea rax, [rbp - 3]', 0x2bc1ee7:'mov rcx, qword ptr [r14 + 0x90]',
        0x2bc1eee:'xor ebp, ebp', 0x2bc1efa:'cmp rcx, rax', 0x2bc1efd:'setne bpl',
        0x2bc1f0b:'cmp r12, 1', 0x2bc1f0f:'sbb ebp, 0',
        0x2bc1f12:'mov rax, qword ptr [r14 + 0x78]', 0x2bc1f1b:'cmp rax, 1',
        0x2bc1f1f:'sbb ebp, -1', 0x2bc1f61:'add ebp, 4',
        0x2bc1f79:'call 0x25e7670', 0x2bc20a0:'call 0x25e7940',
        0x2bc2170:'lea rsi, [r14 + 0xd0]', 0x2bc217f:'call 0x2bc06a0',
        0x2bc218f:'test r12, r12', 0x2bc2192:'je 0x2bc21bd',
        0x2bc21d6:'je 0x2bc2201', 0x2bc2207:'je 0x2bc2232',
    }.items():
        expect(a,text)
    assert image.get(0x45a148,4)==b'Main'
    tag = image.get(0x45a1b0,4)
    assert tag == b'Hip3'
    assert len(set(lines)) == len(lines) == 72
    for line in lines:
        b,s,d,mode,*output = line.split()
        b,s,d = map(int,(b,s,d))
        different = int(s != (1<<63)+4-3)
        # setne, subtract carry, subtract -1 and carry, add four
        count = different - (b<1) - (-1) - (d<1) + 4
        marker = {'Array':0x90,'Map':0x80}[mode]
        header = b'\x81\xa4'+tag+bytes([marker+count])
        assert output == [str(int(b!=0)),str(different),str(int(d!=0)),'123456789',header.hex()]
    print('72 headers and state projections passed')


if __name__ == '__main__':
    image, ends = load()
    rows = compare(image, ends, 0x2bc1e40)
    compare(image, ends, 0x2bc06a0)
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    dispatch(rows,image,lines)
    for a,other in [(0x2bc1e68,0x2bc1eae),(0x2bc1f0f,0x2bc1f1f),
                    (0x2bc2170,0x2bc20e8),(0x2bc217f,0x2bc213b)]:
        try:
            dispatch({**rows,a:rows[other]},image,lines)
        except AssertionError as e:
            assert e.args == (hex(a),)
            print('rejected substituted instruction',hex(a))
        else:
            raise ValueError('accepted corruption')
