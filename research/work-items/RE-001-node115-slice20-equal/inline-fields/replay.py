"""Static #115 table walk and differential test of independently compiled Rust."""
from pathlib import Path
import hashlib
import struct
import subprocess
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
SRC = Path('src/node115-slice20-equal/inline_fields.rs')
NODE = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OUTER, INNER = 0x922128, 0x9222ec
PASS, FAIL = 0x53786c0, 0x5379d60
BLOCKS = [
    (0x5378767, 0x53787be), (0x537903d, 0x5379071),
    (0x53790cf, 0x53790f2), (0x5379241, 0x5379264),
    (0x5379691, 0x53796b3), (0x5378ea5, 0x5378ed5),
    (0x53793de, 0x5379416), (0x5378f68, 0x5378f85),
    (0x537917c, 0x5379190), (0x537932d, 0x537933a),
    (0x5378f1a, 0x5378f37), (0x5379704, 0x5379745),
    (0x5379d53, 0x5379d60),
]
FIXED = {PASS, 0x53787aa, 0x53790de, 0x53790cf, 0x5379241,
         0x5379691, 0x5378ea5, 0x53793de}
CONDITIONAL = {0x5378f68, 0x5378f1a, 0x5379704}


def require(ok):
    if not ok:
        raise ValueError('target mismatch')


def extract(data):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    log, code = [], {}
    for start, end in BLOCKS:
        pc = start
        for ins in md.disasm(data[start-4096:end-4096], start):
            require(pc == ins.address)
            code[pc] = ins
            log.append(f'{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}'.rstrip())
            pc += ins.size
        require(pc == end)
    routes = {}
    for table, count, base in [(OUTER, 113, 20), (INNER, 18, 2)]:
        for slot, delta in enumerate(struct.unpack_from(f'<{count}i', data, table)):
            va = table + 4*slot
            dest = table + delta
            log.append(f'{va:x} {data[va:va+4].hex()} -> {dest:x}')
            routes[base+slot] = dest
    require(routes.pop(97) == 0x537903d)
    return '\n'.join(log)+'\n', code, routes


def fields(code, pc):
    # Follow the equality edges. Collect the bytes read on each side.
    sides = {'r13': set(), 'rsp': set()}
    seen = set()
    while pc != PASS:
        require(pc not in seen)
        seen.add(pc)
        ins = code[pc]
        pc += ins.size
        for op in ins.operands:
            if op.type == cs.CS_OP_MEM:
                reg = ins.reg_name(op.mem.base)
                off = op.mem.disp - (8 if reg == 'r13' else 16)
                require(0 <= off <= 21-op.size and not op.mem.index)
                sides[reg].update(range(off, off+op.size))
        if ins.mnemonic in ('je', 'jmp'):
            pc = ins.operands[0].imm
        elif ins.mnemonic == 'jne':
            require(ins.operands[0].imm == FAIL)
    require(sides['r13'] == sides['rsp'])
    return sorted(sides['r13'])


def compare(code, routes):
    rows = [(tag, fields(code, dest)) for tag, dest in sorted(routes.items())
            if dest in FIXED]
    cond = sorted(tag for tag, dest in routes.items() if dest in CONDITIONAL)
    print('conditional tags', cond, flush=True)
    require(cond == [61, 124, 126, 127, 130])
    for dest in sorted(FIXED):
        print(hex(dest), fields(code, dest), 'tags',
              sorted(t for t, d in routes.items() if d == dest), flush=True)
    with tempfile.TemporaryDirectory(dir='work') as temp:
        path = Path(temp)
        tests = ','.join(f'({tag}, &{indices})' for tag, indices in rows)
        harness = path/'oracle.rs'
        harness.write_text(f'#[path="{SRC.resolve()}"] mod inline_fields;\n'
                           f'const CASES: &[(u64,&[usize])] = &[{tests}];\n' + """
fn main() {
    for tag in 0..=134 {
        if !CASES.iter().any(|&(t, _)| t == tag) && !matches!(tag, 61|124|126|127|130) {
            assert_eq!(inline_fields::compare(tag, &[0; 21], &[0; 21]), None);
        }
    }
    for &(tag, touched) in CASES {
        let a = [0xa5; 21];
        assert_eq!(inline_fields::compare(tag, &a, &a), Some(true));
        for index in 0..21 {
            for bit in 0..8 {
                let mut b = a;
                b[index] ^= 1 << bit;
                assert_eq!(inline_fields::compare(tag, &a, &b),
                           Some(!touched.contains(&index)), "{tag} {index} {bit}");
            }
        }
    }
}
""")
        exe = path/'oracle'
        subprocess.run(['rustc', '--edition=2024', '-O', harness, '-o', exe], check=True)
        subprocess.run([exe], check=True)
    print('fixed tags', len(rows), 'Rust field comparisons PASS', len(rows)*169, flush=True)


def main():
    data = bytearray(Path(NODE).read_bytes())
    require(hashlib.sha256(data).hexdigest() == SHA)
    raw, code, routes = extract(data)
    if sys.argv[1:] == ['--dump']:
        print(raw, end='', flush=True)
        return
    print('RE-010 #3914 node115', SHA, 'capstone', cs.__version__, flush=True)
    frame = 'pc=0000000005378220..000000000537aa59'
    frames = subprocess.check_output(['readelf', '-wf', NODE], text=True)
    require(frames.count(frame) == 1)
    print(frame, flush=True)
    expected = (HERE/'target.txt').read_text()
    require(raw == expected)
    compare(code, routes)
    for pos in [OUTER+4*77, INNER+4*17, 0x5378eb9-4096,
                0x5379407-4096, 0x5378f2b-4096, 0x5379735-4096]:
        data[pos] ^= 1
        try:
            mutated = extract(data)[0]
        except ValueError:
            mutated = None
        require(mutated != expected)
        print(f'rejected file offset {pos:#x} xor 1', flush=True)
        data[pos] ^= 1


if __name__ == '__main__':
    main()
