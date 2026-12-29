"""Static ELF facts and synthetic differential rows. Only the new Rust runs."""
import hashlib
import itertools
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

sys.path.insert(0, 'tools')
import snapshot_selection_static as native

HERE = Path(__file__).resolve().parent
LIB = Path('src/node115-snapshot-selectors/lib.rs')
sha = lambda data: hashlib.sha256(data).hexdigest()


def decode(data, spans):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = {}
    for start, end in spans:
        raw = native.read(data, start, end-start)[1]
        for ins in decoder.disasm(raw, start):
            code[ins.address] = ins
        assert ins.address + ins.size == end
    return code


def binding(ins):
    if ins.mnemonic == 'call' and ins.operands[0].type == capstone.CS_OP_IMM:
        return ins.operands[0].imm
    mem = ins.operands[-1].mem
    assert mem.base == capstone.x86.X86_REG_RIP
    return ins.address + ins.size + mem.disp


def trace(code):
    return ''.join(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}\n'
                   for a, i in sorted(code.items()))


def compare(folder, rows):
    inputs, expected = zip(*rows)
    raw = ''.join(' '.join(map(str, r))+'\n' for r in inputs).encode()
    answer = ''.join(line+'\n' for line in expected).encode()
    print('rows', len(rows), 'input', sha(raw), 'expected', sha(answer))
    print('rustc', subprocess.check_output(['rustc', '-V'], text=True).strip(),
          'capstone', capstone.__version__)
    with tempfile.TemporaryDirectory() as tmp:
        lib = Path(tmp)/'libnode115_snapshot_selectors.rlib'
        exe = Path(tmp)/'driver'
        for opt in (0, 3):
            flags = ['rustc', '--edition=2021', '-Dwarnings', '-C', f'opt-level={opt}']
            subprocess.run(flags+['--crate-name=node115_snapshot_selectors', '--crate-type=rlib',
                                  LIB, '-o', lib], check=True)
            digest = sha(lib.read_bytes())
            subprocess.run(flags+['--crate-name=node115_snapshot_selectors', '--crate-type=rlib',
                                  LIB, '-o', lib], check=True)
            assert digest == sha(lib.read_bytes())
            subprocess.run(flags+[folder/'driver.rs', '--extern',
                                  f'node115_snapshot_selectors={lib}', '-o', exe], check=True)
            actual = subprocess.check_output([exe], input=raw)
            assert actual == answer
            print('opt', opt, 'repeat rlib equal', digest, 'stdout', sha(actual))
    for n in (0, len(rows)//3, len(rows)-1):
        print(inputs[n], '=>', expected[n])


def cases(code, report):
    for w, size, count, flag, mode in itertools.product(
            native.WRAPPERS, [0, 1, 64, 1<<63, (1<<63)+1, native.U64],
            [0, 1, 100, 101, 102, 1<<63, native.U64], [0, 1, 2, 128, 255],
            [0, 1, 2, 1<<32, native.U64]):
        row = (native.WRAPPERS.index(w), size, 0xabc0+flag, count, flag^255, flag^17,
               flag, mode, 0x52+flag)
        norm = int(bool(mode & 0xffffffff))
        if size == int(report['wrapper_special_word'], 16):
            offset = code[w+0xa7].operands[1].mem.disp
            yield row, f'Special {norm} special {offset} {binding(code[w+0xcd])}'
            continue
        a = binding(code[w+(0x7f if flag else 0x140)])
        cb = binding(code[w+(0x5c if flag else 0x11d)])
        ctx = f'Some({row[-1]})' if norm else 'None'
        head = f'Worker{native.MAINS.index(a)} {norm} {list(row[1:4])} {list(row[4:6])} {cb} {ctx}'
        p = report['parameters'][hex(a)]
        route = native.local_route(p, size, count)
        if route == 'all-collection-route':
            tail = f"all {p['all_buffer_offset']}"
        elif route == 'explicit-selection-route':
            tail = f'parse {binding(code[a+0x4b2])}'
        else:
            assert binding(code[a+0x5e8]) == 0x64df4a0
            assert binding(code[a+0x60e]) == 0x2308120
            assert report['selected_exit_helper_route'] == 'return-without-internal-call'
            args = f'Some({[row[2], size, 0]})' if size else 'None'
            tail = f"limit {args} {[p['raw_exit_tag'], size]} KnownSelectedReturn"
        yield row, head+' '+tail


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    report = native.analyze(data)
    print(native.SHA, 'authenticated FDEs', len(report['owners']))
    spans = [(w, w+0x145) for w in native.WRAPPERS]
    spans += [(a+l, a+h) for a in native.MAINS for l, h in
              [(0, 0x44), (0x474, 0x4b7), (0x5da, 0x618)]]
    code = decode(data, spans)
    assert trace(code) == (HERE/'instructions.txt').read_text(encoding="utf-8")
    rows = list(cases(code, report))
    for site in [native.WRAPPERS[0]+0x5f, native.MAINS[2]+0x4b3,
                 native.WRAPPERS[1]+0xce, native.MAINS[1]+0x5f3]:
        changed = bytearray(data)
        changed[native.read(data, site, 1)[0]] ^= 1
        mutant = decode(changed, spans)
        assert trace(mutant) != trace(code)
        if site == native.MAINS[1]+0x5f3:
            assert native.parameters(changed, native.MAINS[1])['raw_exit_tag'] != 344
        else:
            assert list(cases(mutant, report)) != rows
        print('detected', hex(site))
    compare(HERE, rows)


if __name__ == '__main__':
    main()
