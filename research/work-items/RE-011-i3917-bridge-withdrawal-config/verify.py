"""Diagnose the unedited finished-withdrawal writer. Both candidates must still be rejected."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / 'RE-002-node115-state-sequence-writers'
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import unwind_compare_115 as unwind

VA = 0x413b390
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def extract(folder):
    for path in sorted(folder.glob('trading_state_encoders_one-*.trading*.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if (sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']
                        or not all(t in sym.name for t in ('collect_seq', '4Iter', '9UserNonce', '4Time'))):
                    continue
                obj = unwind.Object(path.read_bytes())
                code, fields = obj.body(sym['st_shndx'], sym['st_value'], sym['st_size'])
                yield dict(symbol=sym.name, code=code.hex(), fields=list(map(list, fields)))


def show(label, code):
    print(label, len(code), sha(code))
    for insn in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, 0):
        if 198 <= insn.address < 265:
            print(f'+{insn.address:03d} {insn.mnemonic} {insn.op_str}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('objects', type=Path, nargs='*')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = unwind.load_target()
    need(sha(target.data) == SHA, 'capture')
    old, = [r for r in json.loads((ORIGINAL / 'census.json').read_text())['records'] if r['start'] == VA]
    size = target.frame(VA)['range']
    code = target.body(VA, size)
    need(size == 1445 and sha(code) == old['target_body_sha256'], 'target extent or body')
    unlinked = bytearray(code)
    for rel in old['relocations']:
        off = rel['offset']
        need(rel['width'] == 4 and rel['kind'] in (2, 4, 9), 'prior field')
        unlinked[off:off+4] = bytes(4)
    need(sha(unlinked) == old['source_body_sha256'], 'prior unlinked digest')
    print('#115', SHA, hex(VA), 'FDE', size, 'prior fields', len(old['relocations']))
    show('target', code)
    for cost, expected, suffix in ((70, 1455, 139), (95, 1429, 1187)):
        saved = HERE / f'cost-{cost}.json'
        if args.write:
            need(len(args.objects) == 2, 'two object directories required')
            found, = extract(args.objects[int(cost == 95)])
            saved.write_text(json.dumps(found, indent=2) + '\n')
        record = json.loads(saved.read_text())
        body = bytes.fromhex(record['code'])
        need(len(body) == expected and len(body) != size, 'unexpected result')
        need(next(i for i, (x, y) in enumerate(zip(reversed(unlinked), reversed(body))) if x != y)
             == suffix, 'common suffix changed')
        show(f'cost-{cost}', body)
        print('rejected by extent, identical unlinked suffix', suffix)
    for path in args.objects:
        row, = extract(path)
        body = bytes.fromhex(row['code'])
        cost = {1455: 70, 1429: 95}[len(body)]
        saved = json.loads((HERE / f'cost-{cost}.json').read_text())
        need(row['code'] == saved['code'] and row['fields'] == saved['fields'], 'object drift')
        print(path.parent.name, 'confirmed', len(body), sha(body))


if __name__ == '__main__':
    main()
