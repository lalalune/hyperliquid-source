"""Rebuild check for OrderAction::clone, Linux node #115, RE-005 #3912."""
import argparse
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-i3912-settlement-iterator'))
from census import R, frame, operands
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows

ORDER, WITNESS = 0x51f7d30, 0x5b4aa60
ERROR = '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error'
BINDINGS = {
    ERROR: (0x64df498, 0x141e264),
    '_rjem_malloc': (0x64df480, 0x6355830),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    'memcpy': (0x64df508, 'memcpy'),
    '_Unwind_Resume': (0x63f0a50, '_Unwind_Resume'),
}


def node():
    image = R.Image(R.NODE.read_bytes())
    require(image.ends[ORDER] == ORDER+519 and image.ends[WITNESS] == WITNESS+555, 'FDE bounds')
    require(image.ends[0x51f5970] == 0x51f6cbe, 'caller FDE')
    # Action::clone subtracts 0x86 and dispatches using signed table offsets.
    require(image.at(0x51f5980, 6) == bytes.fromhex('482d86000000'), 'base')
    table = image.operand(0x51f5992, 3)
    require(table == 0x91dd90 and image.at(0x51f5999, 9) == bytes.fromhex('48630c884801c1ffe1'), 'switch')
    arm = table + struct.unpack('<i', image.at(table+14*4, 4))[0]
    require(arm == 0x51f5e48 and image.at(arm, 8) == bytes.fromhex('4883c6084889e7e8')
            and image.operand(arm, 8) == ORDER
            and image.at(0x51f5e89, 7) == bytes.fromhex('48c70394000000'), 'Order arm')
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        dyn = elf.get_section_by_name('.dynsym')
        for name, (addr, value) in BINDINGS.items():
            plt = name == '_Unwind_Resume'
            if plt:
                require(image.at(addr, 2) == b'\xff\x25', 'PLT jump')
                addr = image.operand(addr, 2)
            sec = elf.get_section_by_name('.rela.plt' if plt else '.rela.dyn')
            (info, addend), = [(k, v) for a, k, v in R.rows(sec.data()) if a == addr]
            if isinstance(value, int):
                require(info == 8 and addend == value, 'relative slot')
            else:
                require(info & 0xffffffff == (7 if plt else 6) and addend == 0
                        and dyn.get_symbol(info >> 32).name == value, 'import')
    return image


def extract(directory):
    (obj, name, code, fields), = [(obj, name, b, refs) for obj in sorted(directory.glob('*.o'))
                               for name, b, refs in R.read_object(obj)[0]
                               if 'action..OrderAction$u20$as$u20$core..clone..Clone$GT$5clone' in name]
    with obj.open('rb') as f:
        raw = [(m, ('symbol', sym.name)) for m, sym in operands(ELFFile(f), name)]
    require(raw == fields and len(fields) == 8, 'whole symbol and relocations')
    return obj, name, code, fields


def check(image, addr, code, fields):
    masks = [m for m, _ in fields]
    target = image.body(addr)
    result = compare(code, target, masks)
    require(result['relocation_qualified'], 'fixed bytes')
    edges = []
    for m, (kind, name) in fields:
        off = m['offset']
        dest, value = BINDINGS[name]
        plt = name == '_Unwind_Resume'
        op = b'\xe8' if plt else b'\xff\x15'
        require(kind == 'symbol' and m == dict(offset=off, width=4, kind=4 if plt else 9, addend=-4)
                and code[off-len(op):off] == op and code[off:off+4] == bytes(4)
                and image.operand(addr, off) == dest, 'call operand')
        edges.append(dict(offset=off, symbol=name, destination=dest, binding=value))
    require({e['symbol'] for e in edges} == set(BINDINGS), 'helper set')
    return dict(start=addr, end=image.ends[addr], source_body_sha256=digest(code),
                target_body_sha256=digest(target), comparison=result, relocations=masks, edges=edges)


def measure(image, directory):
    _, _, derived, refs = extract(directory/'derived')
    witness = check(image, WITNESS, derived, refs)
    _, _, direct, _ = extract(directory/'direct')
    require(len(direct) == 526 and direct.count(bytes.fromhex('4983c438')) == 2, 'builder control')
    obj, name, code, fields = extract(directory/'explicit')
    row = check(image, ORDER, code, fields)
    row["source_offset"] = 0
    require([e['symbol'] for e in row['edges']] == [e['symbol'] for e in witness['edges']], 'sibling calls')
    doc = dict(target_sha256=R.SHA, call=0x51f5e4f, records=[row], derived=witness,
               direct=dict(size=len(direct), sha256=digest(direct)))
    return doc, code, obj, name


def main():
    p = argparse.ArgumentParser()
    p.add_argument('build', type=Path, nargs=2)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = p.parse_args()
    first, second = args.build
    require(__debug__ and first.resolve() != second.resolve(), 'two builds with assertions')
    image = node()
    print('Linux x86-64 node #115', R.SHA)
    doc, blob, obj, name = measure(image, first)
    require(measure(image, second)[:2] == (doc, blob), 'repeat')
    row, = doc['records']
    c = row['comparison']
    print('Derived 555 matches sibling 0x5b4aa60. Boxed orders with direct builder clone 526.')
    print('0x51f5e4f -> 0x51f7d30..0x51f7f37', c['raw_equal_bytes'], 'raw',
          c['equal_non_relocation_bytes'], 'fixed')
    for edge in row['edges']:
        print(edge['offset'], edge['symbol'], hex(edge['destination']))

    def accepted(data):
        return len(data) == len(blob) and compare(blob, data, row['relocations'])['relocation_qualified'] and all(
            ORDER+e['offset']+4+struct.unpack_from('<i', data, e['offset'])[0] == e['destination']
            for e in row['edges'])

    b = image.body(ORDER)
    require(accepted(b) and not accepted(b[:-1]) and not accepted(b+b'\0'), 'length control')
    for i in range(len(b)):
        altered = bytearray(b)
        altered[i] ^= 1
        require(not accepted(altered), 'corruption')
    print('Rejected truncation, extension and all 519 XOR-1 changes.')
    frame.unwind(image, obj, name, ORDER)
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    for path, data in [(body, blob), (proof, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.record:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(path.name, digest(data))
    if args.record:
        return
    pins = {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in (body, proof)}
    evidence = str(proof.relative_to(ROOT))
    w = dict(id='node115-aw-order-clone-51f7d30', component='action-wire', target='node115',
             start=ORDER, end=row['end'], label='OrderAction::clone from tag 0x94 at 0x51f5970',
             target_body_sha256=row['target_body_sha256'], source_kind='independent Rust reconstruction',
             boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA', evidence=evidence,
             source=dict(path=str(body.relative_to(ROOT)), encoding='binary', offset=0,
                         body_sha256=row['source_body_sha256']),
             relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    registry = load()
    hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < row['end']
            and r['end'] > ORDER]
    require(hits == [w] or (args.register and not hits), 'occupied')
    if args.register:
        upsert_windows([w], shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
