"""RE-008 #3926. Compare the enclosing RPC future at both suspension points."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
prod = runpy.run_path('research/work-items/RE-008-i3926-rpc-producer-5b311b0/census.py')
req = prod['request']
g, uw, base, require, compare, digest = (prod[k] for k in ('g','uw','base','require','compare','digest'))
BOX, RPC, F, P, R = (prod[k] for k in ('BOX','RPC','F','P','R'))
BUILD = 0x5a59800
WINDOW_PREFIX = 'node115-re008-rpc-race-'
g['EDGES'][BUILD] = [F, RPC, F, F, F, F, F, BOX, F, F, F, R, P]
g['ROLES'][BOX] = 'drop_in_place$LT$core..pin..Pin$LT$alloc..boxed..Box$LT$main..rpc..'


def caller(node, im):
    prod['parent']['q']['callers'](node, im)
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    ins = {i.address: i for i in dis.disasm(im.body(0x5a79730), 0x5a79730)}
    for va, op in [
        (0x5a79774, 'lea r15, [rbx + 0x90]'),
        (0x5a797d1, 'lea r15, [rbx + 0x90]'),
        (0x5a797ca, 'movzx eax, byte ptr [rbx + 0x122]'),
        (0x5a79934, 'mov byte ptr [rbx + 0x120], 1'),
        (0x5a79b12, 'movzx eax, byte ptr [rbx + 0x180]'),
        (0x5a79d0f, 'movzx eax, byte ptr [rbx + 0x178]'),
        (0x5a79f80, 'mov qword ptr [rbx + 0x170], r12'),
        (0x5a79fc9, 'mov al, 3'),
        (0x5a7a157, 'mov byte ptr [rbx + 0x120], 0'),
        (0x5a7a267, 'mov byte ptr [rbx + 0x121], 1'),
        (0x5a7a27e, 'mov byte ptr [rbx + 0x121], 0'),
        (0x5a7a2fd, 'lea r14, [rbx + 0x140]'),
        (0x5a7a30c, 'mov rsi, r14'),
        (0x5a7a312, 'call 0x5862980'),
        (0x5a7a31f, 'cmp eax, 0x2f'),
        (0x5a7a324, 'mov al, 4'),
        (0x5a7a32b, 'mov byte ptr [rcx], al'),
        (0x5a7a671, 'mov rdi, r15'),
        (0x5a7a674, 'call 0x5a59800'),
        (0x5a7b10d, 'mov rdi, r15'),
        (0x5a7b110, 'call 0x5a59800'),
    ]:
        i = ins[va]
        require(i.mnemonic+' '+i.op_str == op, op)
        print(hex(va), i.bytes.hex(), op)


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    caller(node, im)
    base['check_resume'](node, R)
    for slot in (prod['MALLOC'], prod['OOM'], prod['ERROR'], F, P, req['A'], req['B']):
        require(node.slots[slot] == hex(g['SLOTS'][slot]), 'slot')
        print('RELATIVE', hex(slot), node.slots[slot])
    with Path('artifacts/node/115/hl-node').open('rb') as fp:
        elf = ELFFile(fp)
        dyn = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] in (prod['COPY'], req['CLOSE'])}
        for off, label in [(prod['COPY'], 'memcpy'), (req['CLOSE'], 'close')]:
            r = dyn[off]
            require(r['r_info_type'] == 6 and r['r_addend'] == 0 and
                    elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == label, label)
            print('GLOB_DAT', hex(off), label)

    probe = path/'probe'
    funcs = req['functions'](probe, 1)
    sym, = [k for k in funcs if 'drop_in_place$LT$main..race..' in k]
    linked = uw.Image((probe/'main').read_bytes())
    bindings = {}
    body, record = g['measure'](node, im, funcs, linked, bindings, BUILD, sym)
    addr = linked.symbols[sym]
    actual = linked.body(addr, len(body))
    fields = record['relocations']
    require(compare(actual, im.body(BUILD), fields)['relocation_qualified'], 'linked')
    deps = prod['functions'](probe)
    for field, dest in zip(fields, record['destinations'], strict=True):
        if dest in (RPC, BOX):
            name = bindings[dest]
            require(base['destination'](actual, addr, field['offset']) == linked.symbols[name], name)
            require(name in deps and '.llvm.' in name, 'cross-unit edge')
    # Both producer and race must enter the very same promoted symbols.
    obj, sec, _ = deps[prod['producer'](deps)]
    for (_, idx, _), dest in zip((v for _, v in sorted(obj.relocations(sec).items())),
                                 g['EDGES'][prod['BUILD']], strict=True):
        if dest in (RPC, BOX):
            require(g['symbol'](obj, idx) == bindings[dest], 'producer linkage')
    inner = tuple(req[k] for k in ('CALL', 'CONNECT', 'WRITE', 'READ', 'CLIENT', 'STREAM'))
    prod['trace'](node, im, probe, (prod['BUILD'], prod['QUEUE'], BOX, RPC) + inner)

    for label, offsets in [('move', [174, 268, 311, 465, 476, 526]),
                           ('wider', [294, 295, 296, 300, 505, 506, 507, 511])]:
        obj, sec, size = req['functions'](path/label, 1)[sym]
        require(size == len(body) and sorted(obj.relocations(sec)) == [f['offset'] for f in fields], label)
        bad = compare(obj.section(sec), im.body(BUILD), fields)
        require(not bad['relocation_qualified'] and bad['non_relocation_difference_offsets'] == offsets, label)
        print(label, size, digest(obj.section(sec)), bad)
    return body, dict(target_sha256=base['SHA'], records=[record])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == BUILD and row['end'] == BUILD+566 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='Consensus RPC lookup and selection future cancellation (0x5a59800)', start=BUILD, end=BUILD+566,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                  source=dict(path=body, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
