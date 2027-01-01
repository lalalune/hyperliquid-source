"""RE-001 #3929. Trace the nested fee decoders, compare full unaligned extents."""
import json
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'research/work-items/RE-001-node115-l1-ownership'))
from inventory import check, own, sha

FEE, TRIAL, USER, OUTER = 0x36a5440, 0x31d8560, 0x30673b0, 0x329f6a0
OT, OU = 0x451b950, 0x451a350
TYPES = {USER: 'UserFeeState', TRIAL: 'FeeTrial', OT: 'FeeTrial', OU: 'UserFeeState'}


def source(folder):
    found = {}
    for path in sorted(Path(folder).glob('alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or '13ReadRefReader' not in s.name:
                    continue
                for a, typ in TYPES.items():
                    pattern = '18deserialize_option' if a in (OT, OU) else '9any_inner'
                    if typ not in s.name or pattern not in s.name:
                        continue
                    sec = elf.get_section(s['st_shndx'])
                    check(s['st_info']['type'] == 'STT_FUNC' and s['st_size'] == sec.data_size
                          and s['st_value'] == 0 and a not in found, s.name)
                    refs = elf.get_section_by_name('.rela'+sec.name)
                    found[a] = dict(symbol=s.name, length=s['st_size'], sha256=sha(sec.data()),
                                    relocation_count=refs.num_relocations())
    check(found.keys() == TYPES.keys(), 'missing compiler symbols')
    return found


def main():
    print(own.SHA)
    built = source(sys.argv[1])
    check(built == source(sys.argv[2]), 'builds differ')
    im = own.Image(own.TARGET.read_bytes())
    ends = dict(own.load_fdes(im.data))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def read(p, n):
        o = im.offset(p)
        return im.data[o:o+n]

    rows = []
    for a, wanted in [(OUTER, [OU, USER]), (OU, [USER]), (USER, [FEE, OT, FEE, OT]),
                      (OT, [TRIAL]), (TRIAL, [0x2f58790, 0x2f58790, 0x2f58790, FEE])]:
        body = read(a, ends[a]-a)
        ins = list(md.disasm_lite(body, a))
        check(sum(n for _, n, _, _ in ins) == len(body), 'incomplete decode')
        decoded = {pc: (name, args) for pc, _, name, args in ins}
        calls, literals, nil, sizes = {}, {}, [], []
        for pc, n, op, args in ins:
            if op == 'call' and args.startswith('0x') and int(args, 16) in TYPES.keys() | {FEE, 0x2f58790}:
                calls[hex(pc)] = args
            if op == 'cmp' and args == 'al, 0xc0':
                nil.append(hex(pc))
            if op == 'mov' and args.startswith('qword ptr [rsp') and args.endswith(', 1'):
                sizes.append(hex(pc))
            m = own.RIP.search(args)
            if op == 'lea' and m:
                p = pc+n+int(m[2], 0)*(1 if m[1] == '+' else -1)
                literals[pc] = p
        check(list(calls.values()) == list(map(hex, wanted)), calls)
        row = dict(start=hex(a), end=hex(ends[a]), bytes=len(body), sha256=sha(body), calls=calls)
        if a in built:
            check(len(body) != built[a]['length'], 'reassess mismatch')
            row.update(candidate=built[a], comparison='extent-mismatch')
        if a in (OT, OU):
            check(len(nil) == 2 and sum(op == 'call' for _, _, op, _ in ins) == 1, 'option')
            row['nil_tests'] = nil
        if a in (USER, TRIAL):
            start, keys, length, fmt = ((0x3068d82, 'strb', 0x3068dac, 0x3068dd9)
                                        if a == USER else (0x31d9861, 'nbe', 0x31d987f, 0x31d989e))
            last = start+9*(len(keys)-1)
            for pc in range(start, last, 9):
                check(decoded[pc+7] == ('jmp', hex(last+7)), 'duplicate join')
            fields = {hex(pc): hex(literals[pc]) for pc in range(start, last+1, 9)}
            check(hex(length) in sizes and read(literals[fmt], 18) == b'\x11duplicate field `', 'diagnostic')
            check(''.join(read(int(p, 16), 1).decode() for p in fields.values()) == keys, 'keys')
            row.update(key_leas=fields, keys=keys, unit_length_pc=hex(length), duplicate_format=hex(literals[fmt]),
                       diagnostic_hex=read(start, fmt+7-start).hex())
        if a == TRIAL:
            p = literals[0x31d941c]
            text = read(im.relative[p], int.from_bytes(read(p+8, 8), 'little'))
            check(text == b'struct FeeTrial with 3 elements', 'FeeTrial record')
            row['expecting'] = [hex(p), text.decode()]
        rows.append(row)
        print(row['start'], len(body), built.get(a, {}).get('length'), calls)
    doc = dict(target_sha256=own.SHA, rows=rows)
    path = HERE/'comparison.json'
    if '--write' in sys.argv:
        path.write_text(json.dumps(doc, indent=2, sort_keys=True)+'\n')
    check(json.loads(path.read_text()) == doc, 'replay')


if __name__ == '__main__':
    main()
