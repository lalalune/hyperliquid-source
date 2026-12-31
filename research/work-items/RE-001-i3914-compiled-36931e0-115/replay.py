"""RE-001 #3914. Static comparison only, from repository root."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
items = Path('research/work-items')
pair = items / 'RE-004-node115-bole-pair-values'
prior = items / 'RE-001-i3914-115-36931e0/probe.rs'
base = 0x36931e0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source(path, expected):
    data = path.read_bytes()
    require(sha(data) == expected, path)
    return data.decode()


def decode(body):
    ins = {i.address - base: i for i in md.disasm(body, base)}
    require(sum(i.size for i in ins.values()) == len(body), 'partial decode')
    return ins


def target():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
        require(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'node')
        text = ELFFile(f).get_section_by_name('.text')
        f.seek(0xe003d4)
        record = f.read(16)
        length, cie, delta, size = struct.unpack('<IIiI', record)
        require(length >= 12 and 0xe003dc + delta == base and size == 902, 'FDE')
        f.seek(0xe003d8 - cie)
        require(f.read(8)[4:] == bytes(4), 'CIE')
        offset = base - text['sh_addr']
        require(0 <= offset <= text['sh_size'] - size, 'text')
        f.seek(text['sh_offset'] + offset)
        body = f.read(size)
        print('node115', digest, 'FDE', record.hex(), hex(base), size, sha(body), flush=True)
    fields = set()
    for pos, i in decode(body).items():
        if i.mnemonic == 'call' and i.imm_size:
            at = pos + i.imm_offset
            require(i.imm_size == 4, 'call')
            dest = i.operands[0].imm
        elif cs.x86.X86_REG_RIP in i.regs_access()[0]:
            at = pos + i.disp_offset
            require(i.disp_size == 4, 'rip')
            dest = i.address + i.size + i.disp
        else:
            continue
        fields.update(range(at, at + 4))
        print('target', hex(pos), i.mnemonic, hex(at), '->', hex(dest), flush=True)
    require(len(fields) == 36, 'target fields')
    return body, fields


def build(root, src, level, baseline):
    (root / 'probe.rs').write_text(src)
    flags = [] if baseline else ['--edition=2021', '-Ccodegen-units=1']
    subprocess.run(['rustup', 'run', '1.95.0', 'rustc', '--crate-type=lib',
                    '--target=x86_64-unknown-linux-gnu', '--emit=obj',
                    f'-Copt-level={level}', *flags, 'probe.rs'], cwd=root, check=True)
    with (root / 'probe.o').open('rb') as f:
        elf = ELFFile(f)
        sym = elf.get_section_by_name('.symtab')
        join, = sym.get_symbol_by_name('join')
        section = elf.get_section(join['st_shndx'])
        data = section.data()
        require(section.name == '.text.join' and join['st_value'] == 0
                and join['st_size'] == len(data), 'join extent')
        rel = elf.get_section_by_name('.rela.text.join')
        require(rel['sh_info'] == join['st_shndx'], 'rela section')
        records = []
        for r in rel.iter_relocations():
            s = sym.get_symbol(r['r_info_sym'])
            name = s.name or elf.get_section(s['st_shndx']).name
            kind = r['r_info_type']
            require(kind in (2, 4, 9) and r['r_addend'] == -4, 'relocation')
            records.append((r['r_offset'], kind, name))
        return data, records


def compare(label, obj, target_bytes, fields):
    data, records = obj
    print(label, len(data), sha(data), flush=True)
    mask = fields.copy()
    for at, kind, name in records:
        print('rela', hex(at), kind, name, flush=True)
        mask.update(range(at, at + 4))
    common = min(len(data), len(target_bytes))
    equal = {p for p in range(common) if data[p] == target_bytes[p]}
    eligible = set(range(common)) - mask
    ti, oi = decode(target_bytes), decode(data)
    exact = [p for p, i in oi.items() if p in ti and i.bytes == ti[p].bytes
             and mask.isdisjoint(range(p, p + i.size))]
    print('raw', len(equal), '/', common, 'outside', len(equal - mask), '/',
          len(eligible), 'missing', len(target_bytes)-common, 'extra', len(data)-common,
          'exact instructions', len(exact), '/', len(ti), flush=True)
    print('raw differing offsets', ' '.join(format(i, 'x') for i in sorted(set(range(common))-equal)), flush=True)
    return len(equal - mask)


def subtraction(data, offsets):
    ins = decode(data)
    rows = [(ins[p].mnemonic, ins[p].op_str) for p in offsets]
    print('subtraction', rows, flush=True)
    return rows


def main():
    baseline = sys.argv[1] == 'baseline'
    require(sys.argv[1:] in (['baseline'], ['new']), 'baseline or new')
    body, fields = target()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        if baseline:
            src = source(prior,
                         'b2a57583a5e01749b7e55cd4e3fcc99d56f1dbdbe2f0a9e46cd8c9eafce9ef7d')
            for level in (2, 3):
                compare(f'prior-O{level}', build(root, src, level, True), body, fields)
            return
        val = source(pair / 'probe.rs', '5b80f04d0cf6e7d735776627476a5a884b9a78043a2317c01528e43c8120b7d6')
        meta = Path('l1/src/spot_meta.rs')
        (root / meta).parent.mkdir(parents=True)
        (root / meta).write_text(source(pair / meta, '42d567baca83f4fb1e60ab8af904ad4872b342fe6dc16557e1ebc1236c731bcf'))
        (root / 'valuation.rs').write_text(val.replace('#[no_mangle]', '#[inline(never)]'))
        src = (here / 'join.rs').read_text()
        obj = build(root, src, 2, False)
        require(obj == build(root, src, 2, False), 'repeat')
        score = compare('integrated-O2', obj, body, fields)
        order = subtraction(body, (0x2c2, 0x2d3, 0x2e4))
        positions = (0x2ca, 0x2d7, 0x2e4)
        require(subtraction(obj[0], positions) == order, 'B minus A')
        require(score == 596, 'integrated comparison')
        for at, name in [(0x229, '6search'), (0x2aa, '9valuation6values')]:
            require(any(p == at and k == 4 and name in n for p, k, n in obj[1])
                    and obj[0][at-1] == body[at-1] == 0xe8, name)
        for label, old, new in [('reverse', 'signed(b) - signed(a)', 'signed(a) - signed(b)'),
                                ('short', 'MaybeUninit<u64>; 6', 'MaybeUninit<u64>; 5')]:
            require(src.count(old) == 1, label)
            ctrl = build(root, src.replace(old, new), 2, False)
            result = compare(label, ctrl, body, fields)
            require(ctrl[0] != obj[0], label)
            if label == 'reverse':
                require(subtraction(ctrl[0], positions) != order, label)
            if label == 'short':
                require(result < score, label)
        print('repeat and controls passed', flush=True)


if __name__ == '__main__':
    main()
