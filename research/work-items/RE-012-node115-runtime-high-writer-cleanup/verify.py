"""Static Linux #115 writer cleanup comparison. Never load either ELF as code."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, summarize
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
CALLEES = {'Branch': 0x5b1e430, 'Entry': 0x5b1f0d0,
           '_rjem_sdallocx': 0x635de30, 'panic_in_cleanup': 0x1680cab}
FREE, PANIC, RESUME = '_rjem_sdallocx', 'panic_in_cleanup', '_Unwind_Resume'
# Offsets identify displacement fields. Check them against linker's .rela.text.
SITES = {
    'Branch': {30: FREE, 51: FREE, 97: 'Branch', 129: FREE, 164: FREE,
               209: 'Branch', 240: RESUME, 258: FREE, 279: FREE, 287: RESUME, 293: PANIC},
    'Entry': {15: 'Branch', 21: 'Branch', 47: FREE, 56: 'Branch'},
}
LENGTH = {'Branch': 297, 'Entry': 60}
CALLERS = {0x56214f0: 0x563df60, 0x5a3b560: 0x5a55220}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(code, va, offset):
    return va + offset + 4 + struct.unpack_from('<i', code, offset)[0]


class Image:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.frames = {}
        for f in eh_frame_records(data)[1]:
            self.frames.setdefault(f['start'], []).append(f)
        self.got = {}
        dyn = self.elf.get_section_by_name('.rela.dyn')
        for addr, kind, value in struct.iter_unpack('<QQq', dyn.data()):
            if kind == 8:  # R_X86_64_RELATIVE, symbol index zero
                self.got[addr] = value
        plt = self.elf.get_section_by_name('.rela.plt')
        syms = self.elf.get_section(plt['sh_link'])
        self.imports = {r['r_offset']: syms.get_symbol(r['r_info_sym']).name
                        for r in plt.iter_relocations() if r['r_info_type'] == 7}

    def read(self, section, va, size):
        s = self.elf.get_section_by_name(section)
        delta = va - s['sh_addr']
        require(0 <= delta <= s['sh_size'] - size, section)
        start = s['sh_offset'] + delta
        return self.data[start:start + size]

    def frame(self, va, size):
        f, = self.frames[va]
        require(f['end'] == va + size, 'FDE extent')
        header = self.read('.eh_frame', f['fde'], 17)
        length = 4 + int.from_bytes(header[:4], 'little')
        raw = self.read('.eh_frame', f['fde'], length)
        # Exclude CIE, start and LSDA pointers. Compare full CFI instruction streams.
        cfi = raw[17 + header[16]:]
        lsda = b''
        if f['lsda'] is not None:
            prefix = self.read('.gcc_except_table', f['lsda'], 3)
            require(prefix[:2] == b'\xff\x9b' and prefix[2] < 128, 'LSDA type table')
            lsda = self.read('.gcc_except_table', f['lsda'], 3 + prefix[2])
        return dict(f, cfi=cfi.hex(), lsda_bytes=lsda.hex())

    def operand(self, code, va, offset, role, addresses):
        address = dest(code, va, offset)
        if role in (FREE, PANIC):
            require(code[offset-2:offset] in (b'\xff\x15', b'\xff\x25'), 'GOT instruction')
            self.read('.got', address, 8)
            require(self.got.get(address) == addresses[role], 'GOT destination')
        elif role == RESUME:
            require(code[offset-1] == 0xe8, 'PLT call')
            stub = self.read('.plt', address, 6)
            require(stub[:2] == b'\xff\x25' and
                    self.imports.get(dest(stub, address, 2)) == RESUME, 'PLT destination')
        else:
            require(code[offset-1] in (0xe8, 0xe9) or
                    code[offset-2:offset] in (b'\x0f\x80', b'\x0f\x83'), 'direct branch')
            require(address == addresses[role], 'direct destination')
        return address


def callers(target):
    rows = []
    for va, pending in CALLERS.items():
        frame = target.frame(va, 313)
        body = target.read('.text', va, 313)
        cleanup = target.read('.text', pending, 254)
        for code, start, off, expected in (
                (body, va, 0x5a, CALLEES['Branch']), (body, va, 0xff, CALLEES['Entry']),
                (body, va, 0xd6, pending), (cleanup, pending, 0x4a, CALLEES['Branch']),
                (cleanup, pending, 0xcf, CALLEES['Entry'])):
            require(code[off] == 0xe8 and dest(code, start, off+1) == expected, 'caller')
        rows.append(dict(caller=frame, pending=target.frame(pending, 254),
                         pending_sha256=sha(cleanup)))
    return rows


def symbols(image):
    table = image.elf.get_section_by_name('.symtab')
    syms = list(table.iter_symbols())
    result = {}
    for typ in (*SITES, 'Pending'):
        sym, = (s for s in syms if 'drop_in_place$LT$writer_cleanup..'+typ+'$GT$' in s.name)
        result[typ] = sym
    for role in (FREE, PANIC):
        sym, = (s for s in syms if s.name == FREE and role == FREE or
                role == PANIC and s.name.endswith('4core9panicking16panic_in_cleanup'))
        result[role] = sym
    return table, result


def compare_body(name, src, tgt, linked, node, source_va, addresses, fields):
    size = LENGTH[name]
    require(len(src) == len(tgt) == size, 'extent')
    require(list(fields) == list(SITES[name]), 'relocation coverage')
    rows = []
    for off, role in SITES[name].items():
        kind, addend, symbol = fields[off]
        require(kind == (9 if role in (FREE, PANIC) else 4) and addend == -4, 'kind/addend')
        src_to = linked.operand(src, source_va, off, role, addresses)
        tgt_to = node.operand(tgt, CALLEES[name], off, role, CALLEES)
        rows.append(dict(offset=off, kind=kind, addend=addend, width=4, symbol=symbol,
                         role=role, source_operand=src_to, target_operand=tgt_to,
                         source_destination=addresses.get(role, src_to),
                         target_destination=CALLEES.get(role, tgt_to)))
    result = compare(src, tgt, rows)
    require(result['relocation_qualified'], 'non-relocation diff')
    return rows, result


def collect(data, target, controls=False):
    image = Image(data)
    table, syms = symbols(image)
    addresses = {role: s['st_value'] for role, s in syms.items()}
    relocations = list(image.elf.get_section_by_name('.rela.text').iter_relocations())
    blob = bytearray()
    records = []
    for name, size in LENGTH.items():
        va, start = addresses[name], CALLEES[name]
        require(syms[name]['st_size'] == size, 'symbol size')
        sf, tf = image.frame(va, size), target.frame(start, size)
        for key in ('cfi', 'lsda_bytes'):
            require(sf[key] == tf[key], key)
        src = image.read('.text', va, size)
        tgt = target.read('.text', start, size)
        fields = {}
        for r in relocations:
            off = r['r_offset'] - va
            if 0 <= off < size:
                role = SITES[name][off]
                symbol = table.get_symbol(r['r_info_sym'])
                require(symbol.name == (RESUME if role == RESUME else syms[role].name),
                        'relocation symbol')
                require(off not in fields, 'duplicate relocation')
                fields[off] = (r['r_info_type'], r['r_addend'], symbol.name)

        def check(a, b, rel):
            return compare_body(name, a, b, image, target, va, addresses, rel)

        rows, result = check(src, tgt, fields)
        if controls:
            for i in range(size):
                for left in (True, False):
                    changed = bytearray(src if left else tgt)
                    changed[i] ^= 1
                    try:
                        check(changed if left else src, tgt if left else changed, fields)
                    except ValueError:
                        continue
                    raise AssertionError((name, i, left))
            for off, (kind, addend, symbol) in fields.items():
                try:
                    check(src, tgt, {**fields, off: (4 if kind == 9 else 9, addend, symbol)})
                except ValueError:
                    continue
                raise AssertionError(('kind', off))
        records.append(dict(name=name, start=start, end=start+size, source_offset=len(blob),
                            source_body_sha256=sha(src), target_body_sha256=sha(tgt),
                            source_frame=sf, target_frame=tf, relocations=rows, **result))
        blob.extend(src)
    partial = syms['Pending']
    body = image.read('.text', partial['st_value'], partial['st_size'])
    return bytes(blob), dict(work_item=HERE.name, component='node-runtime', issue=3927,
                             target_sha256=SHA, callers=callers(target),
                             unregistered_pending=dict(size=len(body), hex=body.hex()),
                             summary=summarize(records), records=records)


def build(directory):
    env = dict(os.environ, CARGO_HOME=str(directory/'home'), CARGO_TARGET_DIR=str(directory))
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--', '-Clink-arg=-Wl,--emit-relocs']
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, cwd=HERE/'model', env=env, check=True)
    return (directory/'release/writer-cleanup').read_bytes()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print(HERE.name, SHA, flush=True)
    target = TARGET.read_bytes()
    require(sha(target) == SHA, 'node identity')
    node = Image(target)
    work = ROOT/'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        first = collect(build(Path(tmp)/'one'), node, True)
        second = collect(build(Path(tmp)/'two'), node)
    require(first == second, 'two-build mismatch')
    blob, record = first
    for path, data in [(HERE/'bodies.bin', blob),
                       (HERE/'records.json', (json.dumps(record, indent=2)+'\n').encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print('Two independent builds agree. Unmodified linked bodies SHA-256', sha(blob))
    print(record['summary'])
    print('Rejected 714 single-byte mutations and 15 kind substitutions')


if __name__ == '__main__':
    main()
