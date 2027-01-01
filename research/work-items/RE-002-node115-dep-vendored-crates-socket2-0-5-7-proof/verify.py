"""Static Linux AMD64 comparison. Run from repository root, without -O."""
import contextlib
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-002-i3929-hyper-tokio-tracing-log-census'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER = 0x2e6ba40
HELPER = 0x5c68520
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    work = Path('work/sock').resolve()
    work.mkdir(parents=True, exist_ok=True)
    harness = work / 'harness'
    if not harness.exists():
        shutil.copytree(BASE / 'harness', harness)
    original = BASE / 'harness'
    for f in sorted(original.rglob('*')):
        if f.is_file() and f.name != 'Cargo.lock':
            assert f.read_bytes() == (harness / f.relative_to(original)).read_bytes()
    archive = json.loads((HERE.parent / 'RE-002-node115-vendor-inventory/archive-checksums.json').read_text())
    lock = (original / 'Cargo.lock').read_text()
    expected = lock.replace('socket2 0.5.10', 'socket2 0.5.7').replace(
        'version = "0.5.10"', 'version = "0.5.7"').replace(
        'e22376abed350d73dd1cd119b57ffccad95b4e585a7cda43e286245ce23c0678',
        archive['socket2-0.5.7'])
    cargo = ['cargo', '+1.95.0']
    if (harness / 'Cargo.lock').read_text() == lock:
        subprocess.run(cargo + ['update', '--offline', '-p', 'socket2@0.5.10',
                                '--precise', '0.5.7'], cwd=harness, check=True)
    assert (harness / 'Cargo.lock').read_text() == expected
    print('lock', digest(expected.encode()), 'socket2', archive['socket2-0.5.7'])
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    subprocess.run(cargo + ['build', '-j2', '--release', '--offline', '--locked'],
                   cwd=harness, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(work/'build'),
                                                     RUSTFLAGS='-C save-temps'))
    return work / 'build/release/deps'


def object_for(crate, marker):
    matches = []
    for path in sorted(deps.glob('hl_h2_probe-*.' + crate + '-*.rcgu.o.rcgu.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for section in elf.iter_sections():
            if section.name.startswith('.text.') and marker in section.name:
                matches.append((elf, section.name[6:]))
    obj, = matches
    return obj


def read(va, size):
    off, = target.address_offsets(va, size)
    return image[off:off+size]


def integer(data, pos, signed=False):
    return int.from_bytes(data[pos:pos+4], 'little', signed=signed)


def frame(va):
    row = index[va]
    addr = int(row['fde_va'], 0)
    data = read(addr, integer(read(addr, 4), 0)+4)
    cie = addr+4-integer(data, 4)
    assert cie == int(row['cie_va'], 0)
    assert read(cie+4, 4) == bytes(4)
    assert addr+8+integer(data, 8, True) == va
    assert integer(data, 12) == int(row['size'])
    if data[16]:
        assert data[16] == 4 and read(cie+8, 6) == b'\x01zPLR\0'
        assert read(cie+23, 2) == b'\x1b\x1b'
        assert addr+17+integer(data, 17, True) == int(row['lsda_va'], 0)
    else:
        assert not row['lsda_va']
    return data


def symbol(obj, r):
    sym = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    return sym.name or obj.get_section(sym['st_shndx']).name


def cfi(obj, name, va):
    rels = list(obj.get_section_by_name('.rela.eh_frame').iter_relocations())
    pos, = [r['r_offset']-8 for r in rels if symbol(obj, r) == '.text.'+name]
    raw = obj.get_section_by_name('.eh_frame').data()
    src = raw[pos:pos+4+integer(raw, pos)]
    dst = frame(va)
    skip = {4, 8}
    if dst[16]:
        skip.add(17)
    fields = [(r['r_offset']-pos, r['r_info_type'], r['r_addend'])
              for r in rels if pos <= r['r_offset'] < pos+len(src)]
    assert fields == [(i, 2, 0) for i in sorted(skip-{4})]
    assert len(src) == len(dst)
    assert all(x == y or any(i <= j < i+4 for i in skip)
               for j, (x, y) in enumerate(zip(src, dst)))
    print('fde', hex(va), 'source', src.hex(), 'target', dst.hex(), 'relocs', fields)


def unique(haystack, needle):
    pos = haystack.find(needle)
    assert pos >= 0 and haystack.find(needle, pos+1) == -1, 'unique LSDA'
    return pos


def anchors():
    tables = [s for s in hyper.iter_sections() if s.name.startswith('.gcc_except_table.')]
    assert len(tables) == 10
    sec = target.get_section_by_name('.gcc_except_table')
    found = {}
    for group in (tables[:5], tables[6:]):
        blob = b''.join(s.data() for s in group)
        base = sec['sh_addr'] + unique(sec.data(), blob)
        print('unique run', hex(base), len(blob), blob.hex())
        for table in group:
            name = table.name[18:]
            assert not hyper.get_section_by_name('.rela'+table.name)
            va, = [v for v, row in index.items() if row['lsda_va'] == hex(base)]
            assert frame(va)[16] == 4
            print('LSDA', hex(base), table.data_size, hex(va), name.split('17h')[0])
            found['.text.'+name] = va
            base += table.data_size
    assert found['.text.'+caller] == CALLER
    assert unique(sec.data(), tables[-1].data()) + sec['sh_addr'] == 0x28b310
    assert tables[5].data() != read(0x28b288, tables[5].data_size)
    return found, tables[-1].data()


def imports():
    out = {}
    for section, kind in [('.rela.dyn', 6), ('.rela.plt', 7)]:
        rels = target.get_section_by_name(section)
        syms = target.get_section(rels['sh_link'])
        for r in rels.iter_relocations():
            if r['r_info_type'] != kind:
                continue
            name = syms.get_symbol(r['r_info_sym']).name
            if name not in ('setsockopt', '__errno_location', '_Unwind_Resume'):
                continue
            dest = r['r_offset']
            if kind == 7:
                plt = target.get_section_by_name('.plt')
                dest, = [ins.address for ins in md.disasm(plt.data(), plt['sh_addr'])
                         if ins.mnemonic == 'jmp' and ins.bytes[:2] == b'\xff\x25'
                         and ins.address+ins.size+ins.disp == dest]
            key = (4 if kind == 7 else 9, name)
            assert key not in out
            out[key] = dest
            print('import', name, hex(r['r_offset']), hex(dest))
    return out


def location():
    probe = ELFFile(io.BytesIO((deps.parent/'hl_h2_probe').read_bytes()))
    refs = {r['r_offset']: symbol(hyper, r)
            for r in hyper.get_section_by_name('.rela.text.'+caller).iter_relocations()}

    def address(off):
        sym, = probe.get_section_by_name('.symtab').get_symbol_by_name(refs[off])
        return sym['st_value']

    def source(addr, size):
        off, = probe.address_offsets(addr, size)
        return probe.stream.getvalue()[off:off+size]

    loc = address(0xa6c)
    length, line, col = struct.unpack('<QII', source(loc+8, 16))
    path, = [r['r_addend'] for r in probe.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_offset'] == loc and r['r_info_type'] == 8]
    suffix = b'socket2-0.5.7/src/sockref.rs'
    assert source(path, length).endswith(suffix) and (line, col) == (89, 9)
    marker = b'z_vendor/'+suffix
    offset = unique(image, marker)
    assert offset == 0x437c76
    start = image.rindex(b'\0', 0, offset)+1
    size = offset+len(marker)-start
    matches = [r['r_offset'] for r in target.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 8 and r['r_addend'] == start
               and read(r['r_offset']+8, 16) == struct.pack('<QII', size, line, col)]
    candidate, = matches
    bindings[2, refs[0xa6c]] = candidate
    msg = source(address(0xa65), 25)
    assert msg == b'assertion failed: fd >= 0' and image.count(msg) == 2
    print('SockRef', suffix.decode(), line, col, hex(candidate), 'message occurrences', image.count(msg))


def compare(obj, name, va):
    raw = obj.get_section_by_name('.text.'+name).data()
    dst = read(va, len(raw))
    assert len(raw) == integer(frame(va), 12)
    ins = {i.address: i for i in md.disasm(dst, va)}
    assert sum(i.size for i in ins.values()) == len(dst)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            target_va = i.operands[0].imm
            if va <= target_va < va+len(raw):
                assert target_va in ins
    print('code', hex(va), name, raw.hex())
    rels = obj.get_section_by_name('.rela.text.'+name)
    mask, solved = set(), set()
    for r in rels.iter_relocations():
        off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
        key = symbol(obj, r)
        assert kind in (2, 4, 9) and raw[off:off+4] == bytes(4)
        field = set(range(off, off+4))
        assert not mask & field
        mask |= field
        dest = bindings.get((kind, key))
        if dest is not None:
            assert integer(dst, off, True) == dest+add-(va+off), 'placement'
            solved |= field
        print('%04x %d %+d %s %s' % (off, kind, add, key, '-' if dest is None else hex(dest)))
    diff = {i for i, (x, y) in enumerate(zip(raw, dst)) if x != y}
    assert diff <= mask
    print('summary', hex(va), 'size/raw_equal/fields/placed_fields/residual_diff',
          len(raw), len(raw)-len(diff), len(mask)//4, len(solved)//4, len(diff-solved))
    if va == CALLER:
        assert len(mask) == 368 and len(solved) == 84 and len(diff-solved) == 284
        assert raw == (BASE/'bodies.bin').read_bytes()[23765:23765+2877]
    if va == HELPER:
        assert mask == solved
    return ins


def unwind(data, code):
    stream = io.BytesIO(data)

    def uleb():
        x = 0
        for shift in range(0, 64, 7):
            b = stream.read(1)[0]
            x |= (b & 127) << shift
            if b < 128:
                return x
        raise ValueError('uleb')

    assert stream.read(2) == b'\xff\x9b'
    uleb()
    assert stream.read(1) == b'\x01'
    size = uleb()
    end = stream.tell()+size
    rows = []
    while stream.tell() < end:
        start, length, pad, action = (uleb() for _ in range(4))
        assert CALLER+start in code and CALLER+pad in code, "invalid LSDA boundary"
        assert CALLER+start+length in code or start+length == 2877
        rows.append((start, start+length, pad, action))
    assert stream.tell() == end
    for site, expected in [(0x5b2, 0xafc), (0xa75, 0xafc), (0x824, 0xaed),
                           (0xaf5, 0xb37), (0xb04, 0xb37)]:
        lo, hi, pad, action = next(row for row in rows if row[0] <= site < row[1])
        assert code[CALLER+site].mnemonic == 'call' and pad == expected
        print('call/range/pad/action', hex(CALLER+site), hex(lo), hex(hi), hex(CALLER+pad), action)
    for entry in [0xaed, 0xafc]:
        pc = CALLER+entry
        calls = []
        for _ in range(16):
            i = code[pc]
            print(hex(pc), i.mnemonic, i.op_str)
            if i.mnemonic == 'call':
                calls.append(i.operands[0].imm)
                if calls[-1] == bindings[4, '_Unwind_Resume']:
                    break
            pc = i.operands[0].imm if i.mnemonic == 'jmp' else pc+i.size
        assert calls == ([0x2e6b0c0] if entry == 0xaed else []) + [0x2e6b220, bindings[4, '_Unwind_Resume']]


image = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(image) == SHA
print('node115', SHA, 'capstone', cs.__version__)
target = ELFFile(io.BytesIO(image))
with open('work/index/node-115-fde.tsv') as f:
    index = {int(row['start_va'], 0): row for row in csv.DictReader(f, delimiter='\t')}
deps = build()
hyper, caller = object_for('hyper', '11poll_accept17h')
helper_ref, = [symbol(hyper, r) for r in hyper.get_section_by_name('.rela.text.'+caller).iter_relocations() if '17set_tcp_keepalive17h' in symbol(hyper, r)]
socket, helper = object_for('socket2', helper_ref)
peers, table = anchors()
bindings = imports()
location()
bindings.update({(4, k): v for k, v in peers.items()})
for key, va in peers.items():
    if va in (0x2e6b0c0, 0x2e6b190, 0x2e6b220, 0x2e6b4f0):
        compare(hyper, key[6:], va)
cfi(hyper, caller, CALLER)
cfi(socket, helper, HELPER)
compare(socket, helper, HELPER)
code = compare(hyper, caller, CALLER)
assert code[CALLER+0x5b2].operands[0].imm == HELPER
unwind(table, code)
bad = bytearray(read(0x28b310, len(table)))
bad[44] ^= 1
try:
    unwind(bad, code)
except AssertionError as exc:
    assert str(exc) == 'invalid LSDA boundary'
    print('PASS rejected LSDA pad +0xafc changed to +0xafd')
else:
    raise AssertionError('accepted corrupt LSDA')
stream_key, = [k for k, v in bindings.items() if v == 0x2e6b220]
bindings[stream_key] = 0x2e6b2f0
try:
    with contextlib.redirect_stdout(io.StringIO()):
        compare(hyper, caller, CALLER)
except AssertionError as exc:
    assert str(exc) == 'placement'
    print('PASS rejected same-size TcpListener for TcpStream')
else:
    raise AssertionError('accepted wrong peer')
