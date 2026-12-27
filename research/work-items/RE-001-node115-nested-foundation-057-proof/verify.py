"""Offline #115 CString caller placement. Run from repository root."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).parent
ROOT = HERE.parent
WAVE = ROOT / 'RE-009-i3910-storage-relocations-wave4'
TARGET = Path('artifacts/node/115/hl-node')
STARTS = (0x1696e00, 0x2455f90, 0x24560c0, 0x24561e0, 0x457d4d0)
RUST = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes']


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    check(sha(data) == digest, path)
    return json.loads(data)


def probe(tmp):
    child = Path('src/node115-command-construction/cstring/lib.rs')
    check(sha(child.read_bytes()) == 'bfb169d3ad619f4e65a4b9d68a581964637e079018169a5bedffca1e8e33272c', 'snapshot')
    name = 'node115_command_construction_cstring'
    lib = tmp / f'lib{name}.rlib'
    src = HERE / 'probe.rs'
    subprocess.run(RUST + ['--crate-name', name, '--crate-type=lib', child, '-o', lib], check=True)
    subprocess.run(RUST + ['--test', src, '--extern', f'{name}={lib}', '-o', tmp/'test'], check=True)
    subprocess.run([tmp/'test'], check=True, stdout=subprocess.DEVNULL)
    print('child', sha(child.read_bytes()), 'lossy_offsets PASS 4 inputs')
    subprocess.run(RUST + ['--crate-type=lib', '--emit=obj', src, '-o', tmp/'probe.o'], check=True)
    with (tmp/'probe.o').open('rb') as f:
        obj = ELFFile(f)
        print('path_probe', obj.get_section_by_name('.text.path_probe').data().hex())
        rel = obj.get_section_by_name('.rela.text.path_probe')
        names = obj.get_section(rel['sh_link'])
        fields = []
        for r in rel.iter_relocations():
            sym = names.get_symbol(r['r_info_sym'])
            print('rela', r['r_offset'], r['r_info_type'], r['r_addend'], sym.name)
            fields.append((r['r_info_type'], sym.name, r['r_addend']))
            if r['r_info_type'] == 2:
                section = obj.get_section(sym['st_shndx'])
                check(section.name.startswith('.rodata') and sym['st_value'] == 0, 'template')
                template = section.data()
        core = [x for x in fields if 'dealloc' not in x[1] and 'Resume' not in x[1]]
        check([x[0] for x in core] == [9, 9, 9, 2, 9] and all(x[2] == -4 for x in core), 'probe fields')
        check('CString3newRSh' in core[1][1] and 'NulError' in core[2][1], 'path helpers')
        return core, template


def frame(va):
    row = index[va]
    # The selected CIEs use pcrel sdata4. Cross-check the actual FDE header.
    at = int(row['fde_va'], 16)
    length, back, delta, size = struct.unpack_from('<IIiI', eh, at - eh_base)
    check(length >= 12 and at+4-back == int(row['cie_va'], 16)
          and at+8+delta == va and va+size == int(row['end_va'], 16), 'FDE')
    return size


def cfg(code, va, tail=None):
    ins = list(md.disasm(code, va))
    check(sum(i.size for i in ins) == len(code), 'decode')
    boundaries = {i.address for i in ins}
    jumps = [i for i in ins if i.group(CS_GRP_JUMP)]
    if tail is not None:
        jump, = [i for i in jumps if i.operands[0].type != CS_OP_IMM]
        check(jump.bytes[:2] == b'\xff\x25' and jump.address+jump.size+jump.disp == tail, 'tail slot')
        print('peer tail', hex(jump.address), hex(tail))
        jumps.remove(jump)
    check(all(i.operands[0].type == CS_OP_IMM and i.operands[0].imm in boundaries
              for i in jumps), 'branch')
    return ins, len(jumps)


def peer(folder, digest, va):
    base = ROOT / ('RE-002-node115-' + folder + '-link')
    rows = pinned(base/'linked-comparison.json', digest)['records']
    row, = [r for r in rows if r['id'].endswith(f'-{va:x}')]
    off = row['offset']
    code = (base/'linked-code.bin').read_bytes()[off:off+row['length']]
    check(sha(code) == row['sha256'] and code == native(va), 'peer')
    print('peer', hex(va), len(code), sha(code))
    return row, code


def native(va):
    f.seek(text['sh_offset'] + va - text['sh_addr'])
    return f.read(frame(va))


def predict(body, va, fields, destinations):
    # Concatenate compiler spans and calculated ELF expressions only.
    pieces = []
    pos = 0
    for field, dest in zip(fields, destinations, strict=True):
        off = field['offset']
        check(off >= pos and body[off:off+4] == bytes(4), 'nonzero relocation input')
        pieces.extend([body[pos:off], struct.pack('<i', dest + field['addend'] - (va + off))])
        pos = off + 4
    return b''.join(pieces + [body[pos:]])


EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'child bfb169d3ad619f4e65a4b9d68a581964637e079018169a5bedffca1e8e33272c lossy_offsets PASS 4 inputs', 'path_probe 41574156534881ec800000004989ff488d7c2430ff1500000000488b5c24304c8b742438488b542440488d7c24484c89f6ff150000000031c0483b442448713d48b800000000000000800f10442450410f1147084989074885db7e11ba010000004c89f74889deff15000000004c89f84881c4800000005b415e415fc30f104424480f104c24580f294c24100f2904244889e04889442420488b05000000004889442428488d3500000000488d7c2468488d542420ff1500000000488b34244885f67410488b7c2408ba01000000ff1500000000488b442478498947100f10442468410f11074885db0f8f6dffffffe979ffffff4989c7488b34244885f67415488b7c2408ba01000000ff1500000000eb034989c74885db7e11ba010000004c89f74889deff15000000004c89ffe800000000', 'rela 22 9 -4 _RNvMNtCslNYArtu3iFV_5alloc6stringNtB2_6String15from_utf8_lossy', 'rela 51 9 -4 _RNvXs_NvMs_NtNtCslNYArtu3iFV_5alloc3ffi5c_strNtB9_7CString3newRShNtB4_11SpecNewImpl13spec_new_impl', 'rela 105 9 -4 _RNvCsfLfy6EI15iL_7___rustc14___rust_dealloc', 'rela 155 9 -4 _RNvXss_NtNtCslNYArtu3iFV_5alloc3ffi5c_strNtB5_8NulErrorNtNtCsgEmfK2I1SDS_4core3fmt7Display3fmt', 'rela 167 2 -4 .Lanon.9fc6c40a8f3632b6cd1f6ce9684b975e.0', 'rela 183 9 -4 _RNvNvNtCslNYArtu3iFV_5alloc3fmt6format12format_inner', 'rela 208 9 -4 _RNvCsfLfy6EI15iL_7___rustc14___rust_dealloc', 'rela 268 9 -4 _RNvCsfLfy6EI15iL_7___rustc14___rust_dealloc', 'rela 295 9 -4 _RNvCsfLfy6EI15iL_7___rustc14___rust_dealloc', 'rela 303 4 -4 _Unwind_Resume', 'node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'peer 0x141e960 378 9fc8e9eb78fd3e81b493bf16e3acf8e62a2af18c6d5af2c9242973d1ef0893d0', 'peer 0x141e540 378 adeb11d673df3c048c0d1055c08eaa488cad33fa8997441465e5da4ef02d6c2d', 'peer 0x5c78cd0 178 eafd3168d9609165ff1015f6d52132aa83c640d57a2f40498121a216de984477', 'peer tail 0x5c78d4d 0x64df4a0', 'FileAttr 0x5c78ce9 ff15296a8600 RELATIVE 0x64df718 0x141e960 alternate 0x64df6f8 0x141e540', 'template 0x432965 38 234661696c656420746f20636f6e76657274207061746820746f2043537472696e673a20c000', 'node115-rocksdb-storage-props-1696e00 0x1696e00 0x1697060 branches 22 diff [60, 61, 62, 63, 150, 151, 152, 153] equal 600 -> 608 controls PASS', '0x1696e3a ff15d888e404 call 0x64df718', '0x1696e93 488d35cbbad9fe lea 0x432965', 'linked 1936b76b45dacb42d1c78057c564ab26d21fa0c2be29b31b2c619469fa8c3a30 554157415641554154534881ec980000004989f54889fb488d7c24584889d64889caff151888e4044c8b642460488b542468488d7c24384c89e6ff15d888e40448bd000000000000008031c0483b44243871134c8b7c2440488b442448488904244989eeeb7a4989ee0f104424380f104c24480f294c24200f29442410488d4424104889442470488b05aa88e4044889442478488d35cbbad9fe488dbc2480000000488d542470ff153b88e404488bac24800000004c8bbc2488000000488b84249000000048890424488b7424104885f6740d488b7c241831d2ff15c085e404488b7424584885f67e0b4c89e731d2ff15ab85e4044c39f5756c48c744243800000000498b7d00488d4c24384c89fe31d2ff15b9b1e4044c8b6424384d85e474564c89e7ff156e87e404488d7c24104c89e64889c2ff150587e404488b6c2410488b44241848894424084c8b6c24204c39f575354d85ed793731ff4c89eeff153485e4040f0b48892b4c897b08488b042448894310eb794c893341c60700488b34244885f6755eeb674c8b742408eb3474274c89efff15e584e4044885c074654989c64889c7488b7424084c89eaff155485e4044c89edeb0b41be010000004531ed31ed4c89e7ff150bb1e40448892b4c8973084c896b1041c60700488b34244885f6740b4c89ff31d2ff15b084e4044889d84881c4980000005b415c415d415e415f5dc3bf01000000e94cffffff4889c3488b7424104885f67412488b7c241831d2ff157784e404eb034889c3488b7424584885f67e204c89e7eb134889c341c60700488b34244885f6740b4c89ff31d2ff154884e4044889dfe8f099d504', 'node115-i3910-rocks-2455f90 0x2455f90 0x24560b4 branches 7 diff [55, 56, 57, 58, 135, 136, 137, 138] equal 284 -> 292 controls PASS', '0x2455fc5 ff154d970804 call 0x64df718', '0x2456014 488d354ac9fdfd lea 0x432965', 'linked 3fcd8d41dbe90d801c4228186937cc8ed1d7a63f4449b84c4b9f89e14652eb34 4156534881ec880000004989fe488b4608488b5610488d7c24284889c6ff158d960804488b5c2430488b542438488d7c24504889deff154d97080431c0483b442450711948b800000000000000800f10442458410f114608498906eb690f104424500f104c24600f294c24100f2904244889e04889442440488b05299708044889442448488d354ac9fdfd488d7c2470488d542440ff15bd960804488b842480000000498946100f10442470410f1106488b34244885f6740d488b7c240831d2ff154a940804488b7424284885f67e0b4889df31d2ff15359408044c89f04881c4880000005b415ec34989c6488b34244885f67412488b7c240831d2ff150e940804eb034989c6488b7424284885f67e0b4889df31d2ff15f49308044c89f7e89ca9f903', 'node115-i3910-rocks-24560c0 0x24560c0 0x24561d9 branches 7 diff [44, 45, 46, 47, 124, 125, 126, 127] equal 273 -> 281 controls PASS', '0x24560ea ff1528960804 call 0x64df718', '0x2456139 488d3525c8fdfd lea 0x432965', 'linked af96b705e4893ed6fd302c2c1d998732522ce138bf983803e84e48f511b31ba7 4156534881ec880000004989fe488d7c2428ff1568950804488b5c2430488b542438488d7c24504889deff152896080431c0483b442450711948b800000000000000800f10442458410f114608498906eb690f104424500f104c24600f294c24100f2904244889e04889442440488b05049608044889442448488d3525c8fdfd488d7c2470488d542440ff1598950804488b842480000000498946100f10442470410f1106488b34244885f6740d488b7c240831d2ff1525930804488b7424284885f67e0b4889df31d2ff15109308044c89f04881c4880000005b415ec34989c6488b34244885f67412488b7c240831d2ff15e9920804eb034989c6488b7424284885f67e0b4889df31d2ff15cf9208044c89f7e877a8f903', 'node115-i3910-rocks-24561e0 0x24561e0 0x2456304 branches 7 diff [55, 56, 57, 58, 135, 136, 137, 138] equal 284 -> 292 controls PASS', '0x2456215 ff15fd940804 call 0x64df718', '0x2456264 488d35fac6fdfd lea 0x432965', 'linked 1e356db4c5ed698b0291bdf829457293f5667c976295a081bd1e5815f2029614 4156534881ec880000004989fe488b06488b7008488b5010488d7c2428ff153d940804488b5c2430488b542438488d7c24504889deff15fd94080431c0483b442450711948b800000000000000800f10442458410f114608498906eb690f104424500f104c24600f294c24100f2904244889e04889442440488b05d99408044889442448488d35fac6fdfd488d7c2470488d542440ff156d940804488b842480000000498946100f10442470410f1106488b34244885f6740d488b7c240831d2ff15fa910804488b7424284885f67e0b4889df31d2ff15e59108044c89f04881c4880000005b415ec34989c6488b34244885f67412488b7c240831d2ff15be910804eb034989c6488b7424284885f67e0b4889df31d2ff15a49108044c89f7e84ca7f903', 'node115-rocksdb-storage-native-457d4d0 0x457d4d0 0x457d5f3 branches 7 diff [54, 55, 56, 57, 134, 135, 136, 137] equal 283 -> 291 controls PASS', '0x457d504 ff150e22f601 call 0x64df718', '0x457d553 488d350b54ebfb lea 0x432965', 'linked adefff379e0949b1cfca55d8acd75f216268a06ca7166c456db236ad8cdb265e 4156534881ec880000004989fe488b06488b5608488d7c24284889c6ff154e21f601488b5c2430488b542438488d7c24504889deff150e22f60131c0483b442450711948b800000000000000800f10442458410f114608498906eb690f104424500f104c24600f294c24100f2904244889e04889442440488b05ea21f6014889442448488d350b54ebfb488d7c2470488d542440ff157e21f601488b842480000000498946100f10442470410f1106488b34244885f6740d488b7c240831d2ff150b1ff601488b7424284885f67e0b4889df31d2ff15f61ef6014c89f04881c4880000005b415ec34989c6488b34244885f67412488b7c240831d2ff15cf1ef601eb034989c6488b7424284885f67e0b4889df31d2ff15b51ef6014c89f7e85d34e701']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def verify(va, row, source, slot, other, literal):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    off = row['source_offset']
    body = placed[off:off+row['size']]
    check(sha(body) == row['source_body_sha256'] and len(body) == frame(va), 'compiler body')
    origin = json.loads(Path(source['relocations_path']).read_bytes())['records'][source['relocations_pointer'][1]]
    check(origin['source_body_sha256'] == row['prior_source_body_sha256'], 'provenance')
    fields = row['relocations']
    check([x['kind'] for x in fields] == [9, 2] and all(x['addend'] == -4 for x in fields), 'pair')
    check(all(x in origin['relocations'] for x in fields), 'original relocations')
    bindings = {b['offset']: b['symbol'] for b in origin['bindings']}
    check(bindings[fields[0]['offset']] == core[1][1] and
          bindings[fields[1]['offset']].startswith('anon'), 'pair symbols')
    check([x['symbol'] for x in row['placed'][:3]] == [core[i][1] for i in (0, 2, 4)], 'helper chain')
    expected = predict(body, va, fields, (slot, literal))
    ins, jumps = cfg(expected, va)
    refs = [i for i in ins if i.disp_size == 4 and
            i.address + i.disp_offset - va in {x['offset'] for x in fields}]
    check([i.mnemonic for i in refs] == ['call', 'lea'] and
          [i.address+i.size+i.disp for i in refs] == [slot, literal], 'xref')
    actual = native(va)
    diff = [i for i, (x, y) in enumerate(zip(body, actual)) if x != y]
    check(diff == [r['offset']+j for r in fields for j in range(4)], 'raw delta')
    check(expected == actual, 'full comparison')
    check(predict(body, va, fields, (other, literal)) != actual, 'wrong overload')
    check(predict(body, va, fields, (slot, literal+1)) != actual, 'wrong template')
    damaged = bytearray(body)
    damaged[fields[0]['offset']] ^= 1
    try:
        predict(damaged, va, fields, (slot, literal))
    except ValueError as err:
        check(str(err) == 'nonzero relocation input', 'control reason')
    else:
        raise ValueError('accepted corrupt compiler field')
    print(row['id'], hex(va), hex(va+len(body)), 'branches', jumps, 'diff', diff,
          'equal', len(body)-len(diff), '->', len(body), 'controls PASS')
    for i in refs:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, hex(i.address+i.size+i.disp))
    print('linked', sha(expected), expected.hex())

print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as tmp:
    core, template = probe(Path(tmp))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
with open('work/index/node-115-fde.tsv') as table:
    index = {int(r['start_va'], 16): r for r in csv.DictReader(table, delimiter='\t')
             if int(r['start_va'], 16) in STARTS + (0x141e960, 0x141e540, 0x5c78cd0)}
with TARGET.open('rb') as f:
    digest = hashlib.file_digest(f, 'sha256').hexdigest()
    check(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'digest')
    print('node115', digest)
    elf = ELFFile(f)
    text = elf.get_section_by_name('.text')
    eh_frame = elf.get_section_by_name('.eh_frame')
    eh, eh_base = eh_frame.data(), eh_frame['sh_addr']
    got = elf.get_section_by_name('.got')
    slots = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
             if t == 8 and v in (0x141e960, 0x141e540) and
             0 <= a - got['sh_addr'] < got['sh_size']}
    for entry in (0x141e960, 0x141e540):
        peer('thinlto-import', '188b9d67891ffb61f92f40567f6ebeccd186a61cedfe00d2300af806d00592b9', entry)
    anchor = 0x5c78cd0
    row, code = peer('openssl-probe', '049dc005585094d9df121b2d41c8a1185424176db6524acdbf3a64b9dedb2a61', anchor)
    off, kind, sym, _, add = row['builds'][0]['fields'][0]
    check((kind, sym, add) == core[1], 'FileAttr overload')
    tail, = {dest for _, _, name, dest, _ in row['builds'][0]['fields'] if name == '_rjem_sdallocx'}
    call, = [i for i in cfg(code, anchor, tail)[0] if i.address == anchor+off-2]
    check(call.bytes[:2] == b'\xff\x15', 'FileAttr call')
    slot = call.address + call.size + call.disp
    other, = set(slots) - {slot}
    check(slots[slot] == 0x141e960 and slots[other] == 0x141e540, 'relative slots')
    print('FileAttr', hex(call.address), call.bytes.hex(), 'RELATIVE', hex(slot), hex(slots[slot]),
          'alternate', hex(other), hex(slots[other]))
    ro = elf.get_section_by_name('.rodata')
    data = ro.data()
    check(data.count(template) == 1, 'template uniqueness')
    literal = ro['sh_addr'] + data.index(template)
    print('template', hex(literal), len(template), template.hex())
    rows = pinned(WAVE/'comparison.json', 'ac7d4fa73f643e0b777c4bc2062fe5e084b877078555c25dde07ba49356afd04')
    inputs = pinned(WAVE/'inputs.json', '6411fdcfa3a1e0892e3c4fe821a032c7310d1f2887d47844ef772a7da0186759')
    placed = (WAVE/'placed.bin').read_bytes()
    check(sha(placed) == rows['placed_sha256'], 'wave4')
    for va in STARTS:
        row, = [r for r in rows['records'] if r['start'] == va]
        source, = [r for r in inputs['targets'] if r['start'] == va]
        verify(va, row, source, slot, other, literal)
