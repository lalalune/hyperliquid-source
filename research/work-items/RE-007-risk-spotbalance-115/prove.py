"""RE-007 #3916. Check the complete #115 genesis validator and its diagnostics."""
# SPDX-License-Identifier: MIT
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

import genesis_cases as cases

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
sys.path.insert(0, str(HERE.parent/'RE-007-risk-netting-115'))
from replay import elf, frame, instructions, location, need, normalized, read_build, read_data, uw

START, END = 0x3bfa400, 0x3bfa80f
FDE, CIE = 0xe4fa30, 0xca6ed8
ROOT = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860'
PANIC = (ROOT + '/library/alloc/src/collections/btree/map.rs', 306, 46)
EDGES = (
    (0x041, 2, 0x7bafff, 'limit'),
    (0x0ff, 2, 0x7bafa2, 'mixed'),
    (0x12f, 4, 0x4555b00, '16binary_search_by'),
    (0x1b9, 4, 0x391c6a0, '13clone_subtree'),
    (0x1f3, 9, 0x64dfb50, 'memcmp'),
    (0x323, 2, 0x7bb025, 'member'),
    (0x397, 4, 0x39094e0, '10dying_next'),
    (0x3d7, 4, 0x39094e0, '10dying_next'),
    (0x405, 2, 0x646f278, 'location'),
    (0x40b, 9, 0x64df830, 'unwrap_failed'),
)
CALLERS = ((0x2c55a20, 0x2c55b30), (0x55c8fe0, 0x55c90f0), (0x55c9dd0, 0x55c9ee0))
RUSTC = ['rustc', '+1.95.0', '--edition=2021', '--crate-name', 'genesis', '-Copt-level=3',
         '-Coverflow-checks=yes']


CROSS = ['--target=x86_64-unknown-linux-gnu']
SPOT = Path('src/clearinghouse/src/spot_clearinghouse.rs')


def validate_target(t, image):
    rel = image.relative()
    need(t.fde_extent(START) == END-START and rel[0x64e7d28] == START, 'guard')
    for start, site in CALLERS:
        ins = instructions(t.read(start, t.fde_extent(start)), start)
        call, = [i for i in ins if i.address == site]
        need(call.mnemonic == 'call' and 'rip' in call.op_str and
             site + call.size + call.disp == 0x64e7d28, 'GOT call')
        print('caller', hex(start), hex(site), call.bytes.hex(), '0x64e7d28 ->', hex(START))
    for slot, address in [(0x64df830, 0x1680c10), (0x64df480, 0x6355830),
                          (0x64df490, 0x141e251), (0x64df4a0, 0x635de30)]:
        need(rel[slot] == address, 'relative reference')
        print('RELATIVE', hex(slot), hex(address))
    e = ELFFile(io.BytesIO(t.blob))
    symbols = e.get_section_by_name('.dynsym')
    ref, = [(kind, add, symbols.get_symbol(idx).name)
            for addr, kind, add, idx in image.relocations() if addr == 0x64dfb50]
    need(ref == (6, 0, 'memcmp'), 'GLOB_DAT')
    n, line, col = struct.unpack('<QII', elf.rodata(t, 0x646f280, 16))
    need((elf.rodata(t, rel[0x646f278], n).decode(), line, col) == PANIC, 'Location')
    print('GLOB_DAT 0x64dfb50 memcmp, Location 0x646f278', *PANIC)
    body = t.read(START, END-START)
    decoded = instructions(body, START)
    need(len(decoded) == 225, 'instruction extent')
    return body, decoded


def compile_probe(folder, sysroot):
    folder.mkdir()
    cmd = RUSTC + CROSS + ['-Ccodegen-units=4', '--emit=obj', HERE/'genesis.rs',
                   '--remap-path-prefix', sysroot+'/lib/rustlib/src/rust='+ROOT,
                   '--out-dir', folder]
    subprocess.run(cmd, check=True)
    graph = read_build(folder, 'genesis')
    name, = [k for k in graph if '8validate17h' in k]
    return graph, name, *graph[name]


def verify_frame(target, obj, symbol):
    data = uw.Object(obj.read_bytes())
    (_, sec, pos, size), = [f for f in data.functions() if symbol in f[0]]
    need(pos == 0 and size == END-START, 'function symbol extent')
    compiled, expected = data.frame(sec, pos), target.frame(START)
    need(not uw.differences(compiled, expected), 'unwind program')
    need(target.fdes[START] == dict(start=START, end=END, fde=FDE, cie=CIE, lsda=None), 'FDE index')
    ix, lo, hi, (cie, info), back = data._sites[sec, pos]
    need(info['augmentation'] == 'zR' and cie == target._record_bytes(CIE), 'CIE')
    body = data.section(ix)[lo:hi]
    need(len(body) == 80 and struct.unpack_from('<IIII', body) == (76, lo+4-back, 0, size),
         'unplaced frame')
    rel = data.relocations(ix)
    need([k-lo for k in rel if lo <= k < hi] == [8] and data.place(rel[lo+8]) == (sec, 0),
         'FDE code edge')
    placed = bytearray(body)
    struct.pack_into('<Ii', placed, 4, FDE+4-CIE, START-FDE-8)
    need(placed == target._record_bytes(FDE), 'placed FDE')
    return body, bytes(placed)


def references(t, obj, fields, ins):
    refs = [i for i in ins if 'rip' in i.op_str or (i.mnemonic == 'call' and i.imm_size == 4)]
    uses, literals, symbols = [], [], {}
    data = bytearray()
    for op, field, (off, kind, va, role) in zip(refs, fields, EDGES, strict=True):
        symbol = field['symbol']
        need((field['offset'], field['kind'], field['width'], field['addend']) == (off, kind, 4, -4),
             'object field')
        need(op.address + op.size == START+off+4, 'field end')
        need(symbols.setdefault(symbol, va) == va, 'same symbol, two addresses')
        if kind == 4:
            need(op.mnemonic == 'call' and op.imm_size == 4 and op.operands[0].imm == va
                 and t.fde_extent(va) > 0, 'callee')
        else:
            need('rip' in op.op_str and op.disp_size == 4 and op.disp_offset == op.size-4
                 and op.address + op.size + op.disp == va, 'RIP operand')
        if kind == 2:
            need(op.mnemonic == 'lea', 'message or Location address')
            path, sec = read_data(obj, symbol)
            if va == 0x646f278:
                file, line, col = location(path, sec)
                need((file.decode(), line, col) == PANIC, 'source unwrap site')
            else:
                with path.open('rb') as stream:
                    message = ELFFile(stream).get_section_by_name(sec).data()
                need(sec.startswith('.rodata.') and (role, len(message)) == cases.MSGS[va]
                     and message == elf.rodata(t, va, len(message)), 'message bytes')
                literals.append(dict(role=role, address=va, size=len(message), source_offset=len(data),
                                     body_sha256=elf.sha(message), text=message.decode()))
                data += message
        else:
            need(role in symbol, 'source function ' + role)
            if role == 'memcmp':
                need(op.mnemonic == 'mov' and op.op_str.startswith('r13, ') and
                     [(i.address, i.op_str) for i in ins if i.mnemonic == 'call' and i.op_str == 'r13']
                     == [(0x3bfa661, 'r13')], 'memcmp register')
        uses.append(dict(site=op.address, instruction=op.bytes.hex(), destination=va, role=role,
                         symbol=normalized(symbol)))
    return uses, literals, bytes(data)


def place(code, fields, edges):
    result = bytearray(code)
    for f, (pos, kind, destination, role) in zip(fields, edges, strict=True):
        need(f['offset'] == pos and f['width'] == 4 and f['kind'] == kind and
             f['addend'] == -4 and result[pos:pos+4] == bytes(4), 'compiler RELA')
        struct.pack_into('<i', result, pos, destination + f['addend'] - START - pos)
    return bytes(result)



def compare_prior(code, target, fields):
    # The first packet resolved imports and GOT references to their ultimate
    # destinations. Check these as well as the operands of this ELF.
    previous = HERE.parent/'RE-007-node115-genesis-checks'
    doc = json.loads((previous/'records.json').read_bytes())
    model, = doc['models']
    need(doc['target_sha256'] == elf.TARGET_SHA256 and
         (int(model['address'], 16), int(model['end'], 16)) == (START, END), 'earlier identity')
    need(code == (previous/'bodies.bin').read_bytes() and
         model['body_sha256'] == elf.sha(code) and
         model['target_body_sha256'] == elf.sha(target), 'earlier compiler body')
    indirect = {0x64dfb50: 'memcmp', 0x64df830: '0x1680c10'}
    for (pos, kind, dst, _), old, new in zip(EDGES, model['fields'], fields, strict=True):
        need([old[k] for k in ('offset', 'kind', 'addend', 'target')] ==
             [pos, kind, new['addend'], indirect.get(dst, hex(dst))], 'earlier edge')
    print('agrees with prior unplaced body and all ten bindings', elf.sha(code))


def controls(code, fields, raw, placed, fde, messages):
    mask = {f['offset']+i for f in fields for i in range(4)}
    need(len(mask) == len(fields)*4 and placed == raw, 'placement')
    shape = elf.strip(fields)
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        need(placed != bad and elf.bp.compare(code, bytes(bad), shape)['relocation_qualified']
             == (i in mask), 'mutation boundary')
    for j, (off, kind, dst, role) in enumerate(EDGES):
        trial = list(EDGES)
        trial[j] = (off, kind, dst+1, role)
        need(place(code, fields, trial) != raw, 'one-byte displacement shift')
        changed = [dict(f) for f in fields]
        changed[j]['addend'] += 1
        try:
            place(code, changed, EDGES)
        except ValueError as e:
            need(str(e) == 'compiler RELA', 'unexpected failure')
        else:
            raise ValueError('bad addend accepted')
    for data in (fde, messages):
        for i in range(len(data)):
            bad = bytearray(data)
            bad[i] ^= 1
            need(not elf.bp.compare_data(bytes(bad), data, [], {}, 0)['raw_equal'], 'data edit')
    print('rejected', len(raw), 'code edits,', len(fields), 'shifted bindings and bad addends,',
          len(fde) + len(messages), 'data edits')


def helpers(t, node, a, b, fields):
    rows = {}
    for f, (_, kind, dst, role) in zip(fields, EDGES, strict=True):
        if kind != 4 or dst in rows:
            continue
        sym = f['symbol'].removeprefix('.text.')
        code, rel, path = a[sym]
        need((code, rel) == b[sym][:2], 'repeated helper')
        target = t.read(dst, t.fde_extent(dst))
        row = dict(start=dst, role=role, target_length=len(target), source_length=len(code),
                   target_body_sha256=elf.sha(target), source_body_sha256=elf.sha(code),
                   unwind_differences=uw.differences(frame(path, sym), node.frame(dst)))
        if len(code) == len(target):
            row.update(elf.bp.compare(code, target, elf.strip(rel)))
        print('helper', hex(dst), role, len(code), len(target),
              row.get('relocation_qualified', 'different lengths'), row['unwind_differences'])
        print('helper object', code.hex())
        print('helper target', target.hex())
        rows[dst] = row
    return list(rows.values())


def fixtures(folder, stream):
    original = (HERE/'genesis.rs').read_text()
    src, exe = folder/'genesis.rs', folder/'tests'
    shutil.copyfile(HERE/'genesis_tests.rs', folder/'genesis_tests.rs')
    need('pub type Address = [u8; 20];' in (SPOT.parent/'lib.rs').read_text(), 'address type')
    shutil.copyfile(SPOT, folder/SPOT.name)
    print('host fixtures also use', SPOT, elf.sha(SPOT.read_bytes()))
    cmd = RUSTC + ['--cfg', 'genesis_vectors', '--test']
    print('fixture', *cmd, '<src> -o <tests>', flush=True)

    def run(text, selected=False):
        src.write_text(text + '\nmod spot_clearinghouse;\n')
        subprocess.run([*cmd, src, '-o', exe], check=True)
        args = [exe, '--test-threads=1']
        args += ['--exact', 'genesis_tests::interpreted'] if selected else ['genesis_tests::']
        return subprocess.run(args, input=stream, capture_output=True)

    result = run(original)
    need(result.returncode == 0 and b'6 passed' in result.stdout, 'genesis fixtures')
    print(result.stdout.decode().strip())
    print('clearinghouse module and layout fixture each checked 5850 interpreted results')
    marker = 'blacklist_updates.len() > MAX_GENESIS_BLACKLIST_UPDATE_LEN'
    model = SPOT.read_text()
    need(model.count(marker) == 1, 'model mutation anchor')
    (folder/SPOT.name).write_text(model.replace(marker, marker.replace('>', '>=')))
    wrong = run(original, True)
    need(wrong.returncode == 101 and b'genesis_tests::interpreted ... FAILED' in wrong.stdout
         and b'assertion' in wrong.stdout, 'model mutation not detected')
    print('rejected clearinghouse module using an inclusive upper rejection bound')
    shutil.copyfile(SPOT, folder/SPOT.name)
    for before, after in (('update.len() > 1000', 'update.len() >= 1000'),
                          ('!users.is_empty() || !existing.is_empty()',
                           '!users.is_empty() && !existing.is_empty()'),
                          ('if blacklist.contains(&address)', 'if !blacklist.contains(&address)')):
        need(original.count(before) == 1, 'mutation anchor ' + before)
        failure = run(original.replace(before, after), True)
        need(failure.returncode == 101 and b'genesis_tests::interpreted ... FAILED' in failure.stdout
             and b'assertion' in failure.stdout, 'mutation not detected')
        print('rejected Rust change', after)


def main():
    need(sys.argv[1:] in ([], ['--write']), 'usage: prove.py [--write]')
    print('RE-007 #3916 Linux x86-64 node #115', elf.TARGET_SHA256)
    print('Python', sys.version.split()[0], 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    version = subprocess.check_output(RUSTC[:2]+['-vV'], text=True)
    need('rustc 1.95.0 ' in version and ROOT[7:] in version, 'toolchain')
    print(version.strip())
    t = elf.Target()
    image, node = cases.x.Image(t.blob), uw.Image(t.blob, uw.TARGET_NAMES)
    raw, ins = validate_target(t, image)
    sysroot = subprocess.check_output(RUSTC[:2]+['--print', 'sysroot'], text=True).strip()
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir='work') as path:
        folder = Path(path)
        print('twice', *RUSTC, *CROSS, '-Ccodegen-units=4 --emit=obj', HERE/'genesis.rs',
              '--remap-path-prefix <sysroot>/lib/rustlib/src/rust=' + ROOT, '--out-dir <out>')
        a, sym, code, fields, obj = compile_probe(folder/'a', sysroot)
        b, sym2, code2, fields2, obj2 = compile_probe(folder/'b', sysroot)
        need((sym, code, fields) == (sym2, code2, fields2), 'second compilation')
        compare_prior(code, raw, fields)
        use = references(t, obj, fields, ins)
        need(use == references(t, obj2, fields2, ins), 'repeated data')
        bindings, literals, messages = use
        orig, fde = verify_frame(node, obj, sym)
        need((orig, fde) == verify_frame(node, obj2, sym), 'repeated frame')
        placed = place(code, fields, EDGES)
        metrics = elf.bp.compare(code, raw, elf.strip(fields))
        need(metrics['relocation_qualified'] and metrics['raw_equal_bytes'] == 1000 and
             metrics['non_relocation_bytes'] == 999 and placed == raw, 'function comparison')
        print(hex(START), hex(END), normalized(sym), len(ins), 'instructions,', len(code), 'bytes')
        print('target', raw.hex())
        print('object', code.hex())
        print('FDE', hex(FDE), 'object', orig.hex(), 'placed', fde.hex())
        print('RELA', len(fields), 'raw 1000/1039, outside 999/999, placed 1039/1039')
        for r in bindings:
            print(hex(r['site']), r['instruction'], hex(r['destination']), r['role'], r['symbol'])
        for r in literals:
            print('literal', hex(r['address']), r['size'], r['text'])
        linked = helpers(t, node, a, b, fields)
        controls(code, fields, raw, placed, fde, messages)
        stream = cases.check(image)
        cases.controls(image)
        fixtures(folder, stream)
    report = dict(start=START, end=END, instructions=len(ins), target_body_sha256=elf.sha(raw),
                  source_symbol=normalized(sym), source_length=len(code), source_offset=0,
                  source_body_sha256=elf.sha(code), placed_body_sha256=elf.sha(placed),
                  relocations=elf.resolve([dict(f, symbol=normalized(f['symbol'])) for f in fields], raw, START),
                  bindings=bindings, helpers=linked,
                  fde=dict(address=FDE, size=len(fde), source_offset=0, object_hex=orig.hex(),
                           body_sha256=elf.sha(fde), cie=CIE), **metrics)
    doc = dict(target_sha256=elf.TARGET_SHA256, records=[report], literals=literals,
               vectors_sha256=elf.sha(stream))
    for filename, binary in [('placed.bin', placed), ('frames.bin', fde),
                             ('messages.bin', messages),
                             ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/filename).write_bytes(binary)
        need((HERE/filename).read_bytes() == binary, 'drift ' + filename)
        print(filename, elf.sha(binary))


if __name__ == '__main__':
    main()
