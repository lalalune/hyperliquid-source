"""RE-007 / #3916. Static oracle batch comparison, Linux x86-64 node 115."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
seq = runpy.run_path('research/work-items/RE-007-risk-clearinghouse-seq-read/verify.py')
tier, require, sha, decode, NODE = (seq[k] for k in ('tier', 'require', 'sha', 'decode', 'NODE'))
START, END = 0x38bb870, 0x38bbd6c
LOCK = Path('src/node115-risk-spot-keyed-refresh/Cargo.lock')
FLAGS = ('rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes '
         '-Ccodegen-units=256 -Csave-temps -Clinker=true batch.rs -Clto=thin')
CALLS = [(0x38bba8e, None, 0x45547e0), (0x38bbbae, None, 0x366e7a0),
         (0x38bbc9f, None, 0x370c9e0), (0x38bbcd7, 0x64e4ea8, 0x4524e40),
         (0x38bbd11, 0x64df4a0, 0x635de30), (0x38bbd38, None, 0x38edac0),
         (0x38bbd58, 0x64df4a0, 0x635de30), (0x38bbd61, None, 0x63f0a50),
         (0x38bbd66, 0x64df4c0, 0x1680cab)]


def build(source, extra=()):
    deps = Path('work/risk-oracle-batch/target/release/deps').resolve()
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        (root/'batch.rs').write_text(source)
        sp.run([*FLAGS.split(), *extra, '-Ldependency='+str(deps), '--extern', 'tikv_jemallocator='+str(jem)],
               cwd=root, check=True)
        functions = {}
        for obj in sorted(root.glob('batch.batch*.rcgu.o')):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                if sym.name != 'batch' and not any(k in sym.name for k in
                        ('binary_search_by', '12insert_entry', '6insert17h', '4drop17h')):
                    continue
                sec = elf.get_section(sym['st_shndx'])
                require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'symbol')
                tab = elf.get_section_by_name('.rela'+sec.name)
                relocs = []
                for r in tab.iter_relocations() if tab else ():
                    dst = elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym'])
                    label = dst.name or elf.get_section(dst['st_shndx']).name
                    off = r['r_offset']
                    require(r['r_info_type'] in (2, 4, 9) and r['r_addend'] == -4 and
                            sec.data()[off:off+4] == bytes(4), 'RELA')
                    relocs.append((off, r['r_info_type'], label, -4))
                rules = seq['object_frames'](elf, obj, sym, sec.data_size) if sym.name == 'batch' else []
                functions[sym.name] = (sec.data(), relocs, rules)
        return functions


def edges(node, slots):
    ops = list(decode(node, START))
    require(sum(i.size for i in ops) == END-START, 'extent')
    calls, literals = [], []
    for i in ops:
        if i.mnemonic == 'call':
            if i.operands[0].type == capstone.CS_OP_IMM:
                calls.append((i.address, None, i.operands[0].imm))
            else:
                slot = i.address+i.size+i.disp
                calls.append((i.address, slot, slots.get(slot)))
        elif 'rip' in i.op_str:
            literals.append(i.address+i.size+i.disp)
    require(calls == CALLS, 'calls')
    require(literals == [0x646e440], 'literal')
    by_pc = {i.address: i.mnemonic+' '+i.op_str for i in ops}
    for pc, text in [
            (0x38bb9f9, 'cmp dl, 1'), (0x38bba99, 'je 0x38bb955'),
            (0x38bbab3, 'imul rcx, rdx, 0x2710'), (0x38bbac9, 'jae 0x38bb955'),
            (0x38bbafa, 'mov rcx, qword ptr [rcx + 0x20]'), (0x38bbb06, 'js 0x38bbb3b'),
            (0x38bbb15, 'jae 0x38bbb3d'), (0x38bbb1e, 'imul rcx, qword ptr [rdi + rax*8]'),
            (0x38bbb23, 'setno sil'), (0x38bbb39, 'jns 0x38bbb08'),
            (0x38bbb8a, 'mov qword ptr [rsp + 0x48], rsi'),
            (0x38bbb8f, 'mov qword ptr [rsp + 0x50], rcx'),
            (0x38bbbb3, 'cmp al, 2'), (0x38bbbba, 'je 0x38bb955'),
            (0x38bbbc5, 'je 0x38bbcae'), (0x38bbcae, 'cmp dl, 0xc'),
            (0x38bbcb9, 'cmove ecx, eax'), (0x38bbccb, 'je 0x38bbcdd')]:
        require(by_pc.get(pc) == text, 'route '+hex(pc))
    return ops


def arithmetic(blob, base):
    ops = list(decode(blob, base))
    lines = [i.mnemonic + ' ' + i.op_str for i in ops]
    magic = lines.index('movabs rcx, 0x346dc5d63886594b')
    require(lines[magic+1:magic+4] == ['mul rcx', 'shr rdx, 0xb', 'imul rcx, rdx, 0x2710']
            and lines[magic+5] == 'sub rax, rcx', 'remainder')
    # Overestimate in the pre-floor quotient is strictly below 1/10000.
    err = 10000 * ops[magic].operands[1].imm - 2**75
    require(0 <= err and err * (2**64-1) < 2**75, 'unsigned division')
    mul, = [j for j, op in enumerate(ops) if op.mnemonic == 'imul' and 'ptr' in op.op_str]
    require(lines[mul+1] == 'setno sil' and '[rdi + rax*8]' in lines[mul]
            and ops[mul-3].mnemonic == 'jae' and ops[mul-6].mnemonic == 'js', 'checked')
    print('remainder and checked multiplication', hex(ops[magic].address), hex(ops[mul].address))


def trace(blob, base):
    for i in decode(blob, base):
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())


def main():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'node')
    print('RE-007 #3916 risk Linux x86-64 node 115', sha(data))
    print('Python', sys.version.split()[0], 'Capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(sp.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(sp.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    slots = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and not r['r_info_sym']}

    def read(va, size):
        off, = elf.address_offsets(va, size)
        return data[off:off+size]

    def fde(va, size):
        require(text['sh_addr'] <= va < va+size <= text['sh_addr']+text.data_size
                and fdes[va]['end'] == va+size, 'FDE')
        print(hex(va), hex(va+size), hex(next(elf.address_offsets(va))), fdes[va])
        return read(va, size)

    node = fde(START, END-START)
    ops = edges(node, slots)
    print('target', sha(node), len(node), len(ops))
    trace(node, START)
    for site, slot, dest in CALLS:
        print('call', hex(site), hex(slot or 0), hex(dest))
    require(slots[0x646e440] == 0x448ed3 and read(0x646e448, 16) == struct.pack('<QII', 37, 335, 25)
            and read(0x448ed3, 37) == b'l1/src/clearinghouse/oracle/oracle.rs', 'Location')
    print('Location', hex(slots[0x646e440]), read(0x448ed3, 37), read(0x646e448, 16).hex())
    require(slots[0x64e8080] == START, 'batch GOT')
    for start, end, site in [(0x2d193f0, 0x2d1a310, 0x2d194e5), (0x5180e40, 0x5181d9f, 0x5180f32)]:
        caller = fde(start, end-start)
        ins = {i.address: i for i in decode(caller, start)}
        call = ins[site]
        require(call.bytes[:2] == b'\xff\x15' and site+6+call.disp == 0x64e8080
                and ins[site-26].bytes.hex() == '48890424', 'caller')
        trace(caller[site-82-start:site+6-start], site-82)

    flip, reject = tier['flip'], tier['reject']
    for site, slot, _ in CALLS:
        reject('calls', edges, flip(node, site-START+(2 if slot else 1)), slots)
    reject('literal', edges, flip(node, 0x38bbcd3-START), slots)
    reject('partial decode', edges, node[:-1], slots)
    for pc, delta in [(0x38bb9f9, 2), (0x38bbb06, 0), (0x38bbb15, 0),
                      (0x38bbb23, 2), (0x38bbbc5, 1), (0x38bbcae, 2), (0x38bbccb, 0)]:
        reject('route '+hex(pc), edges, flip(node, pc-START+delta), slots)
    print('rejected 9 call operand changes, Location change, truncation and 7 route mutations')
    arithmetic(node, START)

    require(sha(LOCK.read_bytes()) == 'ce244d819a20d67fd5d4a02ec93391ee8b46885c266eaf33bb54a42dbdd894c3',
            'lockfile')
    cargo = ['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release', '-j', '4',
             '--manifest-path', str(LOCK.with_name('Cargo.toml')), '--target-dir', 'work/risk-oracle-batch/target']
    print(' '.join(cargo), sha(LOCK.read_bytes()))
    result = sp.run(cargo, text=True, capture_output=True)
    require(result.returncode == 0, result.stderr)
    source = (HERE/'batch.rs').read_text()
    print(FLAGS, sha(source.encode()))
    functions = build(source)
    require(functions == build(source), 'repeat')
    body, rels, rules = functions['batch']
    target_rules = seq['frames'](sp.check_output(['readelf', '-wF', NODE], text=True), START, len(node))
    print('two builds equal', len(body), sha(body), 'target', len(node), sha(node))
    require(len(body) != len(node) and rules != target_rules, 'unmatched')
    trace(body, 0)
    arithmetic(body, 0)
    for off, kind, label, addend in rels:
        print('RELA', hex(off), kind, label, addend)
    search, evaluate, insert, location, alert, free, drop, again, resume, panic = [r[2] for r in rels]
    require('binary_search_by' in search and 'evaluate' in evaluate and '6insert17h' in insert
            and 'data.rel.ro' in location and alert == 'alert' and free == again == '_rjem_sdallocx'
            and '4drop17h' in drop and resume == '_Unwind_Resume' and 'panic_in_cleanup' in panic, 'roles')
    wrapper, [(offset, _, entry, _)], _ = functions[insert]
    require('12insert_entry' in entry, 'entry')
    print('out-of-line insert', len(wrapper), sha(wrapper), 'entry relocation', offset)
    trace(wrapper, 0)
    trial_flags = ['-Cllvm-args=-import-instr-limit=140', '-Cllvm-args=-inline-cold-callsite-threshold=320']
    trial, fields, _ = build(source, trial_flags)['batch']
    print('alternate build', trial_flags, len(trial), sha(trial))
    for row in fields:
        print('alternate RELA', *row)
    require(len(trial) != len(node) and any('search_tree' in r[2] for r in fields)
            and any('insert_entry' in r[2] for r in fields), 'alternate')
    unchecked = source.replace('i64::try_from(mark).ok()?.checked_mul(*scale.get(i)?)',
                               'Some(i64::try_from(mark).ok()?.wrapping_mul(*scale.get(i)?))')
    control = build(unchecked)['batch'][0]
    require(not any(i.mnemonic == 'setno' for i in decode(control, 0)), 'overflow control')
    print('wrapping product loses SETNO', len(control), sha(control))
    helpers = {}
    for label, va, length, raw_count, residual in [
            (search, 0x45547e0, 289, 289, []), (entry, 0x370c9e0, 267, 243, []),
            (drop, 0x38edac0, 849, 811, [67, 68, 69, 70, 72, 73, 74, 500, 501, 502, 503, 505, 506, 507])]:
        target = fde(va, length)
        built, fields, _ = functions[label]
        mask = {j for off, *_ in fields for j in range(off, off+4)}
        diff = [j for j, (a, b) in enumerate(zip(target, built)) if a != b]
        require(len(built) == length and length-len(diff) == raw_count
                and sorted(set(diff)-mask) == residual, 'helper comparison')
        print(hex(va), 'raw', raw_count, '/', length, 'RELA bytes', len(mask), 'residual', residual)
        for off, typ, sym, _ in fields:
            addr = va+off+4+struct.unpack_from('<i', target, off)[0]
            print('helper RELA', off, typ, sym, hex(addr), hex(slots.get(addr, 0)))
        helpers[hex(va)] = dict(target=sha(target), source=sha(built), length=length, raw=raw_count,
                                differences=diff, outside_relocations=residual, relocations=fields)
    with tempfile.TemporaryDirectory(dir='work') as d:
        exe = Path(d)/'controls'
        sp.run(['rustc', '+1.95.0', '--edition=2021', '--test', HERE/'batch.rs', '-o', exe], check=True)
        test = sp.check_output([exe, '--test-threads', '1'], text=True)
        require('2 passed' in test, 'controls')
        print(test.split('finished in')[0].strip())
    record = dict(target_sha256=tier['SHA'], start=START, end=END, target_body_sha256=sha(node),
                  source_length=len(body), source_body_sha256=sha(body), status='extent-mismatch',
                  target_calls=CALLS, object_relocations=rels, source_cfi=rules,
                  target_cfi=target_rules, helper_comparisons=helpers)
    for name, blob in [('batch.bin', body), ('records.json', (json.dumps(record, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
        print(name, sha(blob))


if __name__ == '__main__':
    main()
