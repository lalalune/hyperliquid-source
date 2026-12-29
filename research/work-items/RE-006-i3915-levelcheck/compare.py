"""MIT. RE-006 #3915. Build and compare only the #115 level self-check offline."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT)
SHARD = ROOT / 'research/byte-windows/ob-levelcheck.json'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
import unwind_compare_115 as uw
from unwind_compare_115 import require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x518f240, 0x518f82b
TRIPLE = 'x86_64-unknown-linux-gnu'
RUST = ['rustc', '+1.95.0', '--edition=2024', '--target=' + TRIPLE, '-O', '-Coverflow-checks=yes']
LIB = RUST + ['--crate-name=level_check', '--crate-type=rlib', '-Ccodegen-units=16']
SIGNATURE = '11check_level17h'
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(img, section, va, n):
    off = img._offset(section, va)
    require(img._offset(section, va+n-1) == off+n-1, 'noncontiguous mapping')
    return img.data[off:off+n]


def instructions(img, start):
    size = img.fdes[start]['end'] - start
    body = read(img, '.text', start, size)
    rows = {i.address: i for i in MD.disasm(body, start)}
    require(sum(i.size for i in rows.values()) == size, f'incomplete decode at {start:#x}')
    return rows


def witnesses(img):
    # The Level::modify_order_sz and BTreeMap::Iter::next_back FDEs share
    # the panic records with this check. Do not read any subject operand here.
    refs = {}
    for parent, sites in [
        (0x5192060, [0x51921ff, 0x5192206, 0x519220d, 0x519221e]),
        (0x514e680, [0x514e916, 0x514e91d, 0x514e925, 0x514e92c]),
    ]:
        ins = instructions(img, parent)
        require(img.fdes[parent]['end'] <= START or parent >= END, 'subject as witness')
        for site in sites:
            i = ins[site]
            require(i.mnemonic in ('lea', 'call') and i.disp_size == 4 and 'rip' in i.op_str,
                    'expected RIP-relative witness')
            refs[site] = (i.address + i.size + i.disp, 2 if i.mnemonic == 'lea' else 9)
    return refs


def caller_sites(img):
    direct = []
    for va, sites in [(0x58e74c0, [0x58e86db, 0x58e887e]), (0x58e8970, [0x58e9b8b, 0x58e9d2e])]:
        ins = instructions(img, va)
        require([s for s, i in ins.items() if i.mnemonic == 'call' and i.bytes[0] == 0xe8
                 and i.operands[0].imm == START] == sites, 'incoming calls')
        for s in sites:
            direct.append(dict(caller=hex(va), site=hex(s), instruction=ins[s].bytes.hex()))
    return direct


def symbol(objects, needle):
    (o, sym, sec, offset, size), = [
        (o, name, sec, offset, size) for o in objects
        for names, sec, offset, size in o.functions() for name in names if needle in name
    ]
    require(offset == 0 and len(o.section(sec)) == size and o.sh[sec][2] & 4 != 0,
            'STT_FUNC must occupy its complete executable section')
    return o, sym, sec


def relocs(o, sec):
    out = []
    for off, (kind, idx, addend) in sorted(o.relocations(sec).items()):
        require(kind in (2, 4, 9) and addend == -4, 'unexpected relocation')
        require(o.section(sec)[off:off+4] == bytes(4), 'nonzero RELA field')
        out.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=o.symbol(idx)))
    return out


def build(out):
    def run(args, cwd=ROOT):
        print('$' if cwd == ROOT else '$ (in $OUT)',
              ' '.join(map(str, args)).replace(str(out), '$OUT').replace(sysroot, '$SYSROOT'), flush=True)
        subprocess.run(args, cwd=cwd, check=True)

    # rust-src installs can expand the compiler's /rustc source prefix to
    # a local path. Map that spelling back before comparing panic records.
    sysroot = subprocess.check_output(RUST[:2] + ['--print', 'sysroot'], text=True).strip()
    rust_src = Path(sysroot) / 'lib/rustlib/src/rust'
    compiler = '59807616e1fa2540724bfbac14d7976d7e4a3860'
    run(LIB + [f'--remap-path-prefix={rust_src}=/rustc/{compiler}',
               '--remap-path-prefix=' + str(REL) + '=l1/src/book', '--out-dir', out, REL / 'level.rs'])
    run(['ar', 'x', 'liblevel_check.rlib'], cwd=out)
    before = [uw.Object(f.read_bytes()) for f in sorted(out.glob('level_check.*.o'))]
    run(RUST + ['--crate-name=cases', '--test', '--extern', f'level_check={out}/liblevel_check.rlib',
                '-Ccodegen-units=2', '-Csave-temps', '-Clto=thin', '--out-dir', out, REL / 'cases.rs'])
    run([out / 'cases', '--test-threads=1'])
    after = [uw.Object(f.read_bytes()) for prefix in ('cases.level_check.', 'cases.core-')
             for f in sorted(out.glob(prefix + '*.rcgu.o'))]
    return before, after


def data_ref(objects, obj, idx):
    # Local section symbol or the cross-CGU definition of a Location static.
    _, _, sec, off, _ = obj.syms[idx]
    if not sec:
        name = obj.symbol(idx)
        (obj, sec, off), = [(o, s, p) for o in objects for n, _, s, p, _ in o.syms if s and o.text(n) == name]
    require(off == 0, 'data symbol not at section start')
    return obj, sec


def relative(img, va):
    # Only a symbol-zero R_X86_64_RELATIVE may supply one of these pointers.
    s = img.secs['.rela.dyn']
    addr, = [a for p, kind, a in struct.iter_unpack('<QQq', img.data[s['offset']:s['offset']+s['size']])
             if p == va and kind == 8]
    return addr


def check_helper(img, objects, name, addr):
    o, sym, sec = symbol(objects, name)
    require(sym == name, 'wrong helper symbol')
    src, rs = o.section(sec), relocs(o, sec)
    tgt = read(img, '.text', addr, img.fdes[addr]['end'] - addr)
    result = bp.compare(src, tgt, rs)
    require(result['relocation_qualified'], f'helper mismatch at {addr:#x}')
    require(uw.cause(o.frame(sec, 0), img.frame(addr)) == 'equal', 'helper unwind')
    return dict(start=hex(addr), symbol=sym, relocations=rs, unwind='equal',
                object_sha256=digest(src), target_sha256=digest(tgt), comparison=result)


def place(img, objects, obj, sec, witnesses_by_site):
    """Use independently witnessed addresses and check the data or helper at each one."""
    built = bytearray(obj.section(sec))
    helpers, placements = {}, []
    rels = sorted(obj.relocations(sec).items())
    for (off, (kind, idx, add)), (site, (dst, expected_kind)) in zip(rels, witnesses_by_site.items(), strict=True):
        require(kind == expected_kind and add == -4, 'witness and object disagree')
        name = obj.symbol(idx)
        pointer = None
        if kind == 9:
            require(read(img, '.got', dst, 8) == bytes(8), 'unexpected GOT contents')
            require(name.endswith(('6result13unwrap_failed', '6option13unwrap_failed')), 'unwrap symbol')
            addr = relative(img, dst)
            pointer = dict(relative_at=hex(dst), addend=hex(addr))
            helper = check_helper(img, objects, name, addr)
            require(helpers.setdefault(name, helper) == helper, 'different GOT referents')
            role = name
        else:
            data_obj, data_sec = data_ref(objects, obj, idx)
            data = data_obj.section(data_sec)
            pointers = data_obj.relocations(data_sec)
            section = '.data.rel.ro' if pointers else '.rodata'
            require(data == read(img, section, dst, len(data)), f'data mismatch at {dst:#x}')
            if not pointers:
                require(data == b'called `Result::unwrap()` on an `Err` value', 'unexpected literal')
                role = data.decode()
            else:
                (at, (pointer_type, nested, delta)), = pointers.items()
                require(pointer_type == 1 and delta == 0, 'expected absolute data pointer')
                addr = relative(img, dst + at)
                pointer = dict(relative_at=hex(dst + at), addend=hex(addr))
                if at == 24:
                    role = data_obj.symbol(nested)
                    require(data == struct.pack('<QQQQ', 0, 0, 1, 0) and '15TryFromIntError' in role,
                            'unexpected Debug vtable')
                    helpers[role] = check_helper(img, objects, role, addr)
                else:
                    require(at == 0 and len(data) == 24, 'unexpected Location layout')
                    n, line, col = struct.unpack_from('<QII', data, 8)
                    paths, path_sec = data_ref(objects, data_obj, nested)
                    path = paths.section(path_sec)[:n]
                    require(path == read(img, '.rodata', addr, n), 'source path mismatch')
                    role = f'{path.decode()}:{line}:{col}'
        placements.append(dict(offset=off, role=role, witness=hex(site), destination=hex(dst), pointer=pointer))
        struct.pack_into('<i', built, off, dst + add - (START + off))
    require(len(helpers) == 3 and len(placements) == 8, 'incomplete bindings')
    return bytes(built), placements, list(helpers.values())


def alternatives(out, target):
    prior = HERE.parent / 'RE-006-node115-level-check-518f240'
    original = (prior / 'bodies.bin').read_bytes()
    saved = json.loads((prior / 'records.json').read_text(encoding="utf-8"))
    require(saved['target_sha256'] == digest(target) and digest(original) == saved['body_sha256']
            and len(original) == saved['size'] == 1499, 'prior mismatch')
    results = [dict(variant='prior packet', length=len(original), sha256=digest(original))]
    source = (HERE / 'level.rs').read_text(encoding="utf-8")
    for name, edits in [
        ('without iterator inline', [('#[inline]\n    fn iter(&self)', 'fn iter(&self)')]),
        ('without cold conversion', [('.inspect_err(negative)', '')]),
        ('stored Reverse field', [('pub priority: u32', 'pub priority: Reverse<u32>'),
                                  ('Reverse(self.priority)', 'self.priority'),
                                  ('Reverse(other.priority)', 'other.priority')]),
    ]:
        text = source
        for old, new in edits:
            require(text.count(old) == 1, 'variant anchor')
            text = text.replace(old, new)
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            path = Path(tmp) / 'level.rs'
            path.write_text(text, encoding="utf-8")
            subprocess.run(LIB + ['--emit=obj', '-Adead_code', '--out-dir', tmp, path], check=True)
            o, _, sec = symbol([uw.Object(f.read_bytes()) for f in Path(tmp).glob('*.o')], SIGNATURE)
            data = o.section(sec)
            entry = dict(variant=name, length=len(data), sha256=digest(data))
            if len(data) == len(target):
                entry['relocations'] = relocs(o, sec)
                result = bp.compare(data, target, entry['relocations'])
                require(not result['relocation_qualified'], 'unexpected variant match')
                entry['comparison'] = result
            results.append(entry)
    return results


def controls(before, placed, target, rows):
    fields = {i for r in rows for i in range(r['offset'], r['offset']+4)}
    require(len(fields) == 32, 'different relocation count')
    for i in range(len(target)):
        bad = bytearray(before)
        bad[i] ^= 1
        r = bp.compare(bad, target, rows)
        require(r['non_relocation_difference_offsets'] == ([] if i in fields else [i]), 'field control')
        bad = bytearray(placed)
        bad[i] ^= 1
        require(bp.compare(bad, target, [])['non_relocation_difference_offsets'] == [i], 'raw control')
    for omitted in rows:
        require(not bp.compare(before, target, [r for r in rows if r != omitted])['relocation_qualified'],
                'missing relocation accepted')
    try:
        bp.compare(before[:-1], target, rows)
    except ValueError:
        pass
    else:
        raise ValueError('truncation accepted')
    return dict(non_field_flips_rejected=len(target)-len(fields), masked_flips=len(fields),
                placed_flips_rejected=len(target), omitted_fields_rejected=len(rows), truncated_rejected=True)


def record(img, before, after, out):
    original, symbol_name, src = symbol(before, SIGNATURE)
    o, sym, sec = symbol(after, SIGNATURE)
    data = o.section(sec)
    rows = relocs(o, sec)
    require(symbol_name == sym and original.section(src) == data and relocs(original, src) == rows,
            'rlib and ThinLTO code or relocations differ')
    links = witnesses(img)
    linked, roles, helpers = place(img, after, o, sec, links)
    require(img.fdes[START]['end'] == END, 'target extent')
    target = read(img, '.text', START, END-START)
    ins = instructions(img, START)
    for i in ins.values():
        if i.mnemonic.startswith('j'):
            require(i.operands[0].imm in ins, 'branch outside the decoded body')
    rip = [a-START+i.disp_offset for a, i in ins.items() if 'rip' in i.op_str]
    require(rip == [r['offset'] for r in rows], 'RIP displacement positions')
    pre, post = bp.compare(data, target, rows), bp.compare(linked, target, [])
    require(pre['relocation_qualified'] and post['raw_equal'], 'level comparison failed')
    frame = img.frame(START)
    base, thin = original.frame(src, 0), o.frame(sec, 0)
    require(uw.cause(base, frame) == 'equal', 'rlib unwind')
    require(uw.cause(thin, frame) == 'padding' and thin['cfa'] == frame['cfa'] + bytes(4),
            'unexpected post-ThinLTO unwind')
    # The runner must retain the whole symbol being tested, including unused arguments.
    runner = uw.Image((out / 'cases').read_bytes())
    entry = runner.symbols[sym]
    tested = runner.body(entry, runner.fdes[entry]['end'] - entry)
    test_cmp = bp.compare(tested, target, rows)
    require(test_cmp['relocation_qualified'], 'test executable changed the level check outside RELA')
    require(uw.cause(runner.frame(entry), thin) == 'equal', 'test executable unwind')
    print('linked Rust test symbol', hex(entry), test_cmp)
    negatives = controls(data, linked, target, rows)
    for first, second in [(0x514e916, 0x514e925), (0x519221e, 0x514e91d)]:
        wrong = links.copy()
        wrong[first], wrong[second] = wrong[second], wrong[first]
        try:
            place(img, after, o, sec, wrong)
        except ValueError as err:
            negatives[f'swap_{first:x}_{second:x}'] = str(err)
        else:
            raise ValueError('wrong binding accepted')
    result = dict(start=START, end=END, source_offset=0, source_body_sha256=digest(data),
                  compiled_symbol=sym, target_body_sha256=digest(target), instruction_count=len(ins),
                  target_file_offset=img._offset('.text', START), calls_from=caller_sites(img),
                  relocations=rows, comparison=pre, placements=roles, placed_sha256=digest(linked),
                  placed_comparison=post, helpers=helpers, controls=negatives,
                  test_non_relocation_bytes=test_cmp['equal_non_relocation_bytes'],
                  unwind=dict(fde=hex(frame['fde']), cie=hex(frame['cie_va']), lsda=hex(frame['lsda_va']),
                              cfa=frame['cfa'].hex(), cie_data=frame['cie'].hex(), lsda_data=frame['lsda'].hex(),
                              sites=frame['sites'], personality=frame['personality'],
                              rlib=uw.cause(base, frame), thin=uw.cause(thin, frame), thin_cfa=thin['cfa'].hex()))
    return data, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='refresh the packet and its one shard')
    options = parser.parse_args()
    require(Path.cwd() == ROOT, 'run from repository root')
    toolchain = subprocess.check_output(RUST[:2] + ['-vV'], text=True)
    require('commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860' in toolchain
            and 'host: '+TRIPLE in toolchain and 'release: 1.95.0' in toolchain, 'unexpected rustc')
    print(HERE.name, SHA, toolchain.rstrip(), 'capstone '+capstone.__version__, sep='\n', flush=True)
    img = uw.load_target()
    require(digest(img.data) == SHA, '#115 digest')
    for attempt in range(2):
        with tempfile.TemporaryDirectory(prefix='levelcheck-') as tmp:
            out = Path(tmp)
            data, row = record(img, *build(out), out)
            if not attempt:
                baseline = data, row
                misses = alternatives(out, img.body(START, END-START))
            else:
                require((data, row) == baseline, 'non-reproducible compilation')
    print('Both builds agree on the body, relocations, placements, unwind and controls.')
    for entry in misses:
        print('counterexample:', entry['variant'], entry['length'], 'B',
              entry.get('comparison', {}).get('non_relocation_difference_offsets', 'extent mismatch'))
    print('unplaced', row['comparison'])
    print('placed', row['placed_comparison'])
    print('negative controls', row['controls'])
    for r in row['placements']:
        print('field', hex(r['offset']), 'witness', r['witness'], '->', r['destination'], r['role'], r['pointer'])
    for h in row['helpers']:
        print('helper', h['start'], h['symbol'], h['comparison'])
    print('unwind', row['unwind'])
    print('callers', row['calls_from'])
    for parent, sites in [(0x58e74c0, [0x58e8235, 0x58e823d, 0x58e824b, 0x58e8255]),
                          (0x5192060, [0x5192071, 0x5192094, 0x51920b1,
                                       0x51921ff, 0x5192206, 0x519220d, 0x519221e]),
                          (0x514e680, [0x514e916, 0x514e91d, 0x514e925, 0x514e92c])]:
        ins = instructions(img, parent)
        for a in sites:
            print(hex(a), ins[a].bytes.hex(), ins[a].mnemonic, ins[a].op_str)
    for a, i in instructions(img, START).items():
        if (a < 0x518f27b or 0x518f5ee <= a <= 0x518f61a or 0x518f6e8 <= a <= 0x518f716
                or 0x518f72c <= a <= 0x518f753 or a >= 0x518f78b):
            print(hex(a), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    # The LLVM module identifier varies with installed rust-src. Keep the
    # original symbols through both builds, resolution, and all comparisons.
    for entry in [row, *misses]:
        for reloc in entry.get('relocations', []):
            name = reloc['symbol']
            base, sep, suffix = name.rpartition('.llvm.')
            if sep and base.startswith('anon.') and suffix.isdecimal():
                print('LLVM local', hex(reloc['offset']), name)
                reloc['symbol'] = base
    records = dict(schema_version=1, work_item=HERE.name, target_sha256=SHA, toolchain=toolchain.splitlines(),
                   prior_and_variants=misses, records=[row])
    path = str(REL / 'records.json')
    window = dict(id='node115-re006-i3915-levelcheck-518f240',
                  label='Level self-check, reverse priority map and signed cursor price (0x518f240)',
                  component='orderbook', target='node115', start=START, end=END,
                  target_body_sha256=row['target_body_sha256'],
                  source=dict(path=str(REL / 'body.bin'), encoding='binary', offset=0,
                              length=len(data), body_sha256=digest(data)),
                  source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete #115 .text FDE, incoming calls, decoded CFG and full Rust STT_FUNC',
                  evidence=path, relocations=dict(path=path, pointer=['records', 0, 'relocations']))
    shard = dict(schema_version=1, windows=[window])
    # A later packet may replace the registered row and keep this one in
    # prior_candidate. Then check the kept row and never overwrite the newer one.
    live = json.loads(SHARD.read_bytes())['windows'] if SHARD.exists() else []
    if any('prior_candidate' in w for w in live):
        for k, w in enumerate(live):
            while w['evidence'] != path and 'prior_candidate' in w:
                old = w['prior_candidate']
                require(all(w[f] == old[f] for f in ('id', 'target', 'start', 'end', 'target_body_sha256')),
                        'replaced row has another extent')
                w = old
            live[k] = w
        require(live == [window], f'changed evidence: {SHARD.name}')
        outputs = []
    else:
        outputs = [(SHARD, shard)]
    for f, content in [(HERE / 'body.bin', data), (HERE / 'records.json', records), *outputs]:
        if isinstance(content, dict):
            content = (json.dumps(content, indent=2, sort_keys=True)+'\n').encode()
        if options.write:
            f.write_bytes(content)
        require(f.read_bytes() == content, f'changed evidence: {f.name}')
    pre, post = row['comparison'], row['placed_comparison']
    print('PASS', hex(START), hex(END), f"unplaced {pre['raw_equal_bytes']}/{len(data)} raw,",
          f"{pre['equal_non_relocation_bytes']}/{pre['non_relocation_bytes']} outside RELA,",
          f"placed {post['raw_equal_bytes']}/{len(data)}")


if __name__ == '__main__':
    main()
