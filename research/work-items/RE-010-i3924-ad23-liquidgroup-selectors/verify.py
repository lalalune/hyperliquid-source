"""RE-010 #3924. Compile and bind Liquidate selector windows to static Linux node #115."""
import argparse
import importlib.metadata
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-010-i3924-ad23-liquidgroup'
SHARD = ROOT / 'research/byte-windows/action-dispatch-ad23-liquidgroup-selectors.json'
sys.path.insert(0, str(BASE))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load('group_analysis', BASE / 'verify.py')
u, need, sha = v.unwind, v.need, v.sha
compare = v.byte_progress.compare
LAYOUTS = ('central',)
OFFSETS = {
    'central': (104, 665, 784, 1144, 1476, 1530, 1616, 1622, 1639, 1647, 1653),
    'timed': (102, 164, 1404, 1468, 1695, 1735, 1741, 1750, 1756, 1765, 1771, 1780, 1786, 1809, 1817, 1823),
}
OFFSETS['recording'] = OFFSETS['timed']
SYMBOLS = {
    'classify': r'_ZN6opaque7resolve13asset_46aac0017h[0-9a-f]{16}E',
    'advance': r'_ZN108_.*btree\.\.map\.\.Iter.*Iterator\$GT\$4next17h[0-9a-f]{16}E',
    'vacant': r'_ZN5alloc11collections5btree3map5entry28VacantEntry.*12insert_entry17h[0-9a-f]{16}E',
    'insert': r'_ZN5alloc11collections5btree3map25BTreeMap.*6insert17h[0-9a-f]{16}E',
    'drop': r'_ZN99_.*btree\.\.map\.\.BTreeMap.*Drop.*4drop17h[0-9a-f]{16}E',
    'location': r'anon\.[0-9a-f]{32}\.\d+\.llvm\.\d+',
    'unwrap': r'_RNvNtCs\w+_4core6option13unwrap_failed',
    'resume': r'_Unwind_Resume',
    'panic': r'_RNvNtCs\w+_4core9panicking16panic_in_cleanup',
}
FLAGS = ['--crate-type=bin', '-Cembed-bitcode=yes', '-Clto=thin']
LINK = ['--emit=link', '-Csave-temps', '-Clink-arg=-Wl,--emit-relocs']
TRACE = 'eb5928efb52c5cfa0b36398b6f777bc65e831584ec5e72b406e2cd0f97a4b718'
PRIOR = '191938c3d699b6aabb146a67fdc1ec63840fa7603736b5f53e3c84a26781d8c7'


def plain(data):
    return json.loads(json.dumps(data, default=bytes.hex, sort_keys=True))


def frame(record):
    return {k: record[k] for k in (*u.FIELDS, 'sites', 'filters')}


def classifier(td, rust):
    # Keep the B19 opaque lookup stub, preserving its full metadata pointer across ThinLTO.
    err = (v.LIB/'err.rs').read_text()
    need(err.count('TooMany(*const ())') == 1, 'length storage')
    err = err.replace('TooMany(*const ())', 'TooMany(std::mem::MaybeUninit<*const ()>)')
    (td/'opaque_err.rs').write_text(err)
    source = (v.B19/'resolve.rs').read_text()
    need(source.count('black_box((id, meta.spot_infos.len()));') == 1, 'spot lookup boundary')
    source = source.replace('black_box((id, meta.spot_infos.len()));', 'black_box((id, meta));')
    (td/'resolve.rs').write_text(source)
    lib = (v.LIB/'lib.rs').read_text().replace('../../', str(v.LIB)+'/../../')
    lib = lib.replace('pub mod err;', '#[path="opaque_err.rs"] pub mod err;')
    lib, count = re.subn(r'(?m)^#\[path = ".*/resolve\.rs"\]$', '#[path="resolve.rs"]', lib)
    need(count == 1, 'classifier path')
    (td/'opaque.rs').write_text(lib)
    subprocess.run([*rust, *v.CLASSIFIER], cwd=td, check=True)
    return sha(err.encode())


def build(td, layout, alloc, mode, replay=None):
    td.mkdir()
    rust = [*v.RUST, f'--remap-path-prefix={td}=/probe', f'--remap-path-prefix={ROOT}=/repository']
    err = v.classifier(td, rust) if mode == 'length' else classifier(td, rust)
    selector = [*rust, *v.FLAGS, '--cfg', layout, str(HERE/'groups.rs')]
    args = [*selector, *FLAGS, *alloc, '-Cllvm-args=--inline-threshold='+str(v.INLINE[layout])]
    if mode != 'control':
        args.append(v.PHI)
    subprocess.run([*args, *(LINK if mode in ('link', 'length') else ['--emit=obj'])], check=True, cwd=td)
    obj, helpers = v.extract(td, layout, mode == 'control')
    if replay is not None:
        subprocess.run([*selector, '--cfg', 'replay', '-o', 'replay'], check=True, cwd=td)
        tests = ''.join(map(v.input_line, v.cases()))
        actual = subprocess.check_output(['./replay'], cwd=td, input=tests, text=True)
        need(actual == replay, 'Rust differential '+layout)
    return obj, helpers, err


def validate(layout, fields):
    edges = v.CENTRAL if layout == 'central' else v.OUTER
    for row, offset, (role, kind, ref) in zip(fields, OFFSETS[layout], edges, strict=True):
        need((row['offset'], row['kind'], row['width'], row['addend'], row['destination']) ==
             (offset, kind, 4, -4, ref), 'relocation shape')
        need(row['role'] == role and re.fullmatch(SYMBOLS[role], row['symbol']), 'relocation symbol')
        if role == 'location':
            need(row['location'] == [v.NAV, *v.LOCATIONS[ref]], 'object location')


def bind(layout, fields, target):
    rows = []
    for field, observed in zip(fields, target['fields'], strict=True):
        need((field['offset'], field['kind']) == (observed['offset'], observed['kind']), 'operand alignment')
        rows.append(dict(**field, role=observed['role'], destination=int(observed['target'], 16)))
    validate(layout, rows)
    return rows


def place(code, start, fields):
    data = bytearray(code)
    for row in fields:
        i = row['offset']
        need(data[i:i+4] == bytes(4), 'unexpected RELA placeholder')
        struct.pack_into('<i', data, i, row['destination'] + row['addend'] - (start+i))
    return bytes(data)


def controls(layout, code, start, fields, target):
    placed = place(code, start, fields)
    need(placed == target, 'conditional placement')
    for i in range(len(code)):
        changed = v.flip(target, i)
        need(not (compare(code, changed, fields)['relocation_qualified'] and changed == placed),
             'target mutation')
    keys = ('offset', 'kind', 'width', 'addend', 'symbol', 'destination', 'role')
    for i, field in enumerate(fields):
        for key in keys:
            orig = field[key]
            changed = fields.copy()
            changed[i] = {**field, key: orig+'!' if isinstance(orig, str) else orig+1}
            v.reject(validate, layout, changed)
        v.reject(validate, layout, fields[:i]+fields[i+1:])
    return dict(placed_sha256=sha(placed), mutated_bytes=len(code),
                altered_fields=len(keys)*len(fields), removed_fields=len(fields))


def read(elf, va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def jump_slot(elf, address):
    stub = read(elf, address, 6)
    need(stub[:2] == b'\xff\x25', 'PLT jump')
    slot = v.dest(stub, address, 2)
    table = elf.get_section_by_name('.rela.plt')
    row, = (r for r in table.iter_relocations() if r['r_offset'] == slot)
    symbol = elf.get_section(table['sh_link']).get_symbol(row['r_info_sym'])
    need(row['r_info_type'] == 7 and row['r_addend'] == 0 and symbol.name == '_Unwind_Resume', 'jump slot')
    return slot


def location(elf, rels, addr, role):
    ptr, size, line, col = struct.unpack('<QQII', read(elf, addr, 24))
    path = ('/rustc/'+v.REV+'/'+v.NAV).encode()
    need((ptr, size, line, col) == (0, len(path), *v.LOCATIONS[role]), 'Location record')
    need(read(elf, rels[addr], size) == path, 'navigation source')
    return dict(path=path.decode(), address=rels[addr], line=line, column=col)


def helper(link, node, rels, addr, va, n):
    target_n = node.fdes[va]['end']-va
    need(link.fdes[addr]['end'] == addr+n, 'linked helper extent')
    fields = [dict(offset=a-addr, kind=r['r_info_type'], addend=r['r_addend'], width=4)
              for a, r in sorted(rels.items()) if addr <= a < addr+n]
    code, target = link.body(addr, n), node.body(va, target_n)
    result = compare(code, target, fields) if n == target_n else dict(
        relocation_qualified=False, reason='unequal FDE lengths')
    return dict(start=addr, size=n, target_start=va, target_size=target_n, raw_hex=code.hex(),
                target_hex=target.hex(), relocations=fields, comparison=result,
                unwind=u.cause(link.frame(addr), node.frame(va)))


def linked(path, node, image, obj, fields, length_only=False):
    name, code, _, obj_frame = obj
    link = u.Image(path.read_bytes())
    elf = ELFFile(io.BytesIO(link.data))
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    rels = {row['r_offset']: row for row in table.iter_relocations()}
    need(len(rels) == table.num_relocations(), 'duplicate link relocation')
    slots = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and not r['r_info_sym']}
    sym, = symbols.get_symbol_by_name(name)
    start = sym['st_value']
    need(sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == len(code) and
         link.fdes[start]['end'] == start+len(code), 'linked selector extent')
    body = link.body(start, len(code))
    need(compare(body, code, fields)['relocation_qualified'], 'object-to-link drift')
    need(frame(obj_frame) == frame(link.frame(start)), 'linked frame')
    need(sorted(a-start for a in rels if start <= a < start+len(code)) == [f['offset'] for f in fields],
         'unexpected linked operands')
    bindings, helpers = [], {}
    for f in fields:
        off, kind, role, ref = f['offset'], f['kind'], f['role'], f['destination']
        rel = rels[start+off]
        s = symbols.get_symbol(rel['r_info_sym'])
        need((s.name, rel['r_info_type'], rel['r_addend']) == (f['symbol'], kind, f['addend']), 'link binding')
        dest = v.dest(body, start, off)
        operand = dict(offset=off, linked_destination=dest, symbol_value=s['st_value'])
        if role == 'resume':
            need(not s['st_size'] and s['st_shndx'] == 'SHN_UNDEF', 'external unwind')
            operand['jump_slot'] = jump_slot(elf, dest)
        elif role == 'location':
            need(dest == s['st_value'] and s['st_size'] == 24, 'Location symbol')
            operand['location'] = location(elf, slots, dest, ref)
            with v.X.BINARY.open('rb') as stream:
                operand['target_location'] = location(ELFFile(stream), image.relative(), ref, ref)
        else:
            va = v.GOT[ref] if kind == 9 else ref
            value = slots[dest] if kind == 9 else dest
            need(value == s['st_value'] and s['st_info']['type'] == 'STT_FUNC', 'helper symbol')
            key = hex(va)
            if key not in helpers:
                helpers[key] = helper(link, node, rels, value, va, s['st_size'])
            need(helpers[key]['start'] == value, 'alias drift')
        bindings.append(operand)
    for key, h in helpers.items():
        if length_only and key == '0x46aac00':
            need((h['size'], h['target_size']) == (565,558) and not h['comparison']['relocation_qualified'],
                 'length-only classifier control')
        elif key in ('0x24722c0', '0x5242f10'):
            need(len(h['comparison']['non_relocation_difference_offsets']) == 14, 'drop control')
        else:
            need(h['comparison']['relocation_qualified'] and h['unwind'] == 'equal', 'linked helper '+key)
    return dict(start=start, raw_hex=body.hex(), bindings=bindings, helpers=helpers,
                frame=frame(link.frame(start)))


def matching_fdes(node, size, code, fields):
    candidates = sorted(start for start, desc in node.fdes.items() if desc['end'] == start+size)
    same = [a for a in candidates if compare(code, node.body(a, size), fields)['relocation_qualified']]
    return dict(candidates=candidates, matched=same)


def verify_layout(tmp, layout, alloc, node, img, native, vectors, replay, source_offset):
    start, n, _ = v.SELECTORS[layout]
    target = v.body(img, start)
    obj, helpers, error_hash = build(tmp/(layout+'-link'), layout, alloc, 'link', replay)
    second = build(tmp/(layout+'-repeat'), layout, alloc, 'object')
    need(second == (obj, helpers, error_hash), 'the independent Rust objects disagree')
    name, code, relocations, obj_frame = obj
    fields = bind(layout, relocations, native)
    need(len(code) == n == len(target), 'FDE extent drift')
    metrics = compare(code, target, fields)
    need(metrics['relocation_qualified'], 'selector differs outside its object relocations')
    need(frame(obj_frame) == frame(node.frame(start)), 'node unwind record')
    trials = controls(layout, code, start, fields, target)
    matches = matching_fdes(node, n, code, fields)
    need(matches['matched'] == [start], 'selector identity')
    link = linked(tmp/(layout+'-link')/'groups', node, img, obj, fields)
    negative = None
    if layout == 'central':
        td = tmp/'length-only'
        alt, _, _ = build(td, layout, alloc, 'length')
        alt_fields = bind(layout, alt[2], native)
        need(alt[1] == code, 'length-only selector code drift')
        negative = linked(td/'groups', node, img, alt, alt_fields, length_only=True)['helpers']['0x46aac00']
        print('Length-only metadata probe changes classifier length from 558 to', negative['size'])
    direct = {hex(addr):v.helper_compare(img, node, addr, h) for addr,h in helpers.items()}
    for ref, h in direct.items():
        linked_helper = link['helpers'][ref]
        need(compare(bytes.fromhex(h['raw_hex']), bytes.fromhex(linked_helper['raw_hex']),
                     h['fields'])['relocation_qualified'], 'object helper to linked helper')
    control, _, _ = build(tmp/(layout+'-control'), layout, alloc, 'control')
    default = v.compare_result(control, native, node.frame(start), baseline=True)
    need(not default['metrics']['relocation_qualified'], 'default PHI unexpectedly matched')
    print(layout, hex(start), 'to', hex(start+n), 'raw', metrics['raw_equal_bytes'], '/', n,
          'outside', len(fields), 'RELA fields', metrics['equal_non_relocation_bytes'], '/',
          metrics['non_relocation_bytes'])
    print('Verified symbol bindings, linked operands, full frames and placement of', n, 'bytes.')
    print('Unique among', len(matches['candidates']), 'same-length FDEs. Independent builds agree.')
    print('Rejected', n, 'changed bytes,', trials['altered_fields'], 'changed fields,',
          len(fields), 'missing fields and default PHI build of', default['length'], 'bytes.')
    print('Rust differential', len(vectors['cases']), 'cases. Static interpreter mutations',
          len(vectors['mutations']), 'detected.')
    for ref, h in link['helpers'].items():
        result = h['comparison']
        print('Direct helper', ref, 'sizes', h['size'], h['target_size'], 'qualifies',
              result['relocation_qualified'], 'unwind', h['unwind'])
    record = dict(layout=layout, start=start, end=start+n, target_body_sha256=sha(target),
                  source_offset=source_offset, source_body_sha256=sha(code), symbol=name, relocations=fields,
                  target=native, target_frame=frame(node.frame(start)), object_frame=frame(obj_frame),
                  comparison=metrics, placement_controls=trials, same_size_fdes=matches,
                  direct_helpers=direct, linked=link, default_phi_control=default,
                  rust_replay=dict(cases=len(vectors['cases']), trace_sha256=sha(replay.encode())),
                  opaque_error_sha256=error_hash, length_only_classifier_control=negative)
    return record, code


def verify():
    need(sha((BASE/'trace.py').read_bytes()) == TRACE, 'frozen trace implementation')
    old = (BASE/'evidence.json').read_bytes()
    need(sha(old) == PRIOR, 'frozen evidence')
    previous = v.byte_progress.loads_evidence(old)
    img = v.load_image()
    helpers = v.check_image(img)
    need(v.SHA == u.SHA256 == previous['target_sha256'], 'node #115 digest')
    statics = v.referents(img)
    targets = {name:v.native(img, name) for name in v.SELECTORS}
    node = u.Image(img.blob, u.TARGET_NAMES)
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    need(v.REV in version and 'host: x86_64-unknown-linux-gnu' in version, 'native x86-64 Linux rustc')
    versions = dict(rustc=version, python=sys.version.split()[0],
                    capstone=importlib.metadata.version('capstone'),
                    pyelftools=importlib.metadata.version('pyelftools'))
    files = [BASE/'evidence.json', HERE/'groups.rs', HERE/'verify.py', ROOT/'tools/byte_progress.py']
    files.extend(ROOT/name for name in previous['sources'])
    inputs = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files}
    # Both snapshots are rebuilt independently. The integration map adds clear and pop_first.
    accepted = {
        'src/node115-base/src/l1_map.rs': [
            '92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2',
            '58b0a77b87d5cbdcbfb3f8f8412b5c1dbb7eebf6d69278c8fc775e26cd9a41e4'],
        'tools/byte_progress.py': [
            'a29e766ea5a54284e84f0ce173593f92564bb27319b6037d627f9d174b18570f',
            '47d46555eb6ba96faa3517831b33989fe6317d57f08cae1dbf04432791f73d7f'],
    }
    for path, known in accepted.items():
        need(inputs.pop(path) in known, 'unrecognized input '+path)
    print('RE-010 #3924 Liquidate group selectors, Linux x86-64 node #115', v.SHA)
    print(version.rstrip())
    print('Python', versions['python'], 'Capstone', versions['capstone'], 'pyelftools', versions['pyelftools'])
    print('Captured code read statically. Executed only the independent Rust replay.')
    print('Verified three arm-10 callers. Rejected nine router and',
          sum(len(t['fields']) for t in targets.values()), 'operand mutations.')
    traces, replays = v.run_cases(img)
    need(plain(traces) == previous['traces'], 'interpreter drift from retained vectors')
    print('Rechecked', sum(len(t['cases']) for t in traces.values()), 'selector cases and',
          sum(sum(len(r) for r in t['routed_steps'].values()) for t in traces.values()),
          'routed cases against frozen traces.')
    data = dict(release=115, target_sha256=v.SHA, inputs=inputs, allowed_inputs=accepted, versions=versions,
                statics=statics, helper_fdes=helpers, flags=FLAGS, selector=v.FLAGS, rust=v.RUST, phi=v.PHI,
                inline_thresholds={k:v.INLINE[k] for k in LAYOUTS}, linker=LINK, classifier=v.CLASSIFIER,
                dependencies=v.CARGO, records=[])
    raw = bytearray()
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR', ROOT/'work')) as temp:
        tmp = Path(temp).resolve()
        alloc = v.dependencies(tmp)
        for layout in LAYOUTS:
            rec, code = verify_layout(tmp, layout, alloc, node, img, targets[layout], traces[layout],
                                      replays[layout], len(raw))
            raw.extend(code)
            data['records'].append(rec)
    return data, bytes(raw)


def registry(data):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence = prefix+'/records.json'
    windows = []
    for i, rec in enumerate(data['records']):
        start, end = rec['start'], rec['end']
        windows.append(dict(
            id=f'node115-i3924-ad23-liquidgroup-{start:x}',
            label=f"Liquidate asset group selector ({rec['layout']} arm 10)",
            component='action-dispatch', target='node115', start=start, end=end,
            source_kind='first-party clean-room rebuild', target_body_sha256=rec['target_body_sha256'],
            evidence=evidence, boundary_basis='Complete #115 FDE and equal Rust STT_FUNC, CIE, CFA and LSDA',
            source=dict(path=prefix+'/rebuilt.hex', encoding='hex', offset=rec['source_offset'],
                        length=end-start, body_sha256=rec['source_body_sha256']),
            relocations=dict(path=evidence, pointer=['records',i,'relocations'])))
    return dict(schema_version=1, windows=windows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, help='write fresh evidence to a scratch directory')
    out = parser.parse_args().out
    if out:
        need(out.resolve().is_relative_to(ROOT/'work'), 'output directory must be under work')
        out.mkdir(parents=True, exist_ok=True)
    records, raw = verify()
    outputs = {HERE/'records.json':json.dumps(records, sort_keys=True, indent=2, default=bytes.hex),
               HERE/'rebuilt.hex':raw.hex(), SHARD:json.dumps(registry(records), indent=2, sort_keys=True)}
    for path, text in outputs.items():
        data = (text+'\n').encode()
        if out:
            (out/path.name).write_bytes(data)
        else:
            need(path.read_bytes() == data, 'evidence drift '+path.name)
        print(path.name, sha(data))


if __name__ == '__main__':
    main()
