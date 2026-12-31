"""Static withdrawal count investigation. No comparison credit or target execution."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import digest, load_registry, require
from fde_extents import eh_frame_records
PARENT = HERE.parent / 'RE-011-i3917-bridge-signature-trackers'
spec = importlib.util.spec_from_file_location('trackers', PARENT / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
START, END = 0x43523d0, 0x435284e
# All are instruction starts, checked by decoding from their containing FDE.
EDGES = {0x44d7765: (0x44d7210, 0x368acd0),
         0x368b33c: (0x368acd0, START),
         0x4352495: (START, 0x37c5300),
         0x4352653: (START, 0x37ccf90),
         0x4352783: (START, 0x37ccf90),
         0x43525d6: (START, 0x45521d0),
         0x4352716: (START, 0x45521d0),
         0x43526b5: (START, 0x35bd940),
         0x43527ae: (START, 0x35bd940)}
ANCHORS = {
    0x368b341: '483d970800000f8794faffff', # >2199 guard
    0x4352477: '488d4868', # outer row stride 104
    0x43524b3: '803a00bb00000000480f44d8', # optional decision pointer
    0x435262a: '488d4860', # inner row stride 96
    0x4352661: '488b0b483b08752b', # first payload qword
    0x4352669: 'f30f6f4308f30f6f4808660f74c8660f6e4318660f6e5018660f74d0660fdbd1660fd7c23dffff00007441',
    0x43526d5: '31c04901c40f830dffffff', # matching decision contributes zero
    0x43525db: '4885c00f94c00fb6c04901c40f8247020000', # deque hit count
    0x43526ba: '0fb68424a800000034010fb6c04901c40f831dffffff', # tree hit count
    0x43527e0: '4d39e6725c', # count cannot exceed iterator length
    0x43527e5: '4c8b7424484d01e64c89f048c7c1ffffffff480f42c14c0f42f0', # saturating sum
}


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('negative control accepted')


def edge(data, pc, dest):
    require(len(data) == 5 and data[0] == 0xe8 and
            pc + 5 + struct.unpack_from('<i', data, 1)[0] == dest, 'redirected call')


def build(directory, outlined):
    probe = directory / 'probe'
    shutil.copytree(PARENT / 'probe', probe, ignore=shutil.ignore_patterns('target'))
    shutil.copyfile(HERE / 'count_tests.rs', probe / 'src/count_tests.rs')
    main_rs = probe / 'src/main.rs'
    main_rs.write_text(main_rs.read_text() + '\n#[cfg(test)] mod count_tests;\n')
    if outlined:
        path = probe / 'base/src/lib.rs'
        source = path.read_text()
        require(source.count('Self::Large(rows) => rows.next(),') == 1, 'patch context')
        path.write_text(source.replace('Self::Large(rows) => rows.next(),',
                                       'Self::Large(rows) => tree_next(rows),') +
                        '\n' + (HERE / 'tree_next.rs').read_text())
    command = ['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
               '--manifest-path', str(probe / 'Cargo.toml'), '--target-dir', str(directory / 'target')]
    print('BUILD', 'outlined' if outlined else 'original', ' '.join(command), flush=True)
    subprocess.run(command, check=True)
    subprocess.run(['cargo', '+1.95.0', 'test', '--offline', '--locked',
                    '--manifest-path', str(probe / 'Cargo.toml'),
                    '--target-dir', str(directory / 'target')], check=True)
    raw = (directory / 'target/release/signature_pair_probe').read_bytes()
    secs = v.sections(raw)
    symbols = v.symbols(raw, secs)
    caller, = [a for a, (name, _) in symbols.items() if name == 'a368acd0']
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    counts = []
    for i in decoder.disasm(v.read(raw, secs, caller, symbols[caller][1]), caller):
        if i.mnemonic == 'call' and i.op_str.startswith('0x'):
            dest = int(i.op_str, 16)
            if dest in symbols and symbols[dest][0] == '_ZN4base6SatSum7sat_sum':
                counts.append((i.address - caller, dest))
    (site, address), = counts
    body = v.read(raw, secs, address, symbols[address][1])
    # Record all direct call meanings; resolve from this build's actual symbols.
    calls = []
    assembly = []
    for i in decoder.disasm(body, address):
        assembly.append(f'{i.address-address:#06x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
        if i.mnemonic == 'call' and i.op_str.startswith('0x'):
            dest = int(i.op_str, 16)
            calls.append([i.address-address, symbols.get(dest, ('unresolved', 0))[0]])
    return body, dict(size=len(body), sha256=digest(body), caller_site_offset=site,
                     direct_calls=calls), '\n'.join(assembly) + '\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == v.SHA, 'wrong artifact')
    secs = v.sections(raw)
    bounds = {f['start']: f['end'] for f in eh_frame_records(raw, secs)[1]}
    require(bounds[START] == END, 'FDE extent')
    read = lambda a, n: v.read(raw, secs, a, n)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    owners = {a: {i.address for i in decoder.disasm(read(a, bounds[a]-a), a)}
              for a in {START, 0x368acd0, 0x44d7210}}
    rejected_count = 0
    for pc, (owner, dest) in EDGES.items():
        require(pc in owners[owner] and dest in bounds, 'call boundary')
        code = read(pc, 5)
        edge(code, pc, dest)
        other = START if dest != START else 0x37c5300
        rejected(edge, b'\xe8' + struct.pack('<i', other-pc-5), pc, dest)
        rejected_count += 1
        print(f'EDGE {pc:#x} {code.hex()} -> {dest:#x}')
    for pc, text in ANCHORS.items():
        want = bytes.fromhex(text)
        require(any(pc in addresses for addresses in owners.values()), 'anchor boundary')
        require(read(pc, len(want)) == want, f'anchor {pc:#x}')
        for offset in range(len(want)):
            bad = bytearray(want)
            bad[offset] ^= 1
            rejected(lambda b: require(b == want, 'anchor corruption'), bad)
            rejected_count += 1
        print(f'ANCHOR {pc:#x} {text}')
    wins = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'
            and w['start'] < END and START < w['end']]
    require(not wins, 'target acquired comparison; review scope before repeating')
    outputs = {}
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as temporary:
        tmp = Path(temporary)
        for outlined, name in [(False, 'original'), (True, 'outlined')]:
            first = build(tmp / (name+'-a'), outlined)
            second = build(tmp / (name+'-b'), outlined)
            require(first == second, 'two-build drift')
            body, record, assembly = first
            require(len(body) != END-START, 'extent now agrees; perform full relocation review')
            outputs[name] = record
            files = {name+'.bin': body, name+'.asm': assembly.encode()}
            for filename, content in files.items():
                if args.write:
                    (HERE / filename).write_bytes(content)
                require((HERE / filename).read_bytes() == content, 'build artifact drift')
    # No registry mutation occurs; repeat the interval test after the builds.
    require(not [w for w in load_registry(ROOT)['windows'] if w['target']=='node115'
                 and w['start'] < END and START < w['end']], 'overlap after builds')
    target = read(START, END-START)
    report = dict(target_sha256=v.SHA, start=hex(START), end=hex(END), size=len(target),
                  target_body_sha256=digest(target), candidates=outputs,
                  rejected_controls=rejected_count, new_windows=0, identity_gate=False)
    content = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    if args.write:
        (HERE / 'records.json').write_bytes(content)
    require((HERE / 'records.json').read_bytes() == content, 'record drift')
    print(json.dumps(report, indent=2, sort_keys=True))

if __name__ == '__main__':
    main()
