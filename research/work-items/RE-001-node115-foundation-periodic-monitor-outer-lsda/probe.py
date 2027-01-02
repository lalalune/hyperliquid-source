"""Rebuild narrow outer-poll probes offline; never execute target or candidate binaries."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
PACKET = ROOT / 'research/work-items/RE-001-node115-foundation-periodic-monitor'
ALLOCATOR_DEPS = None
TOKIO_DEPS = None
OUT_ROOT = ROOT / 'work/outer-lsda-probes'
OLD = 'drop(std::thread::spawn(check.clone()));'
HELPER = '''#[inline(always)]
fn detach(handle: std::thread::JoinHandle<()>) {
    drop(handle);
}

'''
VARIANTS = {
    'helper': (OLD, 'detach(std::thread::spawn(check.clone()));', HELPER),
    'block': (OLD, '{\n                std::thread::spawn(check.clone());\n            }', ''),
    'match': (OLD, 'match std::thread::spawn(check.clone()) {\n                handle => drop(handle),\n            }', ''),
    'await_binding': ('wait(600.0, timer).await;', 'let delay = wait(600.0, timer);\n            delay.await;', ''),
}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def one(pattern, directory):
    hits = list(directory.glob(pattern))
    if not (len(hits) == 1):
        raise AssertionError((pattern, hits))
    return str(hits[0])


def build(variant):
    out = OUT_ROOT / variant / 'out'
    # A caller may already have captures at this path. Use a fresh directory.
    out.parent.mkdir(parents=True)
    out.mkdir()
    shutil.copy2(PACKET / 'driver.rs', out / 'driver.rs')
    shutil.copy2(PACKET / 'scheduled.rs', out / 'scheduled.rs')
    source = (ROOT / 'src/node115-base/src/production.rs').read_text()
    source = '\n'.join('//' + line[3:] if line.startswith('//!') else line
                       for line in source.splitlines()) + '\n'
    old, new, helper = VARIANTS[variant]
    if not (source.count(old) == 1):
        raise AssertionError((variant, old))
    source = source.replace(old, new)
    anchor = '// 0x15d5b00 starts a check before the first delay.'
    if not (source.count(anchor) == 1):
        raise AssertionError()
    source = source.replace(anchor, helper + anchor)
    (out / 'production.rs').write_text(source)
    opts = ['--edition=2021', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
            '-C', 'codegen-units=16', '-C', 'save-temps', '--out-dir', str(out),
            '--remap-path-prefix', f'{out}=production',
            '-L', f'dependency={TOKIO_DEPS}', '--extern', f'tokio={one("libtokio-*.rlib", TOKIO_DEPS)}']
    commands = [
        ['rustc', '+1.95.0', '--crate-name', 'sched', '--crate-type=rlib', *opts, str(out / 'driver.rs')],
        ['rustc', '+1.95.0', '--crate-name', 'watch', *opts, '-C', 'lto=thin',
         '-L', f'dependency={ALLOCATOR_DEPS}',
         '--extern', f'tikv_jemallocator={one("libtikv_jemallocator-*.rlib", ALLOCATOR_DEPS)}',
         '--extern', f'sched={out / "libsched.rlib"}',
         str(PACKET.parent / 'RE-001-node115-foundation-supervision/main.rs')],
    ]
    with (out.parent / 'build.log').open('w') as stream:
        for command in commands:
            subprocess.run(command, cwd=ROOT, env=dict(os.environ, PRODUCTION_DIR=str(out)),
                           stdout=stream, stderr=subprocess.STDOUT, check=True)
    (out.parent / 'commands.json').write_text(json.dumps(commands, indent=2) + '\n')
    return out


def analyze(variant, out):
    sys.path.insert(0, str(ROOT / 'tools'))
    from bole_rate115 import Image, SHA256
    from elf_index import sections
    from fde_extents import eh_frame_records
    lsda = load('lsda', ROOT / 'research/work-items/RE-002-node115-elf-relro-lsda/census.py')
    unwind = load('unwind', ROOT / 'research/work-items/RE-002-node115-elf-poll-unwind/replay.py')
    monitor = load('monitor', PACKET / 'replay.py')
    data = (out / 'watch').read_bytes()
    symbols = subprocess.check_output(['nm', '-an', str(out / 'watch')], text=True)
    hits = [line for line in symbols.splitlines() if 'production8periodic28_' in line]
    if not (len(hits) == 1):
        raise AssertionError(hits)
    address = int(hits[0].split()[0], 16)
    sec = sections(data)
    _, fdes = eh_frame_records(data, sec)
    fde = next(f for f in fdes if f['start'] == address)
    image = Image(data)
    body = bytes(image.blob[image.offset(address):image.offset(address) + fde['end'] - address])
    code = unwind.disassemble(body, address)
    area = next(s for s in sec if s['name'] == '.gcc_except_table')
    after, sites, type_slots, padding = lsda.decode(
        data, fde['lsda'], area['offset'] + area['size'])
    edges = unwind.sites_for(code, len(body), sites)
    calls = [dict(offset=pc, mnemonic=insn.mnemonic, operands=insn.op_str, edge=edges.get(pc))
             for pc, insn in code.items()
             if insn.mnemonic == 'call' or pc in {s[2] for s in sites if s[2]}]
    objects, bodies = monitor.extract(out)
    obj = objects['outer']
    unrelocated = bytearray(body)
    for relocation in obj['relocations']:
        offset = relocation['offset']
        unrelocated[offset:offset + 4] = bytes(4)
    if not (bytes(unrelocated) == bodies[:obj['source_size']]):
        raise AssertionError()
    target_data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if hashlib.sha256(target_data).hexdigest() != SHA256:
        raise ValueError('node #115 digest')
    target_image = Image(target_data)
    target_fde = next(f for f in eh_frame_records(target_data, sections(target_data))[1]
                      if f['start'] == 0x15d5b00)
    target = bytes(target_image.blob[target_image.offset(0x15d5b00):target_image.offset(target_fde['end'])])
    comparison = monitor.outer_prefix(body, target, obj['relocations'])
    result = dict(variant=variant, target_sha256=SHA256,
                  binary_sha256=hashlib.sha256(data).hexdigest(),
                  production_sha256=hashlib.sha256((out / 'production.rs').read_bytes()).hexdigest(),
                  symbol=hits[0], address=address, fde=fde,
                  source_size=len(body), target_size=len(target),
                  source_body_sha256=obj['source_body_sha256'], body_hex=body.hex(),
                  lsda=dict(after=after, sites=sites, type_slots=type_slots, padding=padding,
                            raw_hex=data[fde['lsda']:after].hex()),
                  calls=calls,
                  stack_accesses=[dict(offset=pc, mnemonic=insn.mnemonic, operands=insn.op_str)
                                  for pc, insn in code.items() if 'rsp' in insn.op_str],
                  relocations=obj['relocations'], comparison=comparison)
    (out.parent / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(variant, len(body), 'bytes;', len(sites), 'LSDA sites;',
          comparison['non_relocation_prefix_differences'], 'non-relocation prefix differences')
    return result


def main():
    global ALLOCATOR_DEPS, TOKIO_DEPS, OUT_ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allocator-deps', type=Path, required=True)
    parser.add_argument('--tokio-deps', type=Path, required=True)
    parser.add_argument('--output-root', type=Path, default=OUT_ROOT)
    parser.add_argument('--variant', choices=VARIANTS)
    parser.add_argument('--check', action='store_true', help='compare rebuilt records with evidence.json')
    args = parser.parse_args()
    ALLOCATOR_DEPS = args.allocator_deps.resolve()
    TOKIO_DEPS = args.tokio_deps.resolve()
    OUT_ROOT = args.output_root.resolve()
    expected = json.loads((ROOT / 'research/work-items/RE-001-node115-foundation-periodic-monitor-outer-lsda/evidence.json').read_bytes())
    variants = (args.variant,) if args.variant else tuple(VARIANTS)
    for variant in variants:
        out = build(variant)
        result = analyze(variant, out)
        if args.check:
            normalized = json.loads(json.dumps(result))
            record = expected['probes'][variant]
            if normalized != record:
                # The locked Cargo build changes linked addresses and symbol hashes.
                # Pin its complete result file too, including the compiler and ELF evidence.
                locked = json.loads(Path(__file__).with_name('locked.json').read_bytes())[variant]
                actual = hashlib.sha256((out.parent / 'result.json').read_bytes()).hexdigest()
                if (actual != locked['result_sha256'] or
                        any(normalized[k] != v for k, v in locked.items() if k != 'result_sha256') or
                        normalized['source_body_sha256'] != record['source_body_sha256'] or
                        normalized['lsda']['raw_hex'] != record['lsda']['raw_hex']):
                    raise ValueError(f'{variant}: rebuilt evidence drift')
    if args.check:
        print('rebuilt probe records match the pinned results')


if __name__ == '__main__':
    main()
