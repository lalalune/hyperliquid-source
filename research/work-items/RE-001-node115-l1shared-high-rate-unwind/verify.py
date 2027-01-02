"""MIT. Static CIE/FDE closure for four independently rebuilt tuple formatters."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / relative)
    out = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(out)
    return out

rates = module('rates', 'RE-001-node115-l1shared-high-rates/verify.py')
u = module('unwind', 'RE-001-i11364-w40-l1-shared-nonce-unwind/replay.py')
require = rates.require
MASKS = [[4, 4], [8, 4]]


def compare_frames(a, b, size):
    require(a['range'] == b['range'] == size, 'FDE extent')
    require(a['cie_hex'] == b['cie_hex'], 'CIE bytes')
    require(a['program_hex'] == b['program_hex'], 'CFI with padding')
    require(a['lsda'] is None and b['lsda'] is None and
            a['personality'] is None and b['personality'] is None, 'zR only')
    x, y = bytes.fromhex(a['raw_hex']), bytes.fromhex(b['raw_hex'])
    require(len(x) == len(y) == size, 'raw FDE length')
    require(u.masked(x, MASKS) == u.masked(y, MASKS), 'normalized FDE bytes')
    return dict(raw=u.diff(x, y), normalized=u.diff(u.masked(x, MASKS), u.masked(y, MASKS)))


def build(node, target):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        shutil.copyfile(rates.HERE / 'probe.rs', d / 'probe.rs')
        subprocess.run(rates.COMMAND, cwd=d, check=True, capture_output=True)
        raw = (d / 'probe').read_bytes()
        elf = rates.tag3.Image(d / 'probe')
    ce = u.elf(raw)
    witnesses = {}
    methods = []
    for va, size, method in rates.PAD:
        pc = elf.symbol('<core::fmt::builders::PadAdapter as core::fmt::Write>::'+method, size)
        witnesses[method] = rates.witness(node, elf, va, pc, size)
        methods.append(pc)
    for name, (va, size) in rates.NUMBERS.items():
        pc = elf.symbol('<&T as core::fmt::Debug>::fmt', size)
        witnesses[name] = rates.witness(node, elf, va, pc, size)
    rows = []
    for start, (size, name) in rates.SITES.items():
        candidates = []
        for a, n, _, symbol in elf.names:
            if int(n, 16) != size:
                continue
            pc = int(a, 16)
            body = elf.function(pc, size)
            fields = elf.fields(pc, size)
            if len(fields) != 8:
                continue
            dest = rates.tag3.decode(body, pc, fields[0]['offset'], '488d35')
            if elf.read('.rodata', dest, len(name)) == name.encode():
                candidates.append((pc, symbol, body, fields))
        require(len(candidates) == 1, 'unique source symbol')
        pc, symbol, body, fields = candidates[0]
        expected = node.function(start, size)
        comparison = rates.compare(body, expected, fields)
        require(comparison['relocation_qualified'], 'code comparison')
        linked_refs = rates.resolve(elf, pc, body, fields, name, witnesses[name]['linked'], methods, True)
        target_refs = rates.resolve(node, start, expected, fields, name, rates.NUMBERS[name][0],
                                    [a for a, _, _ in rates.PAD], False)
        tf, cf = u.frame(target, start), u.frame(ce, pc)
        result = compare_frames(tf, cf, size)
        rows.append(dict(start=start, end=start+size, symbol=symbol, compiled_start=pc,
                         compiled_hex=body.hex(), target_hex=expected.hex(), code=comparison,
                         fields=fields, compiled_refs=linked_refs, target_refs=target_refs,
                         target_fde=tf, compiled_fde=cf, comparison=result,
                         target_header=u.hdr(target, start, tf), compiled_header=u.hdr(ce, pc, cf)))
    return dict(compiled_elf_sha256=rates.digest(raw), records=rows, witnesses=witnesses), raw


def controls(data, compiled):
    rejected = []
    def reject(name, fn):
        try:
            fn()
        except (ValueError, AssertionError, KeyError):
            rejected.append(name)
        else:
            raise ValueError('mutation survived: '+name)
    for row in data['records']:
        tf, cf = row['target_fde'], row['compiled_fde']
        prefix = hex(row['start'])
        for key, offset in [('raw_hex', 0), ('raw_hex', 12), ('program_hex', 0), ('cie_hex', 16)]:
            bad = copy.deepcopy(cf)
            buf = bytearray.fromhex(bad[key]); buf[offset] ^= 1; bad[key] = buf.hex()
            reject(prefix+':'+key+':'+str(offset), lambda: compare_frames(tf, bad, row['end']-row['start']))
        # Mutate actual linked ELF bytes, so parser and address bindings are tested too.
        for label, offset in [('start', cf['file_offset']+8),
                              ('CIE backreference', cf['file_offset']+4),
                              ('header FDE', row['compiled_header']['file_offset']+4)]:
            bad = bytearray(compiled); bad[offset] ^= 1
            def parse():
                e = u.elf(bytes(bad))
                f = u.frame(e, row['compiled_start'])
                u.hdr(e, row['compiled_start'], f)
                compare_frames(tf, f, row['end']-row['start'])
            reject(prefix+':'+label, parse)
        # A same-type but different-length instance is not an unwind twin.
        other = next(r for r in data['records'] if r['end']-r['start'] != row['end']-row['start'])
        reject(prefix+':swapped instance', lambda: compare_frames(tf, other['compiled_fde'], row['end']-row['start']))
    return rejected


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--write', action='store_true'); args = ap.parse_args()
    target_path = ROOT / 'artifacts/node/115/hl-node'
    raw = target_path.read_bytes()
    require(rates.digest(raw) == rates.tag3.SHA, 'target digest')
    target = u.elf(raw); node = rates.tag3.Image(target_path, True)
    a, compiled = build(node, target)
    b, compiled_b = build(node, target)
    require(compiled == compiled_b and a == b, 'two isolated builds differ')
    a.update(target_sha256=rates.tag3.SHA, controls=controls(a, compiled), two_builds_identical=True,
             fde_masks=MASKS, command=rates.COMMAND,
             source_sha256=rates.digest((rates.HERE/'probe.rs').read_bytes()),
             inputs_sha256={str(p.relative_to(ROOT)): rates.digest(p.read_bytes()) for p in [rates.HERE/'probe.rs', rates.HERE/'verify.py', Path(rates.tag3.__file__), Path(u.__file__), ROOT/'tools/byte_progress.py', ROOT/'tools/elf_index.py']},
             tools={'pyelftools':u.elftools.__version__, 'readelf':subprocess.check_output(['readelf','--version'],text=True).splitlines()[0]},
             rustc=subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    path = HERE/'records.json'
    if args.write:
        path.write_text(json.dumps(a, indent=2)+'\n')
    else:
        require(json.loads(path.read_text()) == a, 'saved evidence differs')
    print('Node #115 '+rates.tag3.SHA)
    print('Two isolated builds: identical complete ELF and comparison records')
    for r in a['records']:
        print(f"{r['start']:#x}..{r['end']:#x}: code qualified; CIE exact; CFI exact; FDE exact outside two bound address fields; header bound")
    print(f"Rejected {len(a['controls'])} mutations; no captured or rebuilt executable run")

if __name__ == '__main__':
    main()
