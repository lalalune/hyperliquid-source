"""Compare the complete finalized-vote tracker control transfers. No byte credit."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE.parent / ('RE-010-i3917-bridge-' + p))
                for p in ('finalized-count', 'entry-unwind')]
from rebuild import TRACKER, build
from replay import Image, require, reject, v, digest
from check import resume

END = 0x368d379
CALLER = 0x3f0eb10
SITE = 0x3f0eb42


def analyze(image, pc, length, expected_fields=36):
    body = image.read(pc, length)
    require(image.frames[pc]['end'] == pc+length, 'complete function')
    elf = ELFFile(io.BytesIO(image.data))
    rels = {}
    if not image.node:
        for rel in elf.get_section_by_name('.rela.text').iter_relocations():
            r = rel['r_offset']
            if pc <= r < pc + length:
                require(r not in rels, 'duplicate relocation')
                rels[r] = rel
    code = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, pc))
    starts = {i.address for i in code}
    require(code[-1].address + code[-1].size == pc+length, 'short disassembly')
    fields, transfers = [], []
    for i in code:
        end = i.address + i.size
        if i.mnemonic.startswith('j'):
            target = int(i.op_str, 16)
            require(target in starts, 'branch outside instructions')
            transfers.append([i.address, i.mnemonic, target])
        elif i.mnemonic in ('ret', 'ud2'):
            transfers.append([i.address, i.mnemonic, None])
        elif i.mnemonic == 'call' or 'rip' in i.op_str:
            prefix = bytes(i.bytes[:-4])
            kind = {b'\xe8': 4, b'\xff\x15': 9, b'\x48\x8d\x35': 2,
                    b'\x48\x8d\x3d': 2, b'\x48\x8d\x15': 2}.get(prefix)
            require(kind is not None, f'unexpected reference {i.address:x} {prefix.hex()}')
            dest = end+int.from_bytes(i.bytes[-4:], 'little', signed=True)
            info = v.meaning(image.data, image.sections, image.dynamic, image.symbols,
                             41 if kind == 9 else kind, dest)
            row = dict(site=i.address, offset=end-4-pc, kind=kind, meaning=info,
                       destination=dest)
            if not image.node:
                rel = rels.pop(end-4)
                add = rel['r_addend']
                require(rel['r_info_type'] == kind, 'relocation kind')
                sym = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
                row.update(addend=add, symbol=sym.name.split('17h')[0])
                if kind == 4 and info != 'plt':
                    require(sym['st_value']+add+4 == dest, 'direct call binding')
                else:
                    require(add == -4, 'unexpected addend')
            if kind == 4:
                if info == 'plt':
                    row['resume_slot'] = resume(elf, image.read, dest)
                else:
                    row['extent'] = image.frames[dest]['end']-dest
                    if not image.node:
                        require(image.symbols[dest][1] == row['extent'], 'callee size')
            fields.append(row)
            transfers.append([i.address, i.mnemonic, None])
    require(not rels and len(fields) == expected_fields, 'reference coverage')
    unwind = image.extract(pc, length, [dict(f, target_va=f['destination'], probe_va=f['destination'])
                                       for f in fields])
    return dict(sha256=digest(body), instruction_count=len(code), fields=fields,
                transfers=transfers, unwind=unwind)


def shape(row):
    """Assign ordered indices to control boundaries, preserving coincident addresses."""
    frame = row['unwind']
    pc = frame['start']
    labels = {pc, frame['end']}
    for addr, _, dst in row['transfers']:
        labels.add(addr)
        if dst is not None:
            labels.add(dst)
    for a, n, pad, _ in frame['sites']:
        labels.update([pc+a, pc+a+n, pc+pad])
    ids = {a: j for j, a in enumerate(sorted(labels))}
    seen = {}
    refs = []
    for f in row['fields']:
        key = (f['kind'], f['destination'])
        refs.append([ids[f['site']], f['kind'], seen.setdefault(key, len(seen))])
    return dict(transfers=[[ids[a], op, ids[b] if b is not None else None]
                           for a, op, b in row['transfers']],
                fields=refs, sites=[[ids[pc+a], ids[pc+a+n], ids[pc+p] if p else None, action]
                                    for a, n, p, action in frame['sites']],
                protected=[[ids[e['site']], ids[e['landing']], e['indirect'], e['action']]
                           for e in frame['edges']])


# Expected pairs from the independent direct-call and target disassembly walks.
CALLEES = {
    0x36dae30: 'Failure', 0x4551810: 'binary_search_by', 0x4559a60: 'binary_search_by',
    0x35be450: 'search_tree', 0x4557cc0: 'binary_search_by', 0x455b110: 'binary_search_by',
    0x4351f60: 'SatSum7sat_sum', 0x3cd0480: '5entry', 0x3f161e0: 'or_default',
    0x3cd29b0: '5entry', 0x3f17320: 'or_default', 0x36872c0: '6quorum',
    0x3cdf6b0: '6insert', 0x391e790: 'clone_subtree', 0x4586260: '5clone',
    0x391ca70: 'clone_subtree', 0x458ac40: '5clone', 0x36d3a40: 'NoVoter',
    0x3dbacc0: 'SpecFromIter', 0x36cd770: 'L1Map',
    0x63f0a50: 'plt',
}
SLOTS = {
    0x64dfb50: ('memcmp', 'memcmp'), 0x64df4a0: ('0x635de30', 'je_sdallocx'),
    0x64df830: ('0x1680c10', 'unwrap_failed'), 0x64df4c0: ('0x1680cab', 'panic_in_cleanup'),
}


def binding(a, b):
    dest = a['destination']
    require(a['kind'] == b['kind'], 'reference kind')
    if a['kind'] == 4:
        require(dest in CALLEES and CALLEES[dest] in b['meaning'], 'callee family')
    elif a['kind'] == 9:
        require(dest in SLOTS and SLOTS[dest][0] == a['meaning']
                and SLOTS[dest][1] in b['meaning'], 'GOT')
    elif dest == 0x6468b38:
        require(a['meaning'] == 'l1/src/raw_signature_tracker.rs:231:9'
                and b['meaning'].startswith('src/main.rs:'), 'tracker location')
    else:
        require(dest == 0x646f278 and a['meaning'] == b['meaning']
                and a['meaning'].endswith('alloc/src/collections/btree/map.rs:306:46'), 'tree location')


def compare(target, probe):
    require(shape(target) == shape(probe), 'branch, reference, or landing edge')
    for a, b in zip(target['fields'], probe['fields'], strict=True):
        binding(a, b)
    require(target['sha256'] != probe['sha256'], 'unexpected raw match')


def controls(target, probe):
    changed = 0
    for j, (addr, op, dst) in enumerate(probe['transfers']):
        if dst is None:
            continue
        bad = probe['transfers'].copy()
        alternate = next(a for a, _, _ in bad if a != dst and a != addr)
        bad[j] = [addr, op, alternate]
        reject(compare, target, dict(probe, transfers=bad))
        changed += 1
    for j, field in enumerate(probe['fields']):
        reject(binding, target['fields'][j], dict(field, meaning='wrong'))
        reject(compare, target, dict(probe, fields=probe['fields'][:j]+probe['fields'][j+1:]))
    frame = probe['unwind']
    for j, edge in enumerate(frame['edges']):
        edges = frame['edges'].copy()
        edges[j] = dict(edge, landing=edge['site'])
        reject(compare, target, dict(probe, unwind=dict(frame, edges=edges)))
    return dict(branch_redirects=changed, wrong_bindings=len(probe['fields']), omissions=len(probe['fields']),
                landing_redirects=len(frame['edges']))


def copy_interval(image, row, index):
    """Record every instruction between the ring lookup and the next entry."""
    a, b = row['fields'][index:index+2]
    require(a['kind'] == b['kind'] == 4, 'call pair')
    pc, end = a['site']+5, b['site']
    data = image.read(pc, end-pc)
    code = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(data, pc))
    require(sum(i.size for i in code) == len(data), 'interval')
    return [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in code]


def shift(target, probe, left, right):
    """Exact instruction start offsets, separate from the ordered-edge comparison."""
    deltas = [(a[0]-target['unwind']['start'])-(b[0]-probe['unwind']['start'])
              for a, b in zip(target['transfers'], probe['transfers'], strict=True)]
    require(deltas == [0]*80 + [1]*55, 'transfer spacing')
    require(target['transfers'][79][0] == 0x368cd95 and target['transfers'][80][0] == 0x368cdce,
            'shift endpoints')
    require(len(left) == 7 and len(right) == 8 and
            [r[1] for r in left[2:]] == [r[1] for r in right[3:]], 'copy tail')
    require([r[1] for r in left[:2]] == ['660f6f8424a0000000', '660f6f8c24b0000000']
            and [r[1] for r in right[:3]] == ['488b8424d0000000', 'f30f6f00', 'f30f6f4810'],
            'source loads')


def run(node, data):
    image = Image(data, False)
    (pc, length), = [(a, size) for a, (name, size) in image.symbols.items() if name == 'a368c5b0']
    require(length == 3528, 'extent control')
    target = analyze(node, TRACKER, END-TRACKER)
    probe = analyze(image, pc, length)
    compare(target, probe)
    left = copy_interval(node, target, 13)
    right = copy_interval(image, probe, 13)
    shift(target, probe, left, right)
    for segment in (left, right):
        for instruction in segment:
            old = instruction[1]
            instruction[1] = (bytes([int(old[:2], 16)^1])).hex()+old[2:]
            reject(shift, target, probe, left, right)
            instruction[1] = old
    return image.read(pc, length), dict(target_copy=left, probe_copy=right,
                                       target_sha256=v.SHA, caller=CALLER, call=SITE,
                                       target=target, probe=probe, shape=shape(target),
                                       controls=controls(target, probe))


def trace_copy(directory, body):
    """Print the final GlobalDCE IR and require unchanged machine code."""
    args = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-j1',
            '--manifest-path', str(directory/'probe/Cargo.toml'),
            '--target-dir', str(directory/'target'), '--', '-C', 'link-arg=-Wl,--emit-relocs',
            '-C', 'llvm-args=-filter-print-funcs=a368c5b0', '-C', 'llvm-args=-print-after=globaldce']
    dump = subprocess.run(args, check=True, capture_output=True, text=True).stderr
    data = (directory/'target/release/signature_pair_probe').read_bytes()
    image = Image(data, False)
    (addr, n), = [(pc, size) for pc, (name, size) in image.symbols.items() if name == 'a368c5b0']
    require(image.read(addr, n) == body, 'IR diagnostics changed code')
    final = dump.rsplit('IR Dump After GlobalDCEPass', 1)[-1].splitlines()
    selected = [line.strip() for line in final if
                ('@llvm.memcpy.' in line and 'dereferenceable(32) %3, i64 32' in line)
                or ('binary_search_by' in line and '%405,' in line)
                or ('5entry' in line and '%405,' in line)]
    require(len(selected) == 4 and '%29,' in selected[0] and selected[1].endswith('%29)')
            and '%19,' in selected[2] and selected[3].endswith('%19)'), 'IR digest copy path')
    return selected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'wrong capture')
    node = Image(data, True)
    caller = node.read(CALLER, node.frames[CALLER]['end']-CALLER)
    ins, = [i for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(caller, CALLER)
            if i.address == SITE]
    require(ins.mnemonic == 'call' and int(ins.op_str, 16) == TRACKER, 'caller')
    print('node #115', v.SHA, flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        first = run(node, next(build(Path(tmp)/'a')))
        require(first == run(node, next(build(Path(tmp)/'b'))), 'unstable rebuild')
        body, record = first
        record['probe_copy_ir'] = trace_copy(Path(tmp)/'a', body)
        print('GlobalDCE digest copies verified with unchanged compiler bytes')
    for name, out in [('body.bin', body), ('records.json', (json.dumps(record, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(out)
        require((HERE/name).read_bytes() == out, name)
    print('Two identical builds. Extent mismatch at 0x368c5b0', len(body), 'vs', END-TRACKER)
    for side in ('target', 'probe'):
        row = record[side]
        print(side, row['instruction_count'], 'instructions', len(row['fields']), 'references',
              len(row['unwind']['sites']), 'LSDA ranges', len(row['unwind']['edges']), 'protected calls')
        print(side, 'copy starts', record[side+'_copy'][0][0], 'bytes',
              sum(len(bytes.fromhex(i[1])) for i in record[side+'_copy']))
    print('Rejected 15 copy instruction changes')
    print('Rejected changes', record['controls'])


if __name__ == '__main__':
    main()
