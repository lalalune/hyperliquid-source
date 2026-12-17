"""RE-012 #3927. Read the snapshot job's unwind path without executing it."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT / 'research/work-items/RE-012-node115-runtime-high-writer-cleanup/verify.py'
spec = importlib.util.spec_from_file_location('writer', HELPER)
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
require, sha = writer.require, writer.sha
JOB = 0x5a549a0
SIZE = 155
SITES = {92: (9, writer.FREE), 143: (9, writer.FREE), 151: (4, writer.RESUME)}
FLAGS = ['-Clink-arg=-Wl,--emit-relocs', '-Cllvm-args=-inline-cold-callsite-threshold=100']


def edges(node):
    reader, dispatch, callback = 0x4fc4770, 0x59e8b20, 0x5668dc0
    frames = [node.frame(a, n) for a, n in [(reader, 1766), (dispatch, 437), (callback, 635)]]
    calls = {}
    for pc, expected in [(0x4fc4dc7, dispatch), (0x4fc4de0, dispatch),
                         (dispatch+0x61, 0x5bbfe20), (dispatch+0x1a2, JOB),
                         (callback+0x15d, 0x5bc0de0)]:
        code = node.read('.text', pc, 5)
        require(code[0] == 0xe8 and writer.dest(code, pc, 1) == expected, 'call edge')
        calls[hex(pc)] = hex(expected)
    pc = dispatch + 0x54
    lea = node.read('.text', pc, 7)
    require(lea[:3] == b'\x48\x8d\x35' and writer.dest(lea, pc, 3) == callback, 'callback')
    return dict(frames=frames, direct_calls=calls, callback_lea=hex(pc))


def unwind(image, start):
    f, = image.frames[start]
    require(f['end'] == start + SIZE, 'FDE size')
    lsda = image.read('.gcc_except_table', f['lsda'], 12)
    # Omitted LPStart and type table, ULEB128 call sites. All fields fit one byte.
    require(lsda == bytes([255, 255, 1, 8, 44, 5, 102, 0, 49, 106, 0, 0]), 'cleanup LSDA')
    return dict(f, lsda_bytes=lsda.hex())


def validate(src, tgt, linked, node, va, free, fields):
    require(len(src) == len(tgt) == SIZE and list(fields) == list(SITES), 'bounds/sites')
    rows = []
    for off, (kind, role) in SITES.items():
        require(fields[off] == (kind, role, -4), 'kind, symbol or addend')
        source_to = linked.operand(src, va, off, role, {writer.FREE: free})
        target_to = node.operand(tgt, JOB, off, role, writer.CALLEES)
        rows.append(dict(offset=off, width=4, addend=-4, kind=kind, symbol=role,
                         source_operand=source_to, target_operand=target_to,
                         source_destination=free if kind == 9 else source_to,
                         target_destination=writer.CALLEES.get(role, target_to)))
    result = writer.compare(src, tgt, rows)
    require(result['relocation_qualified'], 'code difference')
    return rows, result


def build(path, flags):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--', *flags]
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=HERE/'model',
                   env=dict(os.environ, CARGO_HOME=str(path/'home'), CARGO_TARGET_DIR=str(path)))
    image = writer.Image((path/'release/worker-result').read_bytes())
    table = image.elf.get_section_by_name('.symtab')
    job, = (s for s in table.iter_symbols() if 'drop_in_place$LT$worker_result..Job$GT$' in s.name)
    return image, table, job


def collect(node, path):
    image, table, job = build(path, FLAGS)
    va = job['st_value']
    require(job['st_size'] == SIZE, 'symbol size')
    free, = (s['st_value'] for s in table.iter_symbols() if s.name == writer.FREE)
    src, tgt = image.read('.text', va, SIZE), node.read('.text', JOB, SIZE)
    fields = {}
    for r in image.elf.get_section_by_name('.rela.text').iter_relocations():
        off = r['r_offset'] - va
        if 0 <= off < SIZE:
            require(off not in fields, 'duplicate relocation')
            fields[off] = (r['r_info_type'], table.get_symbol(r['r_info_sym']).name, r['r_addend'])
    rows, result = validate(src, tgt, image, node, va, free, fields)
    for i in range(SIZE):
        for left in (True, False):
            altered = bytearray(src if left else tgt)
            altered[i] ^= 1
            try:
                validate(altered if left else src, tgt if left else altered, image, node, va, free, fields)
            except ValueError:
                continue
            raise AssertionError((left, i))
    for off, (kind, name, addend) in fields.items():
        try:
            validate(src, tgt, image, node, va, free,
                     {**fields, off: (4 if kind == 9 else 9, name, addend)})
        except ValueError:
            continue
        raise AssertionError(off)
    row = dict(start=JOB, end=JOB+SIZE, source_offset=0, source_body_sha256=sha(src),
               target_body_sha256=sha(tgt), source_frame=unwind(image, va),
               target_frame=unwind(node, JOB), relocations=rows, **result)
    return src, row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = writer.TARGET.read_bytes()
    require(sha(data) == writer.SHA, 'wrong #115 digest')
    print(HERE.name, writer.SHA, flush=True)
    node = writer.Image(data)
    proof = edges(node)
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        first, row = collect(node, Path(tmp)/'first')
        require((first, row) == collect(node, Path(tmp)/'second'), 'two builds')
        image, _, job = build(Path(tmp)/'second', FLAGS[:1])
        baseline = image.read('.text', job['st_value'], job['st_size'])
        require(len(baseline) == 124, 'default-threshold control')
    doc = dict(work_item=HERE.name, issue=3927, component='node-runtime', target_sha256=writer.SHA,
               helper_sha256=sha(HELPER.read_bytes()), caller_evidence=proof,
               default_threshold_hex=baseline.hex(), records=[row], summary=writer.summarize([row]))
    for name, blob in [('bodies.bin', first), ('records.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
    print('Two builds agree. Rejected 310 byte flips, three wrong kinds and 124-byte control.')
    print(doc['summary'])


if __name__ == '__main__':
    main()
