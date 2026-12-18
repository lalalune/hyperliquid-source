"""RE-012 #3927. Rebuild the two Option<Computed> jobs and their shared worker."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent


def reader(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent/packet/'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


jobs = reader('jobs', 'RE-012-node115-quorum-jobs-565cfe0')
worker = reader('worker', 'RE-012-node115-quorum-worker-5484670')
bp, require = jobs.bp, jobs.require
WINDOW_PREFIX = 'node115-i3927-height-jobs-'
# Reuse the quorum job verifier in a private module. Both job kinds share
# all runtime bindings. Only the concrete callback in the second field changes.
old = (jobs.LOCK, jobs.SPIN)
jobs.LOCK, jobs.SPIN = 0x5660430, 0x566b2d0
jobs.CASES = {
    jobs.LOCK: (0x56606f2, 0x4f0aecf, 0x13686e0, 0x3bc27c, 52, '<StackJob<LatchRef<LockLatch>,'),
    jobs.SPIN: (0x566b60f, 0x59e8f00, 0x136a07c, 0x3bd49c, 64, '<StackJob<SpinLatch,'),
}
jobs.DEST = {va: [worker.VA if addr == jobs.INSTALL else addr for addr in jobs.DEST[prev]]
             for va, prev in zip(jobs.CASES, old, strict=True)}
jobs.DIRECT[worker.VA] = 'compute'


EXECUTE = tuple(jobs.CASES)
DROPS = (0x4f35c20, 0x5a574d0)
jobs.CASES.update({
    DROPS[0]: (0x4f35d0c, 0x4f0b0ad, 0x130e6bc, 0x384958, 16,
               'drop_in_place::<StackJob<LatchRef<LockLatch>,'),
    DROPS[1]: (0x5a575bc, 0x59e907f, 0x13a8ab8, 0x3e7948, 16,
               'drop_in_place::<StackJob<SpinLatch,'),
})
jobs.DEST.update({va: jobs.DROP for va in DROPS})


def place(va, src, dest):
    body = bytearray.fromhex(src['body'])
    require('Option<Computed>' in src['role'], 'result type')
    for r, addr in zip(src['relocations'], dest, strict=True):
        off, kind = r['offset'], r['kind']
        require(r['width'] == 4 and body[off:off+4] == bytes(4), 'nonzero field')
        if kind == 22:
            # AMD64 initial-exec to local-exec relaxation for RAX.
            require(body[off-3:off] == b'\x48\x8b\x05' and r['addend'] == -4, 'GOTTPOFF')
            body[off-3:off] = b'\x48\xc7\xc0'
            value = addr
        elif kind == 23:
            value = r['tls_offset'] + r['addend']
            require(value == addr, 'TPOFF32')
        else:
            require(kind in (2, 4, 9), 'relocation')
            value = addr + r['addend'] - (va + off)
        struct.pack_into('<i', body, off, value)
    return bytes(body)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    rows = []
    for va, row, latch in zip(EXECUTE, records, ('LockLatch', 'SpinLatch'), strict=True):
        end = jobs.CASES[va][0]
        require((row['start'], row['end']) == (va, end) and
                row['target_sha256'] == row['placed_sha256'], 'placement')
        rows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='node-runtime',
                         dependency='vendored-crates', target='node115',
                         label=f'Rayon {latch} conditional ABCI state hash job',
                         source_kind='Rust 1.95.0 ThinLTO with Rayon sibling bindings and TLS relaxation',
                         boundary_basis='Scheduler callback LEA, complete FDE, STT_FUNC, CFI and LSDA',
                         start=va, end=end, target_body_sha256=row['target_sha256'], evidence=report,
                         source=dict(path=binary, encoding='binary', offset=row['offset'], length=end-va,
                                     body_sha256=row['placed_sha256'])))
    return dict(windows=rows, evidence_sha256={binary: bodies_sha, report: census_sha})


def exports(path):
    return jobs.build(path, jobs.CASES), worker.extract(path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        a, b, control = args.builds
        require(len({a.resolve(), b.resolve(), control.resolve()}) == 3, 'separate builds')
        selected, shared = exports(a)
        require((selected, shared) == exports(b), 'repeat')
        controls = jobs.build(control, EXECUTE)
        print('Both jobs and the worker repeat across two builds')
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        selected = [row['source'] for row in doc['records'] + doc['twins']]
        shared, controls = doc['worker'], doc['controls']
    parts = [place(va, src, jobs.DEST[va]) for va, src in zip(jobs.CASES, selected, strict=True)]
    linked, _ = worker.place(shared)
    image = jobs.rep.readers.Image()
    print(jobs.rep.readers.SHA)
    require(linked == (worker.HERE/'bodies.bin').read_bytes() ==
            image.read(worker.VA, worker.END-worker.VA, '.text'), 'integrated worker')
    print('Same build reproduces 613 placed worker bytes, counted separately')
    cies, frames = jobs.pool.counter.eh_frame_records(image.data)
    require(selected[2]['body'] == selected[3]['body'], 'cleanup twins')
    twins = []
    for va, src, part in zip(DROPS, selected[2:], parts[2:], strict=True):
        row = jobs.check(image, cies, frames, va, src)
        require(part == image.read(va, 236, '.text'), 'cleanup placement')
        row.update(placed_sha256=bp.digest(part))
        twins.append(row)
    print('Two identical 236-byte cleanup exports placed, no additional registration')
    records, bodies = [], b''
    for va, src, part, other, size in zip(EXECUTE, selected[:2], parts[:2], controls, (544, 674), strict=True):
        row = jobs.check(image, cies, frames, va, src)
        code = image.read(va, row['end']-va, '.text')
        require(part == code and len(bytes.fromhex(other['body'])) == size
                and not jobs.matches(va, code, other), 'body or control')
        for i, dest in enumerate(jobs.DEST[va]):
            if dest in (-0x460, -0x458):
                continue
            wrong = jobs.DEST[va].copy()
            wrong[i] = jobs.INSTALL if i == 1 else dest+8
            require(place(va, src, wrong) != code, 'wrong destination')
        row.update(offset=len(bodies), placed_sha256=bp.digest(part))
        records.append(row)
        bodies += part
        print(hex(va), len(part), 'placed bytes, rejected default', size, 'and',
              len(jobs.DEST[va])-2, 'wrong bindings')
    payload = json.dumps(dict(target_sha256=jobs.rep.readers.SHA, records=records,
                              worker=shared, twins=twins, controls=controls), indent=2)+'\n'
    if args.write:
        report.write_text(payload)
        binary.write_bytes(bodies)
    require(report.read_text() == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
