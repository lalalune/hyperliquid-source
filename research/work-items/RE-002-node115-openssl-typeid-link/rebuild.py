"""Bind three Rust Error::type_id methods via other complete error tables in node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name('RE-002-node115-openssl-error-link')
IO = HERE.with_name('RE-002-node115-openssl-io-link')
if sha256((BASE / 'rebuild.py').read_bytes()).hexdigest() != '5c722b0d2c2eed3806aa322b6b97c3be6b68d138c0c489e20e0d806ff4e5d573':
    raise ValueError('unexpected source verifier')
O = runpy.run_path(str(BASE / 'rebuild.py'))
db, require, digest = O['db'], O['require'], O['digest']


def source(probe, vt, method):
    # TypeId, Display and the supertrait table are separate relocations.
    entries = {at: (kind, sym, add) for at, kind, sym, add in probe.relocations(vt)}
    require(len(probe.data(vt)) == 88 and entries[56][1][2] == method, 'source Error table')
    require(entries[40][1][2] == vt-2 and len(probe.data(vt-2)) == 32, 'source Display table')
    require(all(k == 1 and a == 0 for k, _, a in entries.values()), 'source table fields')
    section = probe.names[method]
    require(section.startswith('.text._ZN4core5error5Error7type_id17h'), 'method name')
    (at, kind, (_, _, idx, value), add), = probe.relocations(method)
    body = probe.data(method)
    require(len(body) == 14 and probe.sec[method][8] == 16, 'method size and alignment')
    require((at, kind, idx, add) == (6, 2, 67, -4) and probe.names[idx] == '.rodata.cst16',
            'one PC32 relocation')
    constant = probe.data(idx)[value:value+16]
    require(len(constant) == 16 and body[at:at+4] == bytes(4), 'source field')
    return body, at, add, constant


def place(body, at, add, start, dest):
    return body[:at] + struct.pack('<i', dest+add-start-at) + body[at+4:]


def replay(target, tmp):
    prior = json.loads(db.checked(BASE / 'linked-comparison.json',
                                  'd843d356f34722946d38ada27f53e9eb8a234a5e6ff3574f762c79621fb73a7b'))
    env = O['load'](target)
    probe = env.tlsprobe
    require(prior['target_sha256'] == db.prior.TARGET, 'target')
    original = env.text
    clean = bytearray(original)
    measured = dict(prior['missing_type_ids'])
    require(len(measured) == 3, 'missing bodies')
    for a in measured:
        require(env.frames[a]['end'] == a+14, 'extent')
        clean[a-env.base:a-env.base+14] = bytes(14)
    env.text = bytes(clean)
    O['wave4'](env)
    O['tables'](env)
    require(env.report['missing_type_ids'] == prior['missing_type_ids'], 'same methods')
    require(env.report['relro'] == prior['relro'], 'same vtable sequence')
    table_lo = prior['relro']['first']
    table_hi = prior['relro']['end']
    rel = env.relative
    bindings, evidence = {}, []
    controls = []
    for vt, method in ((78, 41), (82, 39), (89, 43)):
        body, at, add, constant = source(probe, vt, method)
        local = [a for (_, i), a in env.table.items() if i == vt]
        display, = {rel[a+32] for a in local}
        pair = probe.data(vt-2) + probe.data(vt)
        witnesses = []
        for p, dest in sorted(rel.items()):
            if dest != display:
                continue
            start = p-32
            if start-32 < table_hi and start+88 > table_lo:
                continue
            off = start-32-env.rbase
            if off < 0 or env.relro[off:off+120] != pair:
                continue
            if rel.get(start+40) != start-32 or rel.get(start-8) != display:
                continue
            if start not in rel or rel[start] != rel.get(start-32):
                continue
            require(all(rel.get(start+i) in env.frames for i in (0, 24, 32, 48, 56, 64, 72, 80)),
                    'method extents')
            a = rel[start+56]
            require(a not in measured and env.frames[a]['end'] == a+len(body), 'outside TypeId FDE')
            witness = env.text[a-env.base:a-env.base+len(body)]
            ptr = a+at-add+struct.unpack_from('<i', witness, at)[0]
            require(env.rb <= ptr <= env.rb+len(env.ro)-16 and ptr % 8 == 0, 'constant extent')
            require(place(body, at, add, a, ptr) == witness, 'whole witness')
            witnesses.append(dict(table=start, method=a, body_sha256=digest(witness), destination=ptr))
        require(len(witnesses) == {41: 11, 39: 4, 43: 1}[method], 'exhaustive table count')
        ptr, = {w['destination'] for w in witnesses}
        value = env.ro[ptr-env.rb:ptr-env.rb+16]
        require(env.ro.count(value) == 1, 'unique comparison data')
        require((value == constant) == (method == 41), 'independent std positive control')
        require(env.ro.count(constant) == int(method == 41), 'original OpenSSL constants still absent')
        bindings[method] = ptr
        evidence.append(dict(section=method, display=display, witnesses=witnesses,
                             compiler_constant_sha256=digest(constant), elf_constant_sha256=digest(value),
                             constant_matches=value == constant))
        if method == 41:
            for a in local:
                v = rel[a+56]
                require(place(body, at, add, v, ptr) == env.text[v-env.base:v-env.base+14],
                        'std::io positive control')
                controls.append(v)
    require(len(set(bindings.values())) == 3 and len(controls) == 2, 'separate types')
    # All three bindings have been chosen without access to any of the measured code.
    rows, code = [], bytearray()
    for start, method in sorted(measured.items()):
        body, at, add, _ = source(probe, {39: 82, 43: 89}[method], method)
        dest = bindings[method]
        placed = place(body, at, add, start, dest)
        require(placed == original[start-env.base:start-env.base+14], 'raw code comparison')
        wrong = [place(body, at, add, start, p)
                 for p in [dest+16, dest-16] + [ptr for ptr in bindings.values() if ptr != dest]]
        require(len(set(wrong)) == 4 and placed not in wrong, 'shift and swap controls')
        rows.append(dict(id='node115-openssl-typeid-'+format(start, 'x'), dependency='rust-core',
                         start=start, end=start+14, symbol=probe.names[method][6:], section=method,
                         offset=len(code), unlinked_sha256=digest(body), sha256=digest(placed),
                         destination=dest, wrong_sha256=[digest(c) for c in wrong]))
        code.extend(placed)
    prefix = db.checked(IO / 'linked-prefix.bin',
                        '2d7dc29119f5ce1b20bf6854c4847e5530188e05a18ef67cba055101e1e48d85')
    middle = db.checked(IO / 'linked-middle.bin',
                        'ff91799ecfeb2e2f596d89121d81b28806f46285dd17f8407eabb7b9ab632b06')
    pieces = [O['uw'].z.align_text(tmp, [dict(r, offset=0)], code[r['offset']:r['offset']+14],
                                   r['start']) for r in rows]
    first, stop = 0x5d006c0, 0x5d01490
    layout = prefix + pieces[0] + middle + pieces[1] + pieces[2]
    require(layout == original[first-env.base:stop-env.base], 'joined code and padding')
    report = dict(target_sha256=prior['target_sha256'], lock_sha256=prior['lock_sha256'],
                  evidence=evidence, std_controls=controls, records=rows, code_sha256=digest(code),
                  layout=dict(first=first, stop=stop, length=len(layout), sha256=digest(layout)))
    return {'linked-code.bin': bytes(code), 'linked-text.bin': layout,
            'linked-comparison.json': (json.dumps(report, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in replay(args.target_dir, Path(tmp)).items():
            if args.output_dir:
                (args.output_dir / name).write_bytes(data)
            else:
                require(data == (HERE / name).read_bytes(), name)
            print(digest(data), name)
