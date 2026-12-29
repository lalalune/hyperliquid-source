'''Static comparison of the rustc-built model of node #115 0x4fabf60 with the node FDE. No captured code runs.

compare.py            replay: compare model.json with the node and require the committed result.json
compare.py --rebuild  build harness/ (rustc 1.95.0), extract the model function, compare, require model.json too
compare.py --write    rebuild and rewrite model.json and result.json

This is a near-miss (partial) comparison, not an equality check: it reports length, bytes that differ outside
four-byte relocation fields, the unwind program, the exception table and an instruction-level diff.
'''
import difflib, hashlib, importlib.util, json, os, re, struct, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('pl02', ROOT / 'research/work-items/RE-012-node115-profiled-locks-02/verify.py')
pl02 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pl02)
CASES = json.loads((HERE / 'cases.json').read_text(encoding="utf-8"))


CRATE = 'peer_counts'


def rebuild():
    import glob, subprocess
    t = Path(os.environ['PROFILED_TARGET'])
    for x in glob.glob(str(t / 'release/deps' / (CRATE + '*'))):
        os.remove(x)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--manifest-path',
                    str(HERE / 'harness/Cargo.toml'), '--target-dir', str(t), '-j4', '--', '-Csave-temps',
                    '-Csymbol-mangling-version=v0', '-Clinker=true'], check=True)
    out, data = {}, {}
    for o in sorted(glob.glob(str(t / 'release/deps' / (CRATE + '*.' + CRATE + '*.rcgu.o')))):
        obj = pl02.Obj(o)
        for nm, f in obj.funcs():
            out.setdefault(nm, []).append(f)
        for nm, _, ndx, val, size in obj.syms:
            if nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith('.rodata'):
                data[nm] = obj.data(ndx)[val:val + size].hex()
    for r in (r for l in out.values() for f in l for r in f['rel']):
        if r['symbol'] in data:
            r.setdefault('data', data[r['symbol']])
    return out

def build():
    """Model functions of every case, in case order."""
    t = Path(os.environ.get('PROFILED_TARGET', tempfile.mkdtemp(prefix='pl34-')))
    pl02.HERE = HERE
    os.environ['PROFILED_TARGET'] = str(t)
    out = rebuild()
    models = []
    for case in CASES['cases']:
        hits = [(n, f) for n, l in out.items() for f in l if re.search(case['symbol'], n)]
        pl02.need(len(hits) == 1, 'model symbol', case['symbol'], [n for n, _ in hits])
        n, f = hits[0]
        models.append(dict(symbol=n, body=f['body'].hex(), rel=f['rel'], cfi=f['cfi'].hex(), lsda=f['lsda'].hex(),
                           augmentation=f['augmentation']))
    return models


def insns(b):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for i in md.disasm(b, 0):
        o = re.sub(r'\[rip [+-] 0x[0-9a-f]+\]', '[rip]', i.op_str)
        o = re.sub(r'0x[0-9a-f]+', 'N', o)
        out.append(((i.mnemonic + ' ' + o).strip(), i.address, i.size))
    return out


def offset_map(A, B):
    """Model byte offset -> node byte offset for every instruction the alignment pairs with an equal one."""
    sm = difflib.SequenceMatcher(None, [a[0] for a in A], [b[0] for b in B], autojunk=False)
    m = {}
    for op, a1, a2, b1, b2 in sm.get_opcodes():
        if op == 'equal':
            for i, j in zip(range(a1, a2), range(b1, b2)):
                m[A[i][1]] = (B[j][1], A[i][2])
    # an instruction the alignment could only delete and re-insert elsewhere (a moved block) is paired with the
    # first unpaired node instruction of the same text
    used = {b for b, _ in m.values()}
    for a in A:
        if a[1] not in m:
            j = next((b for b in B if b[1] not in used and b[0] == a[0]), None)
            if j:
                m[a[1]] = (j[1], a[2])
                used.add(j[1])
    return sm, m


def shift(m, off):
    for a, (b, n) in m.items():
        if a <= off < a + n:
            return b + off - a
    return None


def compare(m, CASE):
    node = pl02.Node()
    va = int(CASE['address'], 16)
    mb, lsda = bytes.fromhex(m['body']), bytes.fromhex(m['lsda'])
    body, cfi, tl, aug = node.func(va, len(lsda))
    pl02.need(va + len(body) == int(CASE['end'], 16), 'node FDE end')
    A, B = insns(mb), insns(body)
    sm, om = offset_map(A, B)
    fields = []
    for r in m['rel']:
        o = shift(om, r['offset'])
        if o is None and CASE.get('mode') == 'extent-mismatch':
            fields.append(dict(offset=r['offset'], node_offset=None, symbol=r['symbol'][:80], target=None, bound=None, agrees=None))
            continue
        pl02.need(o is not None, 'relocation field outside the aligned instructions', r['offset'])
        v, = struct.unpack_from('<i', body, o)
        d = va + o + v - r['addend']
        t = node.rel.get(d, d) if r['kind'] in (9, 41, 42) else d
        want = [a for p, a in {**CASES['bindings'], **CASE.get('bindings', {})}.items() if re.search(p, r['symbol'])]
        if 'data' in r:
            k = bytes.fromhex(r['data'])
            want = ['data equal' if node.read(d, len(k)) == k else 'data differs']
        fields.append(dict(offset=r['offset'], node_offset=o, symbol=r['symbol'][:80], target=t if isinstance(t, str) else hex(t),
                           bound=want[0] if len(want) == 1 else None,
                           agrees=(want[0] in ('data equal', t if isinstance(t, str) else hex(t))) if len(want) == 1 else None))
    mm = pl02.masked(mb, m['rel'])
    tm = pl02.masked(body, [dict(offset=f['node_offset']) for f in fields if f['node_offset'] is not None])
    diff = [i for i in range(min(len(mm), len(tm))) if mm[i] != tm[i]]
    res = dict(address=CASE['address'], end=CASE['end'], model_symbol=m['symbol'], target_bytes=len(body),
               model_bytes=len(mb), raw_equal=sum(a == b for a, b in zip(mb, body)),
               masked_differing_bytes=len(diff), first_masked_difference=diff[0] if diff else None,
               last_masked_difference=diff[-1] if diff else None, cfi_equal=cfi == bytes.fromhex(m['cfi']),
               augmentation_equal=aug == m['augmentation'], lsda_equal=tl == lsda, lsda_bytes=len(lsda),
               relocation_fields=len(fields), bound_fields_agree=sum(1 for f in fields if f['agrees']),
               bound_fields_disagree=[f for f in fields if f['agrees'] is False],
               lsda_differing_bytes=sum(a != b for a, b in zip(tl, lsda)), lsda_model=m['lsda'], lsda_node=tl.hex(),
               fields=fields,
               target_body_sha256=hashlib.sha256(body).hexdigest(), model_body_sha256=hashlib.sha256(mb).hexdigest())
    res.update(model_insns=len(A), target_insns=len(B), equal_insns=sum(b - a for op, a, b, _, _ in sm.get_opcodes() if op == 'equal'),
               insn_blocks=[[op, a1, a2, b1, b2, ' ; '.join(x[0] for x in A[a1:a2]), ' ; '.join(x[0] for x in B[b1:b2])]
                            for op, a1, a2, b1, b2 in sm.get_opcodes() if op != 'equal'])
    return res


def records(models, results):
    blob, recs = b'', []
    for m, res, CASE in zip(models, results, CASES['cases']):
        blob, rec = blob + bytes.fromhex(m['body']), record(m, res, CASE, len(blob))
        recs.append(rec)
    return blob, dict(work_item=HERE.name, target='node115', rustc='1.95.0',
                      build='cargo +1.95.0 rustc --release --offline --locked (harness/, thin LTO, cg16, jemalloc)',
                      bodies_sha256=hashlib.sha256(blob).hexdigest(),
                      sources=['harness/src/peers.rs', 'harness/sampler/src/l1map.rs', 'harness/src/main.rs'],
                      records=recs)


def record(m, res, CASE, at):
    rel = [dict(offset=r['offset'], kind=r['kind'], addend=r['addend'], width=4, symbol=r['symbol'])
           for r in m['rel']]
    return dict(start=int(CASE['address'], 16), end=int(CASE['end'], 16), symbol=m['symbol'], source_offset=at,
               target_sha256=res['target_body_sha256'], source_body_sha256=res['model_body_sha256'],
               relocations=rel, comparison=dict(raw_equal_bytes=res['raw_equal'],
                                                masked_differing_bytes=res['masked_differing_bytes'],
                                                equal_insns=res['equal_insns'], insns=res['target_insns'],
                                                cfi_equal=res['cfi_equal'], lsda_equal=res['lsda_equal']))


def main():
    if '--rebuild' in sys.argv or '--write' in sys.argv:
        m = build()
        if '--write' in sys.argv:
            (HERE / 'model.json').write_text(json.dumps(dict(models=m), indent=1) + '\n', encoding="utf-8")
        else:
            pl02.need(m == json.loads((HERE / 'model.json').read_text(encoding="utf-8"))['models'], 'rebuilt model differs from model.json')
    m = json.loads((HERE / 'model.json').read_text(encoding="utf-8"))['models']
    res = [compare(x, c) for x, c in zip(m, CASES['cases'])]
    body, rec = records(m, res)
    if '--write' in sys.argv:
        (HERE / 'result.json').write_text(json.dumps(dict(results=res), indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(body)
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
    else:
        want = json.loads((HERE / 'result.json').read_text(encoding="utf-8"))['results']
        pl02.need(res == want, 'result differs from result.json')
        pl02.need((HERE / 'bodies.bin').read_bytes() == body, 'bodies.bin differs')
        pl02.need(json.loads((HERE / 'records.json').read_text(encoding="utf-8")) == rec, 'records.json differs')
    for r in res:
        print(json.dumps({k: v for k, v in r.items() if k != 'insn_blocks'}, indent=1))
        for b in r['insn_blocks']:
            print('DIFF', r['address'], b[0], 'model', b[1], b[2], 'target', b[3], b[4], '| M:', b[5][:120], '| T:', b[6][:120])
    print('OK partial comparison reproduced')


if __name__ == '__main__':
    main()
