'''RE-015 / 3909: census of every relocation field in the 40 node 115 global_constants CGU FDEs and Chain::fmt.

Every displacement/branch field that may carry a relocation in the 40 relocation-qualified CGU
windows (0x1772f80..0x1778ad7, plus Chain::fmt 0x1778c60) is classified by its node 115 destination and checked against the
harness build of RE-015-node115-constants-cgu-data-identity:

  cgu_code                start of a relocation-qualified CGU window (one-to-one map)
  extra_code              other .text target: a relocation-qualified window, or a body compared
                          equal outside relocation fields
  plt                     PLT stub whose JUMP_SLOT symbol is the same in both images
  rodata_cgu, relro_cgu, aws_table   already accounted byte for byte by the data-identity packet
  rodata_pool             merged constant outside the CGU blocks; extent taken from code
                          (load operand size, a following mov edx/[mem], imm length, or a
                          parsed fmt template), bytes compared over that extent
  relro_other             a core::panic::Location outside the CGU block (path, line, column)
  got                     GOT slot: relocation type equal; RELATIVE target mapped, body compared
Also: the LazyLock STATIC_CONFIG object in .data (node 0x64f06c0, reached through GOT 0x64e0918).

Static comparison only: the captured node binary is read, never executed.
'''
from __future__ import annotations
import argparse, hashlib, importlib.util, json, struct, subprocess
from collections import Counter
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DATA = ROOT / 'research/work-items/RE-015-node115-constants-cgu-data-identity/verify.py'
_s = importlib.util.spec_from_file_location('re015_cgu_data', DATA)
D = importlib.util.module_from_spec(_s)
_s.loader.exec_module(D)
V = D.V
NODE = D.NODE
CGU = V.CGU
SCOPE_EXTRA = [0x1778C60]
BLOCKS = dict((n, (s, e)) for n, s, e in D.BLOCKS)
STATIC_CONFIG = (0x64F06C0, 0x58, 0x64E0918)
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sections(img):
    e = img.data
    shoff = struct.unpack_from('<Q', e, 0x28)[0]
    se, sn, si = struct.unpack_from('<HHH', e, 0x3A)
    hdr = [struct.unpack_from('<IIQQQQIIQQ', e, shoff + i * se) for i in range(sn)]
    st = hdr[si][4]
    out = dict()
    for h in hdr:
        out[e[st + h[0]: e.index(b'\0', st + h[0])].decode()] = h
    return out


def section_of(img, a):
    for n, h in sections(img).items():
        if h[3] and h[3] <= a < h[3] + h[5]:
            return n
    return None


def relocs(img):
    '''offset -> (type, symbol name or None, addend) for .rela.dyn and .rela.plt.'''
    if hasattr(img, '_all_rel'):
        return img._all_rel
    S = sections(img)
    e = img.data
    dyn, dstr = S['.dynsym'], S['.dynstr']

    def sym(i):
        n = struct.unpack_from('<I', e, dyn[4] + i * 24)[0]
        return e[dstr[4] + n: e.index(b'\0', dstr[4] + n)].decode()
    R = dict()
    for name in ('.rela.dyn', '.rela.plt'):
        h = S[name]
        for off in range(h[4], h[4] + h[5], 24):
            ro, info, add = struct.unpack_from('<QQq', e, off)
            R[ro] = (info & 0xFFFFFFFF, sym(info >> 32) if info >> 32 else None, add)
    img._all_rel = R
    return R


def template_len(img, a):
    '''Length of a rustc 1.95 fmt template: 0 ends; b<0x80 literal of b bytes; 0xc0 argument then trailing literal length (0 ends).'''
    k = 0
    while k < 512:
        b = img.read(a + k, 1)[0]
        if b == 0:
            return k + 1
        if b < 0x80:
            k += 1 + b
        elif b == 0xC0:
            n = img.read(a + k + 1, 1)[0]
            if n == 0:
                return k + 2
            if n >= 0x80:
                return None
            k += 2 + n
        else:
            return None
    return None


def extent(node, insns, i, a):
    '''Referenced extent at node address a, derived from the node instruction stream only.'''
    ins = insns[i]
    mem = [op.size for op in ins.operands if op.type == capstone.x86.X86_OP_MEM]
    if ins.mnemonic != 'lea':
        return max(mem), 'operand_size'
    for nx in insns[i + 1: i + 4]:
        ops = nx.operands
        if nx.mnemonic == 'mov' and len(ops) == 2 and ops[1].type == capstone.x86.X86_OP_IMM and 0 < ops[1].imm <= 64:
            if ops[0].type == capstone.x86.X86_OP_REG and nx.reg_name(ops[0].reg) == 'edx':
                return ops[1].imm, 'mov_edx_len'
            if ops[0].type == capstone.x86.X86_OP_MEM and ops[0].size == 8:
                return ops[1].imm, 'mov_mem_len'
    n = template_len(node, a)
    return (n, 'fmt_template') if n else (None, 'unknown')


def classify_target(node, a):
    for n, (s, e) in BLOCKS.items():
        if s <= a < e:
            return n
    if CGU[0] <= a < CGU[1]:
        return 'cgu_code'
    sec = section_of(node, a)
    return dict([('.text', 'extra_code'), ('.plt', 'plt'), ('.rodata', 'rodata_pool'),
                 ('.data.rel.ro', 'relro_other'), ('.got', 'got')]).get(sec, 'other:%s' % sec)


def reloc_kind(ins, tclass):
    '''psABI relocation type for the field: GOTPCRELX 41 / REX_GOTPCRELX 42, PLT32 4, PC32 2.'''
    if tclass == 'got':
        return 42 if ins.mnemonic == 'mov' else 41
    if ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_JUMP):
        return 4
    return 2


OWN = 'research/work-items/' + HERE.name + '/'


def registered():
    '''Registered node 115 window ids by start, excluding the windows this packet registers.'''
    idx = dict()
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    ws = list(reg.get('windows', []))
    for p in reg.get('shards', []):
        ws += json.loads((ROOT / p).read_text())['windows']
    for w in ws:
        if w.get('target') == 'node115' and not w.get('evidence', '').startswith(OWN):
            idx.setdefault(w['start'], []).append(w['id'])
    return idx


def nm(app):
    out = subprocess.run(['nm', '-S', '--defined-only', str(app)], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4:
            rows.append((int(p[0], 16), int(p[1], 16), p[3]))
    return rows


def symsize(app, a):
    for s, z, n in nm(app):
        if s == a and z:
            return z
    return None


def symaddr(app, frag):
    hits = [s for s, z, n in nm(app) if frag in n and 'global_constants' in n]
    assert len(hits) == 1, hits
    return hits[0]


def collect(app: Path):
    V.EXTRA = D.EXTRA
    rec, _ = V.analyse(app)
    node, ours = V.Img(NODE), V.Img(app)
    wins = dict()
    for r in rec['records']:
        if r.get('status') == 'relocation_qualified':
            wins[int(r['node_va'], 16)] = (int(r['our_va'], 16), r['size'])
    dmap, refs = dict(), []
    for n, (o, z) in sorted(wins.items()):
        if not (CGU[0] <= n < CGU[1] or n in SCOPE_EXTRA):
            continue
        insns = list(CS.disasm(node.read(n, z), n))
        at = dict()
        for i, ins in enumerate(insns):
            for k in range(ins.size):
                at[k + ins.address - n] = i
        for k, d, nd in V.compare(node.read(n, z), n, ours.read(o, z), o)['pairs']:
            assert dmap.get(nd, d) == d, hex(nd)
            dmap[nd] = d
            ins = insns[at[k]]
            c = classify_target(node, nd)
            refs.append(dict(fn=hex(n), site=hex(ins.address), field_offset=k, insn=ins.mnemonic,
                             node_target=hex(nd), our_target=hex(d), cls=c, kind=reloc_kind(ins, c),
                             addend=n + k - ins.address - ins.size, insn_index=at[k]))
    return node, ours, wins, dmap, refs


def check_target(app, node, ours, wins, dmap, r, blob, reg):
    NR, OR = relocs(node), relocs(ours)
    a, b, c = int(r['node_target'], 16), int(r['our_target'], 16), r['cls']
    t = dict(cls=c, our_target=r['our_target'])
    if c == 'cgu_code':
        t['ok'] = a in wins and wins[a][0] == b
    elif c == 'extra_code' and a in wins:
        t.update(ok=wins[a][0] == b, target_kind='window')
    elif c == 'extra_code':
        zn, zo = node.fdes.get(a, a) - a, ours.fdes.get(b, b) - b
        same = zn == zo > 0 and V.compare(node.read(a, zn), a, ours.read(b, zo), b) is not None
        t.update(ok=same, target_kind='function', node_size=zn, our_size=zo, body_relocation_qualified=same,
                 registered=reg.get(a, []))
        if same:
            t.update(blob_offset=len(blob), sha256=hashlib.sha256(ours.read(b, zo)).hexdigest())
            blob += ours.read(b, zo)
    elif c == 'plt':
        ns = NR.get(a + 6 + struct.unpack('<i', node.read(a + 2, 4))[0])
        os_ = OR.get(b + 6 + struct.unpack('<i', ours.read(b + 2, 4))[0])
        t.update(node_slot=list(ns), our_slot=list(os_), ok=ns[0] == os_[0] == 7 and ns[1] == os_[1])
    elif c in BLOCKS:
        t.update(ok=True, note='accounted by RE-015-node115-constants-cgu-data-identity')
    elif c == 'rodata_pool':
        fn = int(r['fn'], 16)
        insns = list(CS.disasm(node.read(fn, wins[fn][1]), fn))
        n, how = extent(node, insns, r['insn_index'], a)
        t.update(length=n, length_basis=how, blob_offset=len(blob))
        t['ok'] = bool(n) and node.read(a, n) == ours.read(b, n)
        if n:
            blob += ours.read(b, n)
            t['sha256'] = hashlib.sha256(ours.read(b, n)).hexdigest()
    elif c == 'relro_other':
        ln, lo = node.location(a), ours.location(b)
        t.update(node_location=list(ln) if ln else None,
                 ok=ln is not None and ln == lo and node.read(a + 8, 16) == ours.read(b + 8, 16))
    elif c == 'got':
        x, y = NR.get(a), OR.get(b)
        t.update(node_reloc=list(x) if x else None, our_reloc_type=y[0] if y else None)
        if x and y and x[0] == y[0] == 6:
            t.update(ok=x[1] == y[1], target_kind='glob_dat:%s' % x[1])
        elif x and y and x[0] == y[0] == 8:
            ta, tb = x[2], y[2]
            t.update(our_slot_target=hex(tb))
            if dmap.get(ta, tb) != tb:
                t.update(ok=False, target_kind='map_conflict')
            elif ta in wins:
                t.update(ok=wins[ta][0] == tb, target_kind='cgu_window')
            elif ta in node.fdes and tb in ours.fdes:
                zn, zo = node.fdes[ta] - ta, ours.fdes[tb] - tb
                same = zn == zo and V.compare(node.read(ta, zn), ta, ours.read(tb, zo), tb) is not None
                t.update(ok=True, target_kind='function', node_size=zn, our_size=zo,
                         body_relocation_qualified=same, registered=reg.get(ta, []))
                if same:
                    t.update(blob_offset=len(blob), sha256=hashlib.sha256(ours.read(tb, zo)).hexdigest())
                    blob += ours.read(tb, zo)
            else:
                sz = symsize(app, tb)
                same = bool(sz) and node.read(ta, sz) == ours.read(tb, sz)
                t.update(ok=same, target_kind='data', length=sz, blob_offset=len(blob))
                if sz:
                    t['sha256'] = hashlib.sha256(ours.read(tb, sz)).hexdigest()
                    blob += ours.read(tb, sz)
        else:
            t['ok'] = False
    else:
        t['ok'] = False
    dmap.setdefault(a, b)
    return t


def static_config(app, node, ours, wins, blob):
    NR, OR = relocs(node), relocs(ours)
    a, n, g = STATIC_CONFIG
    b = symaddr(app, 'STATIC_CONFIG')
    nr = dict((k, NR[a + k][2]) for k in range(0, n, 8) if a + k in NR)
    orl = dict((k, OR[b + k][2]) for k in range(0, n, 8) if b + k in OR)
    ob = ours.read(b, n)
    masked = set(x for k in nr for x in range(k, k + 8))
    diffs = [k for k in range(n) if k not in masked and node.read(a + k, 1) != ob[k:k + 1]]
    sc = dict(node_va=hex(a), size=n, our_size=symsize(app, b), node_got=hex(g), node_got_target=hex(NR[g][2]),
              node_section=section_of(node, a), our_section=section_of(ours, b),
              node_relocs=dict((str(k), hex(v)) for k, v in nr.items()),
              our_relocs=dict((str(k), hex(v)) for k, v in orl.items()),
              raw_equal_bytes=n - len(masked) - len(diffs), reloc_bytes=len(masked), raw_diffs=diffs,
              blob_offset=len(blob), sha256=hashlib.sha256(ob).hexdigest())
    sc['ok'] = (NR[g][0] == 8 and NR[g][2] == a and not diffs and nr.keys() == orl.keys() and n == sc['our_size']
                and all(v in wins and wins[v][0] == orl[k] for k, v in nr.items()))
    blob += ob
    return sc


def analyse(app: Path):
    node, ours, wins, dmap, refs = collect(app)
    blob, targets, reg = bytearray(), dict(), registered()
    for r in refs:
        if r['node_target'] not in targets:
            targets[r['node_target']] = check_target(app, node, ours, wins, dmap, r, blob, reg)
    sc = static_config(app, node, ours, wins, blob)
    fun = dict((k, t) for k, t in targets.items() if t['cls'] == 'got' and t.get('target_kind') == 'function')
    summary = dict(
        cgu_windows=sum(1 for n in wins if CGU[0] <= n < CGU[1]),
        scope_extra_windows=[hex(n) for n in SCOPE_EXTRA if n in wins],
        extra_code_targets_body_relocation_qualified=sorted(k for k, t in targets.items() if t['cls'] == 'extra_code' and t.get('target_kind') == 'function' and t['ok']),
        fields=len(refs), fields_by_class=dict(sorted(Counter(r['cls'] for r in refs).items())),
        distinct_targets=len(targets),
        distinct_targets_by_class=dict(sorted(Counter(t['cls'] for t in targets.values()).items())),
        distinct_targets_ok=sum(1 for t in targets.values() if t['ok']),
        rodata_pool_bytes_equal=sum(t['length'] for t in targets.values() if t['cls'] == 'rodata_pool' and t['ok']),
        got_slots=sum(1 for t in targets.values() if t['cls'] == 'got'),
        got_function_targets=len(fun),
        got_function_targets_body_relocation_qualified=sorted(k for k, t in fun.items() if t['body_relocation_qualified']),
        got_function_targets_unequal_extent=sorted(k for k, t in fun.items() if not t['body_relocation_qualified']),
        got_function_targets_equal_unregistered=sorted(k for k, t in fun.items() if t['body_relocation_qualified'] and not t['registered']),
        static_config_ok=sc['ok'])
    return dict(schema_version=1, issue=3909, target_sha256=V.NODE_SHA, app_sha256=ours.sha, summary=summary,
                references=refs, targets=targets, static_config=sc), bytes(blob)


def check_committed(rec=None, blob=None):
    '''Offline: re-derive every node-side fact from the node binary and the committed harness bytes.'''
    rec = rec or json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    blob = blob if blob is not None else (HERE / 'ours-ref.bin').read_bytes()
    node = V.Img(NODE)
    assert node.sha == V.NODE_SHA, 'node 115 digest mismatch'
    NR = relocs(node)
    seen = Counter()
    cache = dict()
    for r in rec['references']:
        fn = int(r['fn'], 16)
        if fn not in cache:
            cache[fn] = list(CS.disasm(node.read(fn, node.fdes[fn] - fn), fn))
        ins = cache[fn][r['insn_index']]
        assert hex(ins.address) == r['site'], r
        dest = [d for k, d in V.fields(node.read(fn, node.fdes[fn] - fn), fn) if k == r['field_offset']]
        assert dest and hex(dest[0]) == r['node_target'], r
        c = classify_target(node, dest[0])
        assert c == r['cls'] and reloc_kind(ins, c) == r['kind'], r
        assert r['addend'] == fn + r['field_offset'] - ins.address - ins.size, r
        seen[c] += 1
    for k, t in rec['targets'].items():
        a = int(k, 16)
        if t['cls'] == 'plt':
            ns = NR.get(a + 6 + struct.unpack('<i', node.read(a + 2, 4))[0])
            assert list(ns) == t['node_slot'] and t['ok'], k
        elif t['cls'] == 'rodata_pool':
            r = [x for x in rec['references'] if x['node_target'] == k][0]
            fn = int(r['fn'], 16)
            n, how = extent(node, cache[fn], r['insn_index'], a)
            assert (n, how) == (t['length'], t['length_basis']) and t['ok'], k
            assert node.read(a, n) == blob[t['blob_offset']: t['blob_offset'] + n], k
            assert hashlib.sha256(node.read(a, n)).hexdigest() == t['sha256'], k
        elif t['cls'] == 'relro_other':
            assert list(node.location(a)) == t['node_location'] and t['ok'], k
        elif t['cls'] == 'extra_code' and t.get('target_kind') == 'function':
            z = t['node_size']
            ob = blob[t['blob_offset']: t['blob_offset'] + z]
            assert node.fdes[a] - a == z and hashlib.sha256(ob).hexdigest() == t['sha256'], k
            assert V.compare(node.read(a, z), a, ob, int(t['our_target'], 16)) is not None, k
        elif t['cls'] == 'got':
            assert list(NR[a]) == t['node_reloc'], k
            if t.get('blob_offset') is not None and t.get('target_kind') == 'function':
                ta, z = NR[a][2], t['node_size']
                ob = blob[t['blob_offset']: t['blob_offset'] + z]
                assert node.fdes[ta] - ta == z and hashlib.sha256(ob).hexdigest() == t['sha256'], k
                assert V.compare(node.read(ta, z), ta, ob, int(t['our_slot_target'], 16)) is not None, k
            if t.get('target_kind') == 'data':
                ta, z = NR[a][2], t['length']
                assert node.read(ta, z) == blob[t['blob_offset']: t['blob_offset'] + z], k
    sc = rec['static_config']
    a, n, g = STATIC_CONFIG
    assert NR[g][0] == 8 and NR[g][2] == a and section_of(node, a) == '.data' == sc['node_section']
    nr = dict((str(k), hex(NR[a + k][2])) for k in range(0, n, 8) if a + k in NR)
    assert nr == sc['node_relocs'], nr
    ob = blob[sc['blob_offset']: sc['blob_offset'] + n]
    masked = set(x for k in nr for x in range(int(k), int(k) + 8))
    assert all(node.read(a + k, 1) == ob[k:k + 1] for k in range(n) if k not in masked)
    assert sc['blob_offset'] + n == len(blob)
    win = json.loads((HERE / 'windows.json').read_text())
    assert win == json.loads(json.dumps(window_records(rec, blob))), 'windows.json drifted'
    res = dict(references_rechecked=sum(seen.values()), blob_bytes=len(blob))
    res.update(rec['summary'])
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild', action='store_true', help='rebuild the data-identity harness and re-derive records')
    ap.add_argument('--app', type=Path, help='analyse an already built harness binary')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    if a.rebuild or a.app:
        app = a.app or D.build(DATA.parent / 'harness', ROOT / 'work/re015-cgu-data-identity')
        rec, blob = analyse(app)
        if a.write:
            (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + chr(10))
            (HERE / 'ours-ref.bin').write_bytes(blob)
            (HERE / 'windows.json').write_text(json.dumps(window_records(rec, blob), indent=1) + chr(10))
        print(json.dumps(check_committed(rec, blob), indent=1))
    else:
        print(json.dumps(check_committed(), indent=1))


def window_records(rec, blob):
    '''Relocation records for relocation-qualified GOT/extra-code target bodies not yet registered.'''
    node = V.Img(NODE)
    out = []
    for k, t in sorted(rec['targets'].items()):
        if not (t.get('target_kind') == 'function' and t.get('body_relocation_qualified') and not t['registered']):
            continue
        a = t['node_reloc'][2] if t['cls'] == 'got' else int(k, 16)
        z = t['node_size']
        src = blob[t['blob_offset']: t['blob_offset'] + z]
        code = node.read(a, z)
        at = dict()
        for i in CS.disasm(code, a):
            for j in range(i.size):
                at[i.address - a + j] = i
        rows = []
        for j, d in V.fields(code, a):
            i = at[j]
            rows.append(dict(offset=j, kind=reloc_kind(i, classify_target(node, d)), width=4,
                             addend=a + j - i.address - i.size))
        out.append(dict(start=a, end=a + z, reached_from=k, source_offset=t['blob_offset'],
                        source_body_sha256=hashlib.sha256(src).hexdigest(),
                        target_body_sha256=hashlib.sha256(code).hexdigest(),
                        raw_equal=sum(1 for x, y in zip(code, src) if x == y), relocations=rows))
    return dict(schema_version=1, issue=3909, target_sha256=V.NODE_SHA, records=out)


if __name__ == '__main__':
    main()
