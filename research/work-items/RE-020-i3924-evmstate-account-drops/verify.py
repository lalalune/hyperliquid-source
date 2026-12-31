"""Rebuild this packet's crate and compare the selected functions with node #115.

  verify.py            check the committed records and bodies against the node (no build)
  verify.py --build    also rebuild the crate (cargo, rustc 1.95.0, --locked) and require the same bodies
  verify.py --write    rebuild and write bodies.bin and records.json

Every byte outside a linker relocation field must be equal. Target displacements are decoded only to
name the destination of each field; they are never written into a rebuilt body. Each destination is
then compared by content: jump tables by arm offset, data and strings by bytes, pointers through their
relative relocations, callees by complete body. A destination whose content was not shown equal is
recorded as unproven, never silently accepted.
"""
import argparse, bisect, hashlib, json, os, re, struct, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FEATURES = 'alloy-primitives/rand,revm/optional_balance_check,revm/optional_block_gas_limit,revm/optional_no_base_fee'
RUSTFLAGS = '-Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--no-relax -Awarnings'


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


class Elf:
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        shoff, = struct.unpack_from('<Q', b, 40)
        shn, six = struct.unpack_from('<HH', b, 60)
        sh = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + 64 * i) for i in range(shn)]
        text = lambda o: b[o:b.find(b'\0', o)].decode()
        self.sec = {text(sh[six][4] + s[0]): s for s in sh}
        self.load = [s for s in sh if s[2] & 2 and s[1] != 8]
        self.rel, self.funcs, self.objs, self.fields = {}, {}, [], []
        for k in ('.rela.dyn', '.rela.plt'):
            s = self.sec.get(k)
            if not s:
                continue
            for i in range(s[5] // 24):
                o, inf, ad = struct.unpack_from('<QQq', b, s[4] + 24 * i)
                if inf & 0xffffffff == 8:
                    self.rel[o] = ad
                else:
                    n, = struct.unpack_from('<I', b, sh[s[6]][4] + 24 * (inf >> 32))
                    self.rel[o] = text(sh[sh[s[6]][6]][4] + n)
        s = self.sec.get('.symtab')
        if s:
            st = sh[s[6]][4]
            for i in range(s[5] // 24):
                n, info, _, shx, val, size = struct.unpack_from('<IBBHQQ', b, s[4] + 24 * i)
                if shx == 0 or shx >= shn or not size:
                    continue
                if info & 15 == 2:
                    self.funcs.setdefault(val, (size, text(st + n)))
                elif info & 15 == 1:
                    self.objs.append((val, size, text(st + n)))
            self.objs.sort()
        s = self.sec.get('.rela.text')
        if s:
            self.fields = sorted((o, inf & 0xffffffff, ad) for o, inf, ad in
                                 struct.iter_unpack('<QQq', b[s[4]:s[4] + s[5]]))

    def read(self, va, n):
        for s in self.load:
            if s[3] <= va and va + n <= s[3] + s[5]:
                return self.b[s[4] + va - s[3]:s[4] + va - s[3] + n]
        return None

    def plt(self, va):
        """Import name behind a PLT stub (an indirect jmp through a named GOT slot), or None."""
        s = self.read(va, 16) or b''
        i = s.find(b'\xff\x25')
        name = self.rel.get(va + i + 6 + struct.unpack_from('<i', s, i + 2)[0]) if 0 <= i <= 10 else None
        return name if isinstance(name, str) else None

    def within(self, va, name):
        s = self.sec.get(name)
        return bool(s) and s[3] <= va < s[3] + s[5]


def node_fdes(elf):
    h = elf.sec['.eh_frame_hdr']
    n, = struct.unpack_from('<I', elf.b, h[4] + 8)
    out = {}
    for i in range(n):
        a, f = struct.unpack_from('<ii', elf.b, h[4] + 12 + 8 * i)
        out[h[3] + a] = struct.unpack('<I', elf.read(h[3] + f + 12, 4))[0]
    return out


def registered():
    """start -> (id, label) of every registered node #115 window."""
    out = {}
    for p in [ROOT / 'research/byte-windows.json'] + sorted((ROOT / 'research/byte-windows').glob('*.json')):
        for w in json.loads(p.read_text()).get('windows', []):
            if w.get('target') == 'node115':
                out[w['start']] = (w['id'], w.get('label', ''))
    return out


def operands(elf, start, size):
    """field offset -> (address the operand names, mnemonic, operand width) for rip-relative and branch fields."""
    import capstone
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_FS, X86_REG_RIP
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = {}
    for i in md.disasm(elf.read(start, size), start):
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                out[i.address - start + i.disp_offset] = (i.address + i.size + o.mem.disp, i.mnemonic, o.size)
            elif o.type == X86_OP_IMM and i.mnemonic[0] in 'jc' and i.imm_size == 4:
                out[i.address - start + i.imm_offset] = (o.imm, i.mnemonic, 0)
            elif o.type == X86_OP_MEM and o.mem.segment == X86_REG_FS and o.mem.base == 0 and i.disp_size == 4:
                out[i.address - start + i.disp_offset] = (o.mem.disp, 'tls', o.size)
    return out


def rows_of(elf, start, size):
    i = bisect.bisect_left(elf.fields, (start, 0, -1 << 62))
    out = []
    while i < len(elf.fields) and elf.fields[i][0] < start + size:
        o, k, a = elf.fields[i]
        if not out or out[-1][0] != o - start:
            out.append((o - start, k, a))
        i += 1
    return out


def masked(body, rows):
    b = bytearray(body)
    for o, _, _ in rows:
        b[o:o + 4] = bytes(4)
    return bytes(b)


class Pair:
    """Content comparison of one rebuilt image with the node."""
    def __init__(self, mine, node, fde):
        self.m, self.n, self.fde, self.memo = mine, node, fde, {}
        self.known, self.near = registered(), {}

    def callee(self, a, t, how):
        name = self.m.funcs.get(a, (0, '?'))[1]
        if self.code(a, t):
            return how + 'callee-body-equal', name
        w, stem = self.known.get(t), re.sub(r'17h[0-9a-f]{16}E.*', '', name)
        if w and re.search(r'(^|[^A-Za-z0-9])' + re.escape(stem) + r'(17h[0-9a-f]{16}|[^A-Za-z0-9]|$)', w[1]):
            return how + 'callee-named-by-registered-window:' + w[0], name
        return None, name

    def code(self, a, t):
        if (a, t) not in self.memo:
            f = self.m.funcs.get(a)
            if not f or self.fde.get(t) != f[0]:
                return False
            rows = rows_of(self.m, a, f[0])
            self.memo[a, t] = masked(self.m.read(a, f[0]), rows) == masked(self.n.read(t, f[0]), rows)
        return self.memo[a, t]

    def words(self, a, t, size, depth=0):
        """Equal data of size bytes; pointers are followed, a pointer/length pair compares that many bytes."""
        i = 0
        while i < size:
            p, q = self.m.rel.get(a + i), self.n.rel.get(t + i)
            if p is None and q is None:
                x, y = self.m.read(a + i, 1), self.n.read(t + i, 1)
                if x is None or x != y:
                    return False
                i += 1
                continue
            if type(p) is not type(q):
                return False
            if isinstance(p, str):
                if p != q:
                    return False
            elif self.m.within(p, '.text'):
                if not self.code(p, q):
                    return False
            else:
                w = self.m.read(a + i + 8, 8) if i + 16 <= size and a + i + 8 not in self.m.rel else None
                n = struct.unpack('<Q', w)[0] if w else 0
                if not 0 < n <= 4096 or depth > 3 or not self.words(p, q, n, depth + 1):
                    return False
            i += 8
        return True

    def nearby(self, start, size):
        """lea target -> small immediates in the surrounding instructions (string length candidates, longest first)."""
        if start not in self.near:
            import capstone
            from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.detail = True
            code, out = list(md.disasm(self.m.read(start, size), start)), {}
            for k, i in enumerate(code):
                for o in i.operands if i.mnemonic == 'lea' else ():
                    if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                        imm = {p.imm for j in code[max(0, k - 4):k + 5] if j.mnemonic == 'mov'
                               for p in j.operands if p.type == X86_OP_IMM and 0 < p.imm <= 400}
                        out.setdefault(i.address + i.size + o.mem.disp, set()).update(imm)
            self.near[start] = {a: sorted(v, reverse=True) for a, v in out.items()}
        return self.near[start]

    def location(self, elf, a):
        """core::panic::Location at a -> (crate and path without version or source root, line, column)."""
        p, b = elf.rel.get(a), elf.read(a + 8, 16)
        if not isinstance(p, int) or a + 8 in elf.rel or b is None:
            return None
        n, line, col = struct.unpack('<QII', b)
        path = elf.read(p, n) if 4 < n < 400 else None
        if not path or not path.endswith(b'.rs') or not line or not col:
            return None
        name = re.sub(r'^.*/(registry/src/[^/]+|z_vendor|vendor|rustc/[0-9a-f]+|rustlib/src/rust)/', '', path.decode())
        return re.sub(r'^([A-Za-z0-9_-]+?)-[0-9]+[.][0-9][^/]*/', r'\1/', name), line, col

    def table(self, a, t, ma, ta, size):
        n = 0
        while True:
            x, y = self.m.read(a + 4 * n, 4), self.n.read(t + 4 * n, 4)
            if x is None or y is None:
                return n
            d = a + struct.unpack('<i', x)[0] - ma
            if not 0 <= d < size or t + struct.unpack('<i', y)[0] - ta != d:
                return n
            n += 1

    def field(self, a, t, op, width, ma, ta, size, lengths):
        """-> (proof, description); proof None means unproven."""
        m, n = self.m, self.n
        if m.within(a, '.text'):
            return self.callee(a, t, '')
        if op in ('call', 'jmp') and m.plt(a):
            return ('import-name-equal' if m.plt(a) == n.plt(t) else None), m.plt(a)
        if a in m.rel and t in n.rel and (m.within(a, '.got') or op in ('call', 'jmp')):
            p, q = m.rel[a], n.rel[t]
            if isinstance(p, str) or isinstance(q, str):
                return ('import-name-equal' if p == q else None), str(p)
            if m.within(p, '.text'):
                return self.callee(p, q, 'got-')
            return None, 'GOT data pointer'
        if op == 'lea':
            k = self.table(a, t, ma, ta, size)
            if k >= 2:
                return 'jump-table-equal:%d' % k, 'jump table'
            x, y = self.location(m, a), self.location(n, t)
            if x or y:
                return ('location-equal' if x == y else None), '%s:%d:%d' % x + (
                    '' if x == y else ' (node %s:%d:%d)' % y if y else ' (node: none)') if x else 'data'
        j = bisect.bisect_right(m.objs, (a, 1 << 62, '')) - 1
        if j >= 0 and m.objs[j][0] <= a < m.objs[j][0] + m.objs[j][1]:
            left = m.objs[j][0] + m.objs[j][1] - a
            if self.words(a, t, left):
                return 'data-equal:%d' % left, m.objs[j][2]
        if op != 'lea' and width and m.read(a, width) is not None:
            return ('data-equal:%d' % width if self.words(a, t, width) else None), 'constant'
        for k in list(lengths) + self.nearby(ma, size).get(a, []):
            if m.read(a, k) is not None and self.words(a, t, k):
                return 'data-equal:%d' % k, 'bytes'
        return None, 'data'


def compare(mine, node, fde, spec):
    records, bodies, pair = [], b'', Pair(mine, node, fde)
    for w in spec['windows']:
        start, end = int(w['start'], 16), int(w['end'], 16)
        size = end - start
        require(fde.get(start) == size, 'native FDE %#x' % start)
        found = [(a, f) for a, f in sorted(mine.funcs.items()) if f[0] == size and re.search(w['symbol'], f[1])]
        target, best = node.read(start, size), None
        for a, f in found:
            rows = rows_of(mine, a, size)
            if masked(mine.read(a, size), rows) != masked(target, rows):
                continue
            mo, no, rel = operands(mine, a, size), operands(node, start, size), []
            for o, kind, addend in rows:
                require(o in mo and o in no, '%#x: relocation +%#x is no operand' % (start, o))
                (x, op, width), y = mo[o], no[o][0]
                if op == 'tls':
                    rel.append(dict(offset=o, width=4, kind=kind, addend=addend, destination=hex(y), operand=op,
                                    rebuilt='thread-pointer offset %#x (R_X86_64_TPOFF32, local exec)' % x, proof=None))
                    continue
                proof, what = pair.field(x, y, op, width, a, start, size, w.get('lengths', []))
                rel.append(dict(offset=o, width=4, kind=kind, addend=addend, destination=hex(y), operand=op,
                                rebuilt=what, proof=proof))
            bad = sum(r['proof'] is None for r in rel)
            if best is None or bad < best[0]:
                best = (bad, a, f, rel)
        require(best, '%#x: no rebuilt %r of %d bytes is equal outside relocations (%d candidates)' % (
            start, w['symbol'], size, len(found)))
        bad, a, f, rel = best
        body = mine.read(a, size)
        records.append(dict(start=start, end=end, symbol=f[1], source_offset=len(bodies),
                            source_body_sha256=hashlib.sha256(body).hexdigest(),
                            target_body_sha256=hashlib.sha256(target).hexdigest(), unproven=bad, relocations=rel))
        bodies += body
    return records, bodies


def check(records, bodies, node, fde):
    for r in records:
        size = r['end'] - r['start']
        body, target = bodies[r['source_offset']:r['source_offset'] + size], node.read(r['start'], size)
        require(fde.get(r['start']) == size, 'native FDE %#x' % r['start'])
        require(hashlib.sha256(body).hexdigest() == r['source_body_sha256']
                and hashlib.sha256(target).hexdigest() == r['target_body_sha256'], 'digest %#x' % r['start'])
        rows = [(x['offset'], x['kind'], x['addend']) for x in r['relocations']]
        require(masked(body, rows) == masked(target, rows), 'bytes outside relocations %#x' % r['start'])
        ops = operands(node, r['start'], size)
        for x in r['relocations']:
            require(hex(ops[x['offset']][0]) == x['destination'], 'destination %#x+%#x' % (r['start'], x['offset']))
        print('%#x..%#x %5d B, %3d relocation fields, %d unproven: equal outside relocations' % (
            r['start'], r['end'], size, len(rows), r['unproven']))
        for x in r['relocations']:
            if x['proof'] is None:
                print('    unproven +%#x %s -> %s (rebuilt: %s)' % (
                    x['offset'], x['operand'], x['destination'], x['rebuilt']))
    print('OK: %d functions, %d bytes, %d relocation fields, %d destinations with unproven content' % (
        len(records), sum(r['end'] - r['start'] for r in records),
        sum(len(r['relocations']) for r in records), sum(r['unproven'] for r in records)))


def build():
    work = Path(os.environ.get('TMPDIR') or tempfile.gettempdir())
    with tempfile.TemporaryDirectory(dir=work) as temp:
        env = dict(os.environ, RUSTFLAGS=RUSTFLAGS, CARGO_TARGET_DIR=temp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--quiet',
                        '--target', 'x86_64-unknown-linux-gnu', '--features', FEATURES,
                        '--config', 'profile.release.package.w7_evm_alloy_revm_crypto.codegen-units=8'],
                       check=True, cwd=HERE / 'crate', env=env)
        return Elf(next(p for p in (Path(temp) / 'x86_64-unknown-linux-gnu/release').iterdir()
                        if p.is_file() and not p.suffix and not p.name.startswith('.')))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args(argv)
    require(hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA, 'node #115 digest')
    node = Elf(NODE)
    fde = node_fdes(node)
    if args.build or args.write:
        records, bodies = compare(build(), node, fde, json.loads((HERE / 'spec.json').read_text()))
        if args.write:
            (HERE / 'bodies.bin').write_bytes(bodies)
            (HERE / 'records.json').write_text(json.dumps(dict(node_sha256=SHA, records=records), indent=1) + '\n')
        require((HERE / 'bodies.bin').read_bytes() == bodies, 'committed bodies.bin')
        require(json.loads((HERE / 'records.json').read_text())['records'] == records, 'committed records.json')
        print('rebuilt: %d functions equal the committed bodies' % len(records))
    check(json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)['records'], (HERE / 'bodies.bin').read_bytes(), node, fde)


if __name__ == '__main__':
    main()
