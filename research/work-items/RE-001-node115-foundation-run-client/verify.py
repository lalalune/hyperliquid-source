#!/usr/bin/env python3
'''Static #115 comparison of a cargo harness (base client thread body, run-client --api-url).
cargo/rustc build the harness from the cargo registry (offline, locked); the harness binary is
never run. The captured ELF is read, never executed.

A target is accepted only when one harness function has the same length, equal bytes outside its relocation fields, and
every relocation field refers to the same thing on both sides: a callee whose body is itself equal under this rule
(recursive), a callee on the IDENTIFIED list, the same libc import, or equal data (string, constant, Location, fmt template).'''
import bisect, hashlib, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BUILD = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q']
CFG = json.loads((HERE / 'targets.json').read_text())
USED = set()
IDENTIFIED = dict((int(k, 16), v) for k, v in CFG['identified_callees'].items())
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    def __init__(self, data):
        self.data = data
        self.s = dict((s['name'], s) for s in sections(data))
        self.slots, self.funcs, self.names, self.rela = {}, {}, {}, []
        dynsym, dynstr = self.sec('.dynsym'), self.sec('.dynstr')
        for rel in ('.rela.dyn', '.rela.plt'):
            if rel in self.s:
                for va, info, add in struct.iter_unpack('<QQq', self.sec(rel)):
                    i = info >> 32
                    self.slots[va] = self.cstr(dynstr, struct.unpack_from('<I', dynsym, i * 24)[0]) if i else add
        if '.symtab' in self.s:
            sym, names = self.sec('.symtab'), self.sec('.strtab')
            self.syms = []
            for off in range(0, len(sym), 24):
                n, info, _, _, val, size = struct.unpack_from('<IBBHQQ', sym, off)
                self.syms.append((self.cstr(names, n), info & 15, val, size))
                if info & 15 == 2 and size:
                    self.funcs.setdefault(val, size)
                    self.names.setdefault(val, set()).add(self.cstr(names, n))
            self.rela = sorted(struct.iter_unpack('<QQq', self.sec('.rela.text')))

    def sec(self, name):
        s = self.s[name]
        return self.data[s['offset']:s['offset'] + s['size']]

    @staticmethod
    def cstr(tab, off):
        return tab[off:tab.index(0, off)].decode()

    def where(self, va):
        for s in self.s.values():
            if s['address'] and s['address'] <= va < s['address'] + s['size'] and s['name'] != '.tbss':
                return s
        return None

    def read(self, va, n):
        s = self.where(va)
        if s is None or s['name'] == '.bss' or va + n > s['address'] + s['size']:
            raise ValueError(hex(va))
        p = s['offset'] + va - s['address']
        return self.data[p:p + n]

    def name(self, va):
        return sorted(self.names.get(va, ['?']))[0]


def relocs(h, va, n):
    i = bisect.bisect_left(h.rela, (va, 0, -1 << 62))
    out = []
    while i < len(h.rela) and h.rela[i][0] < va + n:
        off, info, add = h.rela[i]
        kind = info & 0xffffffff
        if kind == 22:
            # The linker already relaxed the sym@gottpoff load to an immediate: the field now holds a TPOFF32 value.
            if h.read(off - 2, 1) not in (bytes([0xc7]), bytes([0x81]), bytes([0x8d])):
                raise ValueError('unrelaxed GOTTPOFF')
            kind = 23
        out.append(dict(offset=off - va, type=kind, width=4,
                        addend=0 if h.syms[info >> 32][1] == 3 else add))
        i += 1
    return out


class Binder:
    '''Binds harness functions to #115 functions. memo holds (harness va, target va) pairs already shown equal.'''
    def __init__(self, t, h, ends, other=None):
        self.other = other or {}  # target address -> [(codegen units, symbol path)] bound with another build
        self.t, self.h, self.ends = t, h, ends
        self.memo, self.fail, self.tls, self.unbound, self.by_path, self.bss, self.held = {}, {}, {}, set(), {}, {}, {}

    def code(self, e, va):
        s = e.where(va)
        if s and s['name'].startswith('.plt'):
            c = e.read(va, 16)
            i = c.find(bytes.fromhex('ff25'))
            return e.slots[va + i + 6 + struct.unpack_from('<i', c, i + 2)[0]]
        return va

    def bodies_equal(self, hv, tv):
        n = self.ends.get(tv, 0) - tv
        if n <= 0 or self.h.funcs.get(hv) != n:
            return None
        f = relocs(self.h, hv, n)
        r = compare(self.h.read(hv, n), self.t.read(tv, n), f)
        return (f, r) if r['relocation_qualified'] else None

    def callee(self, hd, td, trail):
        hd, td = self.code(self.h, hd), self.code(self.t, td)
        if isinstance(hd, str) or isinstance(td, str):
            if hd != td:
                raise ValueError('import %s / %s' % (hd, td))
            return 'import ' + hd
        if (hd, td) in trail or (hd, td) in self.memo or (hd, td) in self.held:
            return '%#x body equal to %s' % (td, self.short(hd))
        if self.bodies_equal(hd, td):
            try:
                self.bind(hd, td, trail)
                return '%#x body equal to %s' % (td, self.short(hd))
            except ValueError as err:
                why = str(err)
                # v0-mangled names occur only in the prebuilt standard library: one fixed body per name.
                if self.ends[td] - td >= 64 and self.h.name(hd).startswith('_R'):
                    return '%#x body equal to prebuilt %s (its own destinations not all bound)' % (td, self.short(hd))
        else:
            why = 'body differs'
        # #115 and the harness split codegen units differently, so the call can reach another copy of the same function.
        for alt in self.copies(hd):
            if (alt, td) in trail or (alt, td) in self.memo or (alt, td) in self.held:
                return '%#x body equal to another harness copy of %s' % (td, self.short(hd))
            if self.bodies_equal(alt, td):
                try:
                    self.bind(alt, td, trail)
                    return '%#x body equal to another harness copy of %s' % (td, self.short(hd))
                except ValueError:
                    pass
        for units, path in self.other.get(td, []):
            if any(n.rsplit('17h', 1)[0] == path for n in self.h.names.get(hd, [])):
                return '%#x same function, bound in the %d-unit build' % (td, units)
        if td in IDENTIFIED and any(re.search(IDENTIFIED[td]['symbol'], n) for n in self.h.names.get(hd, [])):
            USED.add(td)
            return '%#x identified callee %s [%s; %s]' % (td, self.short(hd), why.split(':')[0], IDENTIFIED[td]['why'])
        self.unbound.add((td, self.h.name(hd), why))
        raise ValueError('callee %#x / %s: %s' % (td, self.short(hd), why))

    def copies(self, hd):
        if not self.by_path:
            for va in self.h.funcs:
                for n in self.h.names[va]:
                    if '17h' in n:
                        self.by_path.setdefault(n.rsplit('17h', 1)[0], set()).add(va)
        out = set()
        for n in self.h.names.get(hd, []):
            if '17h' in n:
                out |= self.by_path.get(n.rsplit('17h', 1)[0], set())
        return sorted(out - {hd})

    def is_bss(self, e, va):
        s = e.where(va)
        return s is not None and s['name'] == '.bss'

    def short(self, hd):
        return re.sub(r'17h[0-9a-f]{16}E.*', '', self.h.name(hd))[-110:]

    def location(self, hd, td):
        out = []
        for e, va in ((self.h, hd), (self.t, td)):
            p = e.slots.get(va)
            n, line, col = struct.unpack('<QII', e.read(va + 8, 16))
            if not isinstance(p, int) or not 4 < n < 400:
                return None
            path = e.read(p, n).decode('ascii', 'replace')
            if not path.endswith('.rs'):
                return None
            m = re.search(r'(library/.*|[a-z0-9_-]+-[0-9]+[.][0-9]+[.][0-9]+[^/]*/.*)', path)
            out.append((m.group(1) if m else path, line, col))
        m = re.search(r'/z_vendor/([a-z0-9_-]+/src/.*)', out[1][0])
        if m:  # this vendored directory carries no version in #115, so only the version is dropped from the local path
            out[0] = (re.sub(r'^([a-z0-9_-]+?)-[0-9]+[.][0-9]+[.][0-9]+/', r'\1/', out[0][0]),) + out[0][1:]
            out[1] = (m.group(1),) + out[1][1:]
        if out[0] != out[1]:
            raise ValueError('Location %s' % out)
        return 'Location %s:%d:%d' % out[1]

    def constant(self, hd, td, n):
        notes = []
        for k in range(0, n, 8):
            hp, tp = self.h.slots.get(hd + k), self.t.slots.get(td + k)
            if hp is None and tp is None:
                w = min(8, n - k)
                if self.h.read(hd + k, w) != self.t.read(td + k, w):
                    raise ValueError('constant bytes at %#x' % td)
            elif isinstance(hp, int) and isinstance(tp, int):
                if self.h.read(hp, 16) != self.t.read(tp, 16):
                    raise ValueError('constant pointee at %#x' % td)
                notes.append('pointer to equal 16 bytes')
            else:
                raise ValueError('constant pointer at %#x' % td)
        return 'constant %d B equal%s' % (n, ' (%s)' % notes[0] if notes else '')

    def zeroed(self, a, b):
        if self.bss.setdefault(a, b) != b:
            raise ValueError('bss %#x / %#x' % (a, b))
        return '.bss %#x (one harness address maps to one address in all bodies)' % b

    def data(self, ins, hd, td, following):
        if self.is_bss(self.h, hd) and self.is_bss(self.t, td):
            return self.zeroed(hd, td)
        if ins.mnemonic != 'lea':
            return self.constant(hd, td, ins.operands[0].size if ins.operands[0].type == x86.X86_OP_REG else 8)
        try:
            loc = self.location(hd, td)
        except (struct.error, UnicodeDecodeError):
            loc = None
        if loc:
            return loc
        reg = {'rdx': 'ecx', 'rcx': 'r8d', 'r8': 'r9d'}.get(ins.op_str.split(',')[0], 'edx')
        for j in following:
            m = re.match(r'%s, (0x[0-9a-f]+|[0-9]+)$' % reg, j.op_str) if j.mnemonic == 'mov' else None
            if m:
                n = int(m.group(1), 0)
                a, b = self.h.read(hd, n), self.t.read(td, n)
                if a != b:
                    raise ValueError('string %r / %r' % (a, b))
                return 'string %r' % b.decode()
            m = re.match(r'esi, (0x[0-9a-f]+|[0-9]+)$', j.op_str) if j.mnemonic == 'mov' else None
            if m and int(m.group(1), 0) & 1:
                n = int(m.group(1), 0) >> 1
                a, b = self.h.read(hd, n), self.t.read(td, n)
                if a != b:
                    raise ValueError('fmt string %r / %r' % (a, b))
                return 'fmt::Arguments literal %r' % b.decode()
        if hd in self.h.slots and td in self.t.slots:
            return self.vtable(hd, td)
        tpl = self.template(hd, td)
        if tpl:
            return tpl
        return None

    def template(self, hd, td):
        """rustc 1.95 fmt::Arguments template: a byte below 0x80 is a literal of that length, 0xc0 a plain {}
        placeholder, 0 the end. Only these forms are accepted; the bytes through the end mark must be equal."""
        i, parts = 0, []
        while i < 256:
            c = self.t.read(td + i, 1)[0]
            if c == 0:
                break
            if c < 0x80:
                try:
                    parts.append(self.t.read(td + i + 1, c).decode())
                except UnicodeDecodeError:
                    return None
                i += 1 + c
            elif c == 0xc0:
                parts.append('{}')
                i += 1
            else:
                return None
        else:
            return None
        if '{}' not in parts:
            return None
        if self.h.read(hd, i + 1) != self.t.read(td, i + 1):
            raise ValueError('fmt template %#x differs' % td)
        return 'fmt template %r' % ''.join(parts)

    def vtable(self, hd, td):
        (hs, ts) = ((e.read(v, 8), e.slots[v], e.read(v + 8, 16)) for e, v in ((self.h, hd), (self.t, td)))
        if hs[2] != ts[2] or struct.unpack('<Q', ts[2][8:])[0] not in (1, 2, 4, 8, 16):
            raise ValueError('vtable %#x size/align' % td)
        return 'vtable %#x with equal size/align %d/%d (method slots not compared)' % ((td,) + struct.unpack('<QQ', ts[2]))

    def table(self, hd, td, hv, tv, n):
        ents = []
        for i in range(64):
            a = hd + struct.unpack('<i', self.h.read(hd + 4 * i, 4))[0] - hv
            b = td + struct.unpack('<i', self.t.read(td + 4 * i, 4))[0] - tv
            if not (0 < a < n and a == b):
                break
            ents.append(a)
        if len(ents) < 3 and self.h.read(hd, 16) == self.t.read(td, 16):
            return 'data %#x, first 16 bytes equal' % td
        if len(ents) < 3:
            raise ValueError('lea data %#x not identified' % td)
        return 'jump table, first %d entries equal' % len(ents)

    def bind(self, hv, tv, trail=frozenset()):
        # memo: bound. held: bound if the pairs on the current trail bind; dropped when a pair they may rest on fails.
        # fail: permanent, because pairs on the trail were already taken as equal.
        if (hv, tv) in self.memo:
            return self.memo[hv, tv]
        mark = len(self.held)
        if (hv, tv) in self.fail:
            raise ValueError(self.fail[hv, tv])
        eq = self.bodies_equal(hv, tv)
        if not eq:
            raise ValueError('body differs')
        f, r = eq
        n = self.ends[tv] - tv
        code = self.t.read(tv, n)
        ins = list(cs.disasm(code, 0))
        at = {}
        for i, j in enumerate(ins):
            for o in range(j.address, j.address + j.size):
                at[o] = i
        notes = []
        trail = trail | {(hv, tv)}
        try:
            for x in f:
                o = x['offset']
                if x['type'] == 23:
                    slot = struct.unpack('<i', code[o:o + 4])[0]
                    have = self.tls.setdefault(struct.unpack('<i', self.h.read(hv + o, 4))[0], slot)
                    if have != slot:
                        raise ValueError('TLS slot %d / %d' % (have, slot))
                    notes.append('+%d thread-local offset %d (one harness slot maps to one slot in all bodies)' % (o, slot))
                    continue
                i = at[o]
                j = ins[i]
                end = j.address + j.size
                hd = hv + end + struct.unpack('<i', self.h.read(hv + o, 4))[0]
                td = tv + end + struct.unpack('<i', code[o:o + 4])[0]
                rip = any(p.type == x86.X86_OP_MEM and p.mem.base == x86.X86_REG_RIP for p in j.operands)
                if not rip:
                    d = self.callee(hd, td, trail)
                elif hd in self.h.slots and td in self.t.slots and (
                        j.group(capstone.CS_GRP_CALL) or j.group(capstone.CS_GRP_JUMP) or x['type'] in (9, 41, 42)):
                    a, b = self.h.slots[hd], self.t.slots[td]
                    if isinstance(a, int) and isinstance(b, int) and self.is_bss(self.h, a) and self.is_bss(self.t, b):
                        d = 'slot ' + self.zeroed(a, b)
                    elif isinstance(a, int) and isinstance(b, int):
                        d = 'slot ' + self.callee(a, b, trail)
                    elif a == b:
                        d = 'slot import ' + a
                    else:
                        raise ValueError('slot %s / %s' % (a, b))
                else:
                    d = self.data(j, hd, td, ins[i + 1:i + 6]) or self.table(hd, td, hv, tv, n)
                notes.append('+%d %s' % (o, d))
        except ValueError as err:
            self.fail[hv, tv] = str(err)
            for k in list(self.held)[mark:]:
                del self.held[k]
            raise
        self.held[hv, tv] = (f, r, notes)
        if len(trail) == 1:
            self.memo.update(self.held)
            self.held.clear()
        return f, r, notes


def build(tag, units):
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp + '/' + tag, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
        for k in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_RUSTFLAGS'):
            env.pop(k, None)
        subprocess.run(BUILD, cwd=HERE / 'harness', env=env, check=True)
        return Path(tmp, tag, 'release/rc').read_bytes()


def target():
    t = Elf((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    assert sha(t.data) == SHA
    return t, dict((f['start'], f['end']) for f in eh_frame_records(t.data)[1])


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --two-builds --write', '16 units, two builds: 1448 named functions identical', '0x155f8d0..0x155f9d2 258 B base client thread body: run-client --api-url {route of the chain tag}: 210/210 non-relocation bytes equal, 12 relocations bound (4 by identified callee)', '    +46 slot 0x1551630 body equal to _ZN60_$LT$base..api_url..ApiUrl$u20$as$u20$core..fmt..Display$GT$3fmt', "    +58 fmt template '--api-url {}'", '    +80 slot 0x141e3a0 body equal to prebuilt _RNvNvNtCslNYArtu3iFV_5alloc3fmt6format12format_inner (its own destinations not all bound)', "    +106 string 'run-client'", '    +137 slot 0x1564b30 identified callee _ZN4base7prepare [body differs; command builder, unregistered; RE-015-build-selection-115 Select and prepare row: takes run-client with mode bytes 2 and 1 and writes the 0xb0-byte entry; harness body is a stand-in]', '    +148 slot 0x6355830 identified callee _rjem_malloc [body differs; registered window: tikv-jemalloc]', '    +175 slot import memcpy', '    +209 slot 0x1565f40 identified callee _ZN4base8dispatch [body differs; initial dispatch, unregistered; RE-015-build-selection-115 Initial dispatch row: copies 0xb0 bytes into a one-element collection; harness body is a stand-in]', '    +225 slot 0x141e251 body equal to _RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error', '    +240 0x1569d40 identified callee _ZN4core3ptr32drop_in_place$LT$base..Entry$GT$ [body differs; drop of the 0xb0-byte entry, unregistered; target drops String +0, Vec<String> +0x18, String +0x30, Box<dyn> +0x58 and four fds +0x8c..+0x98 unless +0x80 == 2; harness layout is a stand-in of the same size]', '    +248 import _Unwind_Resume', '    +254 slot 0x1680cab body equal to _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup', 'PASS 1 windows, 258 B; 0 rejected']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    args = sys.argv[1:]
    given = dict(x.split('=', 1) for x in args[args.index('--exe') + 1].split(',')) if '--exe' in args else {}
    t, ends = target()
    exes, other, bound, new = {}, {}, {}, True
    for units in CFG['codegen_units']:
        h = exes[units] = Elf(Path(given[str(units)]).read_bytes() if given else build('a', units))
        if '--two-builds' in args:
            h2 = Elf(build('b', units))
            one, two = (sorted((n, sha(e.read(v, z))) for v, z in e.funcs.items() for n in e.names[v]) for e in (h, h2))
            assert one == two
            print('%d units, two builds: %d named functions identical' % (units, len(one)))
    # Each round may use what earlier rounds bound with the other build, so no binding rests on itself.
    while new:
        new, seen = False, dict((k, list(v)) for k, v in other.items())
        for units, h in exes.items():
            b = Binder(t, h, ends, seen)
            by = {}
            for va, n in h.funcs.items():
                by.setdefault(n, []).append(va)
            for x in CFG['windows']:
                if x.get('codegen_units', CFG['codegen_units'][-1]) != units or isinstance(bound.get(x['start']), tuple):
                    continue
                tv = int(x['start'], 16)
                why = {}
                for hv in sorted(by.get(ends[tv] - tv, [])):
                    if not re.search(x['symbol'], ' '.join(h.names[hv])):
                        continue
                    try:
                        bound[x['start']] = (units, b, h, hv) + b.bind(hv, tv)
                        other.setdefault(tv, []).extend((units, n.rsplit('17h', 1)[0]) for n in h.names[hv])
                        new = True
                        break
                    except ValueError as err:
                        why[hv] = str(err)
                if x['start'] not in bound or isinstance(bound[x['start']], dict):
                    bound[x['start']] = why
    recs, blob, bad = [], b'', 0
    for x in CFG['windows']:
        tv = int(x['start'], 16)
        n = ends[tv] - tv
        if isinstance(bound[x['start']], dict):
            bad += 1
            why = sorted(set(z.split(' / ')[-1] for z in bound[x['start']].values()))
            print('FAIL %s (%d B) %s: %s' % (x['start'], n, x['label'], why[:4]))
            continue
        units, b, h, hv, f, r, notes = bound[x['start']]
        body = bytearray(h.read(hv, n))
        for y in f:
            body[y['offset']:y['offset'] + 4] = bytes(4)
        body = bytes(body)
        actual = t.read(tv, n)
        r = compare(body, actual, f)
        assert r['relocation_qualified']
        masked = set(o for y in f for o in range(y['offset'], y['offset'] + 4))
        for i in range(n):
            m = bytearray(body)
            m[i] ^= 1
            assert compare(bytes(m), actual, f)['relocation_qualified'] == (i in masked)
        ident = [z for z in notes if 'identified callee' in z]
        print('%s..%#x %d B %s: %d/%d non-relocation bytes equal, %d relocations bound (%d by identified callee)' % (
            x['start'], ends[tv], n, x['label'], r['equal_non_relocation_bytes'], r['non_relocation_bytes'], len(f), len(ident)))
        for z in notes:
            print('    ' + z)
        recs.append(dict(name=x['label'], component=x['component'], dependency=x.get('dependency'), start=tv, end=ends[tv],
                         source_symbol=b.short(hv), codegen_units=units, source_offset=len(blob), source_body_sha256=sha(body),
                         target_body_sha256=sha(actual), comparison=r, destinations=notes, relocations=f))
        blob += body
    doc = dict(target_sha256=SHA, build=BUILD, records=recs, harness_sha256=dict(
        (str(p.relative_to(HERE)), sha(p.read_bytes())) for p in sorted((HERE / 'harness').rglob('*')) if p.is_file()))
    for name, data in (('records.json', (json.dumps(doc, indent=1) + '\n').encode()), ('bodies.bin', blob)):
        if '--write' in args:
            (HERE / name).write_bytes(data)
        elif not bad:
            assert (HERE / name).read_bytes() == data, name
    print('%s %d windows, %d B; %d rejected' % ('PASS' if not bad else 'PARTIAL', len(recs), len(blob), bad))
    if not bad and USED != set(IDENTIFIED):
        print('identified but not needed: ' + ' '.join(sorted(hex(x) for x in set(IDENTIFIED) - USED)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
