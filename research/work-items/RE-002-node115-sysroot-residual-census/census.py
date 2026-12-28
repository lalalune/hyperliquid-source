"""Match std-only rustc 1.95.0 sysroot instantiations to residual node #115 FDEs, over many harness builds.

Each harness, harnesses/<name>/ with its HARNESS.json, is a Cargo workspace (a library crate plus a binary with the
tikv-jemallocator 0.6.0 global allocator, unless the entry says otherwise). It is built with
rustc 1.95.0, opt-level 3, overflow-checks, lto = "thin", -C save-temps and
-C symbol-mangling-version=v0, plus its own recorded codegen-units and allocator placement.
v0 names carry every generic argument and closure path, so the crate gate below is exact.
Every post-ThinLTO object of the binary's link is a candidate source: the harness library's
CGUs and the std/core/alloc and std-dependency CGUs that ThinLTO re-optimized for this binary.

A post-ThinLTO function is a candidate only if its v0-demangled name, generic arguments included,
roots every path in a rustc sysroot crate. The one exception is a harness type under a module named
`standin`: a layout stand-in whose trait impls are only #[derive]d. So no closure, comparator or other
hand-written harness code can be inlined into a matched body. Derived Ord/Eq/Clone code for a standin
can be: such a window shows #115's element type has that layout and an equivalent derived impl.
Candidates are compared with the #115 FDEs that no registered window covers. Matching, link
resolution and gating are those of RE-002-node115-btree-layout-census/census.py:
- relocation-qualified masked equality;
- no contradicting relocation and no differing callee at a #115 FDE start, including code pointers
  inside referenced data (a vtable slot whose method differs is a mismatch);
- at least one positively verified reference;
- one distinct body per FDE across all harnesses;
- the jemalloc/allocator external gate.
The Location gate accepts rustc library paths and std's vendored /rust/deps/ crates. A function of
one of std's vendored crates (hashbrown, gimli, addr2line, ...) also needs a /rust/deps/ Location:
#115 links crates.io copies of some of them whose code can be byte-identical.
Two additions serve std's runtime and small closures:
- Initial-exec TLS references (R_X86_64_GOTTPOFF, R_X86_64_TPOFF32) are accepted only when the #115
  bytes are LLD's IE-to-LE relaxation of the harness instruction, in a matched body and in the
  callees the differing-callee gate compares. The thread-pointer offsets they imply must also agree:
  one offset per TLS symbol, one TLS symbol per offset, across every chosen window, and inside #115's
  PT_TLS segment.
- Bodies of 32-63 bytes are compared too, but they need two positive references, and drop glue
  under 64 bytes is not taken: it identifies only a field layout.
Drop glue of a `standin` type is never taken: it is compiler-generated glue for a non-std type.

A window records the sysroot generic it reproduces; its type arguments are one layout-equivalent
representative, not an identification of #115's types. Its dependency comes from the crate that defines
the function: core gives rust-core; alloc gives rust-alloc; std and std's vendored dependencies give
rust-std. Drop glue is core::ptr::drop_in_place, so rust-core, the registry's convention.

Usage (repository root; build every harness first, see README.md):
  python3 research/work-items/RE-002-node115-sysroot-residual-census/census.py [--check] [--only NAME...]
"""
import bisect
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-002-node115-btree-layout-census'
spec = importlib.util.spec_from_file_location('btl_census', BASE / 'census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
V, R = C.V, C.R

PREFIX = 'node115-rsc-'
SYSROOT_CRATES = {
    'core': 'rust-core', 'alloc': 'rust-alloc', 'std': 'rust-std', 'panic_unwind': 'rust-std',
    'panic_abort': 'rust-std', 'unwind': 'rust-std', 'std_detect': 'rust-std', 'rustc_demangle': 'rust-std',
    'gimli': 'rust-std', 'addr2line': 'rust-std', 'object': 'rust-std', 'miniz_oxide': 'rust-std',
    'adler2': 'rust-std', 'memchr': 'rust-std', 'hashbrown': 'rust-std', 'cfg_if': 'rust-std',
    'rustc_std_workspace_core': 'rust-core', 'rustc_std_workspace_alloc': 'rust-alloc',
    '__rustc': 'rust-std',  # v0 crate root of std's #[rustc_std_internal_symbol] items
}
MIN_BYTES, MIN_UNMASKED = 32, 24       # below the BTree census's 64/48 ...
SMALL_BYTES, SMALL_POSITIVE = 64, 2    # ... so bodies under 64 bytes need two positive references
# std's vendored crates.io dependencies: #115 also links crates.io copies of several of them (hashbrown
# 0.12-0.17 among others), and their code can be byte-identical, so a function of one of these crates is
# taken only when it takes the address of a /rust/deps/ Location, which only std's copy carries.
VENDORED = {'hashbrown', 'gimli', 'addr2line', 'object', 'miniz_oxide', 'adler2', 'memchr', 'cfg_if',
            'rustc_demangle'}
ALLOCATOR_SHIMS = ('__rg_', '__rust_alloc', '__rust_dealloc', '__rust_realloc', '__rust_no_alloc_shim')
GOTTPOFF, TPOFF32 = 22, 23
TLS_KINDS = (GOTTPOFF, TPOFF32)
CRATE_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\[[0-9a-f]+\]::')
DEPS_LOCATION = b'/rust/deps/'


def harness_dir(h):
    return ROOT / 'work/rsc' / h['name'] / 'target/x86_64-unknown-linux-gnu/release/deps'


def sysroot_only(dem, harness_crates):
    """True when every crate-rooted path in the v0-demangled name is a sysroot crate or a harness stand-in."""
    roots = list(CRATE_RE.finditer(dem))
    if not roots:
        return False
    for m in roots:
        crate = m.group(1)
        if crate == '__rustc' and dem[m.end():].startswith(ALLOCATOR_SHIMS):
            return False  # global-allocator shims inline the harness's #[global_allocator] (tikv-jemallocator)
        if crate in SYSROOT_CRATES:
            continue
        if crate in harness_crates and dem[m.end():].startswith('standin::'):
            continue
        return False
    return True


def drop_glue_type(dem):
    head = dem.lstrip('<')
    if head.startswith('core[') and '::ptr::drop_in_place::<' in head:
        return head.split('::ptr::drop_in_place::<', 1)[1]
    return None


def defining_crate(dem):
    """Crate of the function's own path (the impl's self type for a trait method); drop glue: the dropped type."""
    head = dem.lstrip('<')
    if head.startswith('core[') and '::ptr::drop_in_place::<' in head:
        m2 = CRATE_RE.search(head.split('::ptr::drop_in_place::<', 1)[1])
        if m2 and m2.group(1) in SYSROOT_CRATES:
            return m2.group(1)
    return CRATE_RE.search(head).group(1)


def dependency(dem):
    """rust-core for drop glue (core::ptr::drop_in_place, the registry's convention); otherwise the defining crate."""
    if drop_glue_type(dem) is not None:
        return 'rust-core'
    return SYSROOT_CRATES[defining_crate(dem)]


def strip_hashes(dem):
    return re.sub(r'\[[0-9a-f]+\]', '', dem)


def load_objects(h):
    objs = []
    bin_prefix = h['bin_crate'] + '-'
    deps = harness_dir(h)
    rlibs = [p.stat().st_mtime for c in h['harness_crates'] for p in deps.glob(f'lib{c}-*.rlib')]
    for p in sorted(deps.glob('*.rcgu.o')):
        if (re.match(r'[0-9a-f]{1,16}-', p.name) and not p.name.startswith(bin_prefix)
                and any(f'.{c}-' in p.name or f'.{c}.' in p.name for c in h['harness_crates'])):
            # rustc shortens over-long object names to '<hash>-<tail>', which hides them from the prefix test
            raise SystemExit(f'{p.name}: rustc shortened a harness object name; use shorter crate names '
                             f'in {h["name"]}')
        if not p.name.startswith(bin_prefix) or '.' not in p.name[len(bin_prefix):]:
            continue  # only objects of the binary's (post-ThinLTO) link
        if rlibs and p.stat().st_mtime < max(rlibs):
            raise SystemExit(f'{p} predates the harness libraries: a stale object of an earlier build; '
                             f'rebuild {h["name"]} clean with build.sh')
        raw = p.read_bytes()
        if raw[:4] == b'\x7fELF':
            objs.append(V.Obj(h['name'], p.name, raw))
    linked = [p.name[len(bin_prefix):] for p in deps.glob(bin_prefix + '*.rcgu.o')]
    for c in h['harness_crates']:
        # every harness crate must reach the census through at least one object of the binary's link
        if not any(n.split('.', 1)[-1].startswith((f'{c}-', f'{c}.')) for n in linked):
            raise SystemExit(f'{h["name"]}: no object of the binary link belongs to {c}; rebuild with build.sh '
                             f'or shorten the crate names')
    return objs


def tls_segment(data):
    """(memsz rounded to its alignment) of the PT_TLS program header: x86-64 TLS offsets lie in [-size, 0)."""
    phoff, = struct.unpack_from('<Q', data, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
    for i in range(phnum):
        p_type, _, _, _, _, _, memsz, align = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
        if p_type == 7:
            return -(-memsz // align) * align
    raise SystemExit('target has no PT_TLS segment')


def relaxed_ie(src3):
    """LLD's X86_64::relaxTlsIeToLe rewrite of the three bytes before a GOTTPOFF field."""
    prefix, op, modrm = src3
    reg = (modrm >> 3) & 7
    if prefix not in (0x48, 0x4c) or modrm & 0xc7 != 0x05:
        return None
    if op == 0x8b:    # movq foo@gottpoff(%rip), %reg -> movq $foo@tpoff, %reg
        return bytes((0x49 if prefix == 0x4c else prefix, 0xc7, 0xc0 | reg))
    if op != 0x03:
        return None
    if reg == 4:      # addq foo@gottpoff(%rip), %rsp/%r12 -> addq $foo@tpoff, %reg
        return bytes((0x49 if prefix == 0x4c else prefix, 0x81, 0xc0 | reg))
    # addq foo@gottpoff(%rip), %reg -> leaq foo@tpoff(%reg), %reg
    return bytes((0x4d if prefix == 0x4c else prefix, 0x8d, 0x80 | (reg << 3) | reg))


def tls_key(obj, symi):
    """The TLS variable a row names; ThinLTO's .llvm.<hash> suffix on promoted locals is dropped."""
    sym = obj.syms[symi]
    return re.sub(r'\.llvm\.\d+$', '', sym['name'] if sym['type'] != 3 else obj.secname[sym['shndx']])


def tls_rows(obj, shndx, body, target, tls_size):
    """Check every TLS row of a body against #115 bytes; return [(offset, kind, key, tpoff, addend)] or None."""
    out = []
    for off, kind, symi, addend in obj.rel.get(shndx, []):
        if kind not in TLS_KINDS:
            continue
        sym = obj.syms[symi]
        if sym['type'] not in (3, 6):
            return None   # a TLS reference must name an STT_TLS object or its TLS section
        if sym['type'] == 3 and not obj.sh[sym['shndx']][2] & 0x400:
            return None
        field, = struct.unpack_from('<i', target, off)
        if kind == GOTTPOFF:
            if off < 3 or relaxed_ie(body[off - 3:off]) != target[off - 3:off]:
                return None
            tpoff = field - addend - 4
        else:
            tpoff = field - addend
        if not -tls_size <= tpoff < 0:
            return None
        out.append((off, kind, tls_key(obj, symi), tpoff, addend))
    return out


class TlsView:
    """An object whose one function section carries #115's relaxed TLS bytes and no TLS relocations,
    so the shared linker checks every other byte and relocation of it unchanged."""

    def __init__(self, obj, shndx, patched):
        self._obj, self._shndx, self._patched = obj, shndx, patched
        self.rel = dict(obj.rel)
        self.rel[shndx] = [r for r in obj.rel.get(shndx, []) if r[1] not in TLS_KINDS]

    def section(self, shndx):
        return self._patched if shndx == self._shndx else self._obj.section(shndx)

    def __getattr__(self, name):
        return getattr(self._obj, name)


def demangle(names):
    out = subprocess.run(['c++filt'], input='\n'.join(names), capture_output=True, text=True, check=True).stdout
    return dict(zip(names, out.split('\n')))


def run(only=()):
    harnesses = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((HERE / 'harnesses').glob('*/HARNESS.json'))]
    if only:
        harnesses = [h for h in harnesses if h['name'] in only]
    node_data = (ROOT / V.TARGET).read_bytes()
    node = V.Node(node_data)
    tls_size = tls_segment(node_data)
    sysroot = Path(subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True,
                                  text=True, check=True).stdout.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/lib'
    locs = R.locations(node_data, node)
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    intervals = sorted((w['start'], w['end']) for w in reg['windows']
                       if w['target'] == 'node115' and not w['id'].startswith(PREFIX))
    sib = json.loads((BASE / 'sibling-claims.json').read_text(encoding="utf-8"))
    intervals = sorted(intervals + [(w['start'], w['end']) for w in sib['windows'] if w['target'] == 'node115'])
    starts = [a for a, _ in intervals]

    def covered(va, end):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and intervals[i][1] > va:
            return True
        j = bisect.bisect_left(starts, va)
        return j < len(starts) and starts[j] < end

    def locations_ok(va, end, vendored):
        body = node.read(va, end - va)
        deps = False
        for i in range(1, len(body) - 3):
            if body[i - 1] & 0xc7 == 0x05:
                tgt = va + i + 4 + struct.unpack_from('<i', body, i)[0]
                if tgt in locs:
                    path = locs[tgt][0]
                    deps = deps or path.startswith(DEPS_LOCATION)
                    if not (path.startswith(R.RUSTC + b'library/') or path.startswith(DEPS_LOCATION)):
                        return False
        return deps or not vendored

    by_len = {}
    for va, f in node.fde_at.items():
        if not covered(va, f['end']):
            by_len.setdefault(f['end'] - va, []).append(va)
    labelled = {w['start']: w.get('label', '').split()[-1] for w in reg['windows']
                if w['target'] == 'node115' and w.get('label')}

    hits = {}
    views = []
    considered = Counter()
    for h in harnesses:
        objs = load_objects(h)
        if not objs:
            raise SystemExit(f"no post-ThinLTO objects for harness {h['name']} in {harness_dir(h)}")
        sys_objs, defs, inputs = V.load_sysroot(sysroot)
        for o in objs:
            for i, s in enumerate(o.syms):
                if s['type'] in (1, 2) and s['bind'] in (1, 2) and o.defined(i):
                    defs[s['name']] = (o, i)  # this binary's link wins over the published rlibs
        linker = V.Linker(node, sys_objs + objs, defs)
        externals, callee_tls = [], []
        resolve, code_ref = linker.resolve, linker.code_ref

        def tracking_resolve(obj, symi, addend, va, depth, exact=False, resolve=resolve, externals=externals):
            outcome = resolve(obj, symi, addend, va, depth, exact)
            if outcome == 'code-callee-differs' and depth > 0:
                return 'code-pointee-MISMATCH'  # e.g. a vtable slot whose method differs from the harness's
            if outcome == 'external-unresolved':
                externals.append((obj.syms[symi]['name'], va - (addend if exact else 0)))
            return outcome

        def strict_code_ref(obj, symi, va, depth, code_ref=code_ref, defs=defs):
            outcome = code_ref(obj, symi, va, depth)
            if outcome[0] != 'code-unverified' or va not in node.fde_at:
                return outcome
            sym = obj.syms[symi]
            if sym['type'] == 3:
                fi = obj.func_of.get(sym['shndx'])
                owner, func = (obj, fi) if fi is not None else (None, None)
            elif obj.defined(symi):
                owner, func = obj, symi
            else:
                owner, func = defs.get(sym['name'], (None, None))
            if owner is None:
                return outcome
            fsym = owner.syms[func]
            if fsym['value'] != 0 or owner.sh[fsym['shndx']][5] != fsym['size']:
                return outcome
            fshndx = fsym['shndx']
            if any(k in TLS_KINDS for _, k, _, _ in owner.rel.get(fshndx, [])):
                # the shared linker compares no TLS rows: compare a TLS-relaxed callee here
                fbody = owner.section(fshndx)
                if node.fde_at[va]['end'] - va == len(fbody):
                    ftgt = node.read(va, len(fbody))
                    ftls = tls_rows(owner, fshndx, fbody, ftgt, tls_size)
                    if ftls is not None:
                        patched = bytearray(fbody)
                        for off, k, _, _, _ in ftls:
                            lo = off - 3 if k == GOTTPOFF else off
                            patched[lo:off + 4] = ftgt[lo:off + 4]
                        view = TlsView(owner, fshndx, bytes(patched))
                        views.append(view)
                        if linker.body_match(view, fshndx, va):
                            callee_tls.extend(ftls)
                            return 'code-equal', (owner, fshndx, fsym['name'], va)
            return 'code-callee-differs', None
        linker.resolve, linker.code_ref = tracking_resolve, strict_code_ref
        names = sorted({o.syms[fi]['name'] for o in objs for fi in o.func_of.values()})
        dem = demangle(names)
        crates = set(h['harness_crates'])
        for o in objs:
            for shndx, fi in o.func_of.items():
                name = o.syms[fi]['name']
                if not name.startswith('_R') or not sysroot_only(dem[name], crates):
                    continue
                dropped = drop_glue_type(dem[name])
                if dropped is not None:
                    roots = [m.group(1) for m in CRATE_RE.finditer(dropped)]
                    if not roots or any(r not in SYSROOT_CRATES for r in roots):
                        continue  # glue for (or over) a standin, non-std type
                    if len(o.section(shndx)) < SMALL_BYTES:
                        continue  # small glue: a field layout, not a std generic
                body = o.section(shndx)
                if len(body) < MIN_BYTES or len(body) not in by_len:
                    continue
                rows = o.rel.get(shndx, [])
                if any(k not in V.CODE_KINDS and k not in TLS_KINDS for _, k, _, _ in rows):
                    continue
                has_tls = any(k in TLS_KINDS for _, k, _, _ in rows)
                mask = set()
                for off, k, _, _ in rows:
                    mask.update(range(off, off + 4))
                    if k in (41, 42):
                        mask.update(range(off - 2, off))
                    if k == GOTTPOFF:
                        mask.update(range(off - 3, off))
                if len(body) - len(mask) < MIN_UNMASKED or len(mask) * 2 > len(body):
                    continue
                considered[h['name']] += 1
                keep = [i for i in range(len(body)) if i not in mask]
                probe = bytes(body[i] for i in keep)
                for va in by_len[len(body)]:
                    tgt = node.read(va, len(body))
                    if bytes(tgt[i] for i in keep) != probe:
                        continue
                    src, tls = o, ()
                    if has_tls:
                        tls = tls_rows(o, shndx, body, tgt, tls_size)
                        if tls is None:
                            continue
                        patched = bytearray(body)
                        for off, k, _, _, _ in tls:
                            lo = off - 3 if k == GOTTPOFF else off
                            patched[lo:off + 4] = tgt[lo:off + 4]
                        src = TlsView(o, shndx, bytes(patched))
                        views.append(src)  # the linker caches by id(): keep every view alive
                    m = linker.body_match(src, shndx, va)
                    if not m:
                        continue
                    externals.clear()
                    callee_tls.clear()
                    tally, _ = linker.check_function(src, shndx, va)
                    if not V.is_consistent(tally) or tally['code-callee-differs']:
                        continue
                    if tls:
                        tally['tls-ie-to-le-relaxed'] = len(tls)
                    hits.setdefault(va, []).append((h['name'], o, shndx, name, dem[name], m, tally,
                                                    frozenset(externals), tuple(tls), tuple(callee_tls)))

    chosen = {}
    for va in sorted(hits):
        cands = hits[va]
        if len({C.sha(c[1].section(c[2])) for c in cands}) != 1:
            continue
        # Ties on positive references go to drop glue (a byte-identical drop_in_place::<X> and <X as Drop>::drop
        # are the same code; the drop-glue convention files it rust-core), then to the first harness name.
        best = min(cands, key=lambda c: (-sum(c[6][k] for k in C.POSITIVE),
                                         not re.sub(r'\[[0-9a-f]+\]', '', c[4]).startswith('core::ptr::drop_in_place::<'),
                                         c[0], c[3]))
        if not locations_ok(va, node.fde_at[va]['end'], any(defining_crate(c[4]) in VENDORED for c in cands)):
            continue
        need = SMALL_POSITIVE if node.fde_at[va]['end'] - va < SMALL_BYTES else 1
        if sum(best[6][k] for k in C.POSITIVE) >= need:
            chosen[va] = best
    while True:
        by_name, by_addr = {}, {}
        for va, c in chosen.items():
            for sym, addr in c[7]:
                by_name.setdefault(sym, Counter())[addr] += 1
                by_addr.setdefault(addr, set()).add(sym)
        canon = {sym: addrs.most_common(1)[0][0] for sym, addrs in by_name.items()}
        tls_by_key, tls_by_off = {}, {}
        for va, c in chosen.items():
            for _, _, key, tpoff, _ in c[8] + c[9]:
                tls_by_key.setdefault(key, Counter())[tpoff] += 1
                tls_by_off.setdefault(tpoff, set()).add(key)
        tls_canon = {key: offs.most_common(1)[0][0] for key, offs in tls_by_key.items()}
        bad = [va for va, c in chosen.items()
               if any(canon[sym] != addr or len(by_addr[addr]) != 1 or addr not in node.fde_at
                      or labelled.get(addr) != sym for sym, addr in c[7])
               or any(tls_canon[key] != tpoff or len(tls_by_off[tpoff]) != 1 for _, _, key, tpoff, _ in c[8] + c[9])]
        if not bad:
            break
        for va in bad:
            del chosen[va]
    external_map = {sym: hex(canon[sym]) for sym in sorted(by_name)} if chosen else {}
    tls_keys = sorted(tls_by_key) if chosen else []
    tls_dem = demangle([k for k in tls_keys if k.startswith('_R')]) if tls_keys else {}
    tls_names = {k: strip_hashes(tls_dem[k]) if k in tls_dem else k for k in tls_keys}
    tls_map = {tls_names[k]: tls_canon[k] for k in tls_keys}

    records, blob, offsets = [], bytearray(), {}
    for va in sorted(chosen):
        hname, o, shndx, name, d, (rows, cmp), tally, _, tls, _ = chosen[va]
        body = o.section(shndx)
        key = C.sha(body)
        if key not in offsets:
            offsets[key] = len(blob)
            blob += body
        plain = strip_hashes(d)
        records.append({'start': va, 'end': va + len(body), 'harness': hname, 'symbol': name, 'demangled': plain,
                        'generic': C.generic_name(plain), 'dependency': dependency(d), 'object': o.member,
                        'target_body_sha256': C.sha(node.read(va, len(body))),
                        'source_offset': offsets[key], 'source_body_sha256': key,
                        'raw_equal': cmp['raw_equal'], 'link_outcomes': dict(sorted(tally.items())),
                        'equivalent_symbols': len(hits[va]),
                        'positive_references': sum(tally[k] for k in C.POSITIVE),
                        'relocations': sorted(rows + [dict({'offset': off, 'kind': kind, 'width': 4, 'addend': addend},
                                                           **({'relaxation': 'gottpoff-ie-le'} if kind == GOTTPOFF else {}))
                                                      for off, kind, _, _, addend in tls], key=lambda x: x['offset']),
                        'tls': [{'offset': off, 'kind': kind, 'addend': addend, 'tpoff': tpoff,
                                 'symbol': tls_names[key]} for off, kind, key, tpoff, addend in tls]})
    summary = {'templates_considered': dict(sorted(considered.items())), 'windows': len(records),
               'bytes': sum(r['end'] - r['start'] for r in records), 'unique_bodies': len(offsets),
               'external_symbols': external_map, 'tls_offsets': tls_map,
               'tls_windows': sum(bool(r['tls']) for r in records), 'raw_equal_windows': sum(r['raw_equal'] for r in records),
               'by_dependency': dict(sorted(Counter(r['dependency'] for r in records).items())),
               'by_harness': dict(sorted(Counter(r['harness'] for r in records).items())),
               'by_generic': dict(Counter(r['generic'] for r in records).most_common()),
               'link_outcomes': dict(sorted(sum((Counter(r['link_outcomes']) for r in records), Counter()).items()))}
    out = {'schema_version': 1, 'task': 'RE-002', 'target': {'path': V.TARGET, 'sha256': V.TARGET_SHA256},
           'toolchain': {'rustc': '1.95.0 (59807616e 2026-04-14)',
                         'profile': 'opt-level=3, overflow-checks=true, lto="thin", -C save-temps, '
                                    '-C symbol-mangling-version=v0; per-harness codegen-units and allocator '
                                    'placement in harnesses/*/HARNESS.json'},
           'bodies': {'path': 'bodies.bin', 'bytes': len(blob), 'sha256': C.sha(bytes(blob))},
           'method': ' '.join(__doc__.split('\n\n')[1:4]).replace('\n', ' '),
           'summary': summary, 'records': records}
    return out, bytes(blob)


def main():
    args = sys.argv[1:]
    check = '--check' in args
    only = args[args.index('--only') + 1:] if '--only' in args else ()
    flags = [a for a in args if a not in only]
    if any(a not in ('--check', '--only') for a in flags) or ('--only' in args and not only):
        raise SystemExit(__doc__.rsplit('Usage', 1)[1].strip())
    out, blob = run(only)
    if check:
        saved = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
        if json.loads(json.dumps(out)) != saved or (HERE / 'bodies.bin').read_bytes() != blob:
            raise SystemExit('census differs from a fresh match')
        print('census reproduced')
        return
    if only:
        print(json.dumps(out['summary'], indent=1))
        return
    (HERE / 'bodies.bin').write_bytes(blob)
    (HERE / 'census.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    print(json.dumps(out['summary'], indent=1))


if __name__ == '__main__':
    main()
