"""Match rustc 1.95.0 BTreeMap/BTreeSet layout instantiations to uncovered node #115 FDEs.

The harness (gen_harness.py, harness/) instantiates alloc::collections::btree for
key/value layouts inferred from #115 (and, with --deque, VecDeque<T> for element
sizes 1..256 and multiples of 8 to 1024) and is built with the node's established
profile: rustc 1.95.0, opt-level 3, overflow-checks, lto = "thin", tikv-jemallocator
0.6.0 global allocator, -C save-temps. Every post-ThinLTO function whose demangled
path is an alloc::collections::btree or vec_deque generic is compared with every unregistered
#115 FDE of identical length. A window is kept when:

* byte_progress.compare finds it relocation-qualified (named GOTPCRELX relaxations only);
* it is at least 64 bytes with at least 48 unmasked bytes and at most half masked;
* resolving its relocations inside #115 contradicts nothing (the link resolver of
  RE-002-node115-rust-sysroot-identity: panic Locations, constants, sysroot callees), and
  no call or jump reaches a #115 FDE start whose body differs from the harness callee
  (code-callee-differs: the harness instantiation is not the one #115 linked);
* at least one reference is positively verified: a callee body equal at its #115 FDE,
  referenced data equal in #115 memory, or a gated jemalloc external (below);
* every panic Location the #115 function takes the address of names a
  /rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/ path;
* external symbols that neither the sysroot nor the PLT defines (tikv-jemalloc-sys
  _rjem_malloc/_rjem_realloc/_rjem_sdallocx, reached through the inlined allocator shims)
  resolve, across all kept windows, to one #115 FDE start per name and one name per
  address, and that address starts a registered window labelled with the same symbol.

Byte-identical instantiations (equal layouts) often tie; the record keeps the tied
candidate with the most positively verified references (then the smallest symbol) and
counts the rest in equivalent_symbols. The window identifies the alloc generic, not the
first-party key/value types #115 instantiated it with.

Usage (repository root):
  python3 research/work-items/RE-002-node115-btree-layout-census/census.py <deps-dir> [<develop-registry.json>]
  python3 research/work-items/RE-002-node115-btree-layout-census/census.py --check <deps-dir>
"""
import bisect
import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    'sysid', ROOT / 'research/work-items/RE-002-node115-rust-sysroot-identity/verify.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
spec = importlib.util.spec_from_file_location('residual', HERE / 'residual.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

MIN_BYTES, MIN_UNMASKED = 64, 48
# Harness parameters (RE-002-node115-sysroot-generics-census reuses this module with its own).
LIB_CRATE = 'hl_btl_lib'
HARNESS_CRATES = ('hl_btl_lib', 'hl_btl_bin')
# Generics that take a harness closure or iterator adapter would carry harness code inline.
CLOSURE_GENERICS = ('retain', 'extract_if', 'ExtractIf', 'from_iter', 'FromIterator', 'extend', 'Extend',
                    '{{closure}}')
POSITIVE = ('code-equal', 'data-equal', 'external-unresolved')
PREFIX = 'node115-btl-'
FAMILIES = ('alloc::collections::btree', 'alloc::collections::vec_deque')
DEPENDENCY = {'alloc::collections::btree': 'rust-alloc', 'alloc::collections::vec_deque': 'rust-alloc'}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def demangle_all(names):
    out = subprocess.run(['c++filt'], input='\n'.join(names), capture_output=True, text=True, check=True).stdout
    return dict(zip(names, out.split('\n')))


def family(dem):
    """alloc::collections::{btree,vec_deque} generic defined in the sysroot (harness types may be arguments)."""
    fam = next((f for f in FAMILIES if f in dem), None)
    if fam is None or dem.startswith('core::ptr::drop_in_place'):
        return None
    head = dem.split('<', 1)[0]
    if any(c in head for c in HARNESS_CRATES) or '{closure' in dem and any(
            f'{c}::' in dem.split('{closure', 1)[0].split('<')[-1] for c in HARNESS_CRATES):
        return None
    if dem.startswith(HARNESS_CRATES) or any(f'{c}::' in dem for c in HARNESS_CRATES):
        return None
    if any(c in dem for c in CLOSURE_GENERICS):
        return None
    return fam


def generic_name(dem):
    """Demangled path without its hash, each generic argument list (after a name) collapsed to <..>."""
    text = dem.rsplit('::h', 1)[0]
    out, i = [], 0
    while i < len(text):
        ch = text[i]
        if ch == '<' and out and (out[-1].isalnum() or out[-1] == '_'):
            depth = 0
            while i < len(text):
                depth += text[i] == '<'
                depth -= text[i] == '>'
                i += 1
                if depth == 0:
                    break
            out.append('<..>')
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


def registered_intervals(extra):
    rows = []
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    rows += [(w['start'], w['end']) for w in reg['windows']
             if w['target'] == 'node115' and not w['id'].startswith(PREFIX)]
    for path in extra:
        other = json.loads(Path(path).read_text(encoding="utf-8"))
        rows += [(w['start'], w['end']) for w in other['windows'] if w['target'] == 'node115']
    rows.sort()
    return rows


def run(deps, extra):
    node_data = (ROOT / V.TARGET).read_bytes()
    node = V.Node(node_data)
    objs = []
    for p in sorted(Path(deps).glob('*.rcgu.o')):
        if f'.{LIB_CRATE}-' in p.name or p.name.startswith(f'{LIB_CRATE}-'):  # the harness library's CGUs (post-ThinLTO in the bin link)
            raw = p.read_bytes()
            if raw[:4] == b'\x7fELF':  # post-ThinLTO objects; pre-LTO bitcode shares the suffix
                objs.append(V.Obj('harness', p.name, raw))
    sysroot = Path(subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True,
                                  text=True, check=True).stdout.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/lib'
    sys_objs, defs, inputs = V.load_sysroot(sysroot)
    for o in objs:
        for i, s in enumerate(o.syms):
            if s['type'] in (1, 2) and s['bind'] in (1, 2) and o.defined(i):
                defs.setdefault(s['name'], (o, i))
    linker = V.Linker(node, sys_objs + objs, defs)
    externals = []  # (symbol, node address) of each external-unresolved reference of the current check
    resolve = linker.resolve

    def tracking_resolve(obj, symi, addend, va, depth, exact=False):
        outcome = resolve(obj, symi, addend, va, depth, exact)
        if outcome == 'external-unresolved':
            externals.append((obj.syms[symi]['name'], va - (addend if exact else 0)))
        return outcome
    linker.resolve = tracking_resolve
    code_ref = linker.code_ref

    def strict_code_ref(obj, symi, va, depth):
        """code_ref, but a complete harness callee whose body differs at a #115 FDE start is a contradiction."""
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
        return 'code-callee-differs', None
    linker.code_ref = strict_code_ref
    locs = R.locations(node_data, node)

    def library_locations_only(va, end):
        body = node.read(va, end - va)
        for i in range(1, len(body) - 3):
            if body[i - 1] & 0xc7 == 0x05:
                tgt = va + i + 4 + struct.unpack_from('<i', body, i)[0]
                if tgt in locs and not locs[tgt][0].startswith(R.RUSTC + b'library/'):
                    return False
        return True
    names = sorted({o.syms[fi]['name'] for o in objs for fi in o.func_of.values()})
    dem = demangle_all(names)

    intervals = registered_intervals(extra)
    starts = [a for a, _ in intervals]

    def covered(va, end):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and intervals[i][1] > va:
            return True
        j = bisect.bisect_left(starts, va)
        return j < len(starts) and starts[j] < end

    by_len = {}
    for va, f in node.fde_at.items():
        if not covered(va, f['end']):
            by_len.setdefault(f['end'] - va, []).append(va)

    hits = {}
    considered = 0
    for o in objs:
        for shndx, fi in o.func_of.items():
            name = o.syms[fi]['name']
            if family(dem[name]) is None:
                continue
            body = o.section(shndx)
            if len(body) < MIN_BYTES or len(body) not in by_len:
                continue
            rows = o.rel.get(shndx, [])
            if any(k not in V.CODE_KINDS for _, k, _, _ in rows):
                continue
            mask = set()
            for off, k, _, _ in rows:
                mask.update(range(off, off + 4))
                if k in (41, 42):
                    mask.update(range(off - 2, off))
            if len(body) - len(mask) < MIN_UNMASKED or len(mask) * 2 > len(body):
                continue
            considered += 1
            keep = [i for i in range(len(body)) if i not in mask]
            probe = bytes(body[i] for i in keep)
            for va in by_len[len(body)]:
                tgt = node.read(va, len(body))
                if bytes(tgt[i] for i in keep) != probe:
                    continue
                m = linker.body_match(o, shndx, va)
                if not m:
                    continue
                externals.clear()
                tally, _ = linker.check_function(o, shndx, va)
                if not V.is_consistent(tally) or tally['code-callee-differs']:
                    continue
                hits.setdefault(va, []).append((o, shndx, name, m, tally, frozenset(externals)))

    # Unique-body windows, then the external-symbol agreement gate over all of them.
    # An external must also start a registered window whose label ends in that symbol name.
    labelled = {w['start']: w.get('label', '').split()[-1] for w in
                json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['windows']
                if w['target'] == 'node115' and w.get('label')}
    chosen = {}
    for va in sorted(hits):
        cands = hits[va]
        if len({sha(o.section(sh)) for o, sh, *_ in cands}) != 1:
            continue  # several distinct consistent bodies: leave it
        if not library_locations_only(va, node.fde_at[va]['end']):
            continue
        best = min(cands, key=lambda c: (-sum(c[4][k] for k in POSITIVE), c[2]))
        if sum(best[4][k] for k in POSITIVE):
            chosen[va] = best
    while True:
        by_name, by_addr = {}, {}
        for va, c in chosen.items():
            for sym, addr in c[5]:
                by_name.setdefault(sym, Counter())[addr] += 1
                by_addr.setdefault(addr, set()).add(sym)
        canon = {sym: addrs.most_common(1)[0][0] for sym, addrs in by_name.items()}
        bad = [va for va, c in chosen.items()
               if any(canon[sym] != addr or len(by_addr[addr]) != 1 or addr not in node.fde_at
                      or labelled.get(addr) != sym for sym, addr in c[5])]
        if not bad:
            break
        for va in bad:
            del chosen[va]
    external_map = {sym: hex(canon[sym]) for sym in sorted(by_name)} if chosen else {}

    records, blob, offsets = [], bytearray(), {}
    for va in sorted(chosen):
        cands = hits[va]
        o, shndx, name, (rows, cmp), tally, _ = chosen[va]
        body = o.section(shndx)
        key = sha(body)
        if key not in offsets:
            offsets[key] = len(blob)
            blob += body
        fam = family(dem[name])
        generic = generic_name(dem[name])
        records.append({'start': va, 'end': va + len(body), 'symbol': name, 'generic': generic, 'family': fam,
                        'dependency': DEPENDENCY[fam], 'object': o.member,
                        'target_body_sha256': sha(node.read(va, len(body))),
                        'source_offset': offsets[key], 'source_body_sha256': key,
                        'raw_equal': cmp['raw_equal'], 'link_outcomes': dict(sorted(tally.items())),
                        'equivalent_symbols': len(cands),
                        'positive_references': sum(tally[k] for k in POSITIVE), 'relocations': rows})
    summary = {'templates_considered': considered, 'windows': len(records),
               'bytes': sum(r['end'] - r['start'] for r in records),
               'unique_bodies': len(offsets), 'external_symbols': external_map,
               'raw_equal_windows': sum(r['raw_equal'] for r in records),
               'by_generic': dict(Counter(r['generic'] for r in records).most_common()),
               'link_outcomes': dict(sorted(sum((Counter(r['link_outcomes']) for r in records), Counter()).items()))}
    out = {'schema_version': 1, 'task': 'RE-002', 'target': {'path': V.TARGET, 'sha256': V.TARGET_SHA256},
           'toolchain': {'rustc': '1.95.0 (59807616e 2026-04-14)', 'profile': 'opt-level=3, overflow-checks=true, '
                         'lto="thin", tikv-jemallocator =0.6.0 global allocator, codegen-units default, -C save-temps'},
           'sysroot_inputs': inputs, 'bodies': {'path': 'bodies.bin', 'bytes': len(blob), 'sha256': sha(bytes(blob))},
           'method': __doc__.split('\n\n')[1].replace('\n', ' '),
           'summary': summary, 'records': records}
    return out, bytes(blob)


def main():
    if sys.argv[1] == '--check':
        out, blob = run(sys.argv[2], sys.argv[3:])
        saved = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
        if json.loads(json.dumps(out)) != saved or (HERE / 'bodies.bin').read_bytes() != blob:
            raise SystemExit('census differs from a fresh match')
        print('census reproduced')
        return
    out, blob = run(sys.argv[1], sys.argv[2:])
    (HERE / 'bodies.bin').write_bytes(blob)
    (HERE / 'census.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    print(json.dumps(out['summary'], indent=1))


if __name__ == '__main__':
    main()
