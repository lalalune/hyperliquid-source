"""Predict rustc 1.95's codegen-unit partition of one crate and check it against rustc.

rustc places each mono item in an initial unit named after its defining module, adds every
inlined (local-copy) item to each unit that uses it, then merges units until N remain
(rustc_monomorphize/src/partitioning.rs, merge_codegen_units):

    repeat while more than N units remain:
        sort the units by size estimate, largest first (stable)
        dst = the N-th unit
        src = the unit after dst whose inlined items overlap dst most (size-weighted);
              the scan stops at the first unit not larger than the best overlap so far;
              with no overlap, src is the (N+1)-th unit
        move src's items into dst (swap_remove of src)
    with the default unit count (no -C codegen-units), also merge the two smallest units while
    any unit is smaller than 1800
    finally sort by size, largest first, and name the units cgu.0, cgu.1, ...

An item's size estimate is the number of statements plus terminators of its MIR (other shims
count 1). A unit's size is the sum over its distinct items. The tool reads the initial partition
with -Zprint-mono-items at 256 units, item sizes with -Zdump-mono-stats, and drop-glue sizes from
-Zdump-mir. Definitions that print alike (a specialising impl, such as Vec's SpecExtend for
slice::Iter of Copy types) are told apart by -Zdump-mono-stats instantiation counts. Drop glue
is matched by the type in the MIR header, which prints trimmed paths. Glue whose dump file name
exceeds 255 bytes is guessed by shape and then solved from rustc's own unit totals. The
-Zself-profile codegen_unit_size_estimate events give those totals for the initial and final
units, so every predicted size is checked. These -Z flags are diagnostics only
(RUSTC_BOOTSTRAP=1); they are not part of any recipe. The tool then runs rustc again at N units
and compares the predicted partition with rustc's own, item by item.

Usage (repository root):
    python3 -B research/work-items/RE-012-node115-tcp-write-polls/cgusim.py \
        --manifest PATH/Cargo.toml (--package NAME | --bin NAME) --units N [--default-units]
        [--cargo-arg ARG ...] [--show REGEX ...] [--trace] [--keep] [--dump JSON]
--default-units simulates a crate without -C codegen-units (N is then 16). Builds go to
work/cgusim-<crate>-<N>, which is removed unless --keep is given.
"""
import argparse, collections, json, os, re, shutil, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MIN_SIZE = 1800  # NON_INCR_MIN_CGU_SIZE in rustc 1.95
GLUE_DEFAULT = 4  # drop-glue MIR size when -Zdump-mir cannot write the file and the shape is unknown
# Shapes measured on written dumps: single-field wrappers and closures 2, Option 4, StackJob
# (func and result fields, each with an unwind edge) 5.
GLUE_SHAPES = (('UnsafeCell<', 2), ('{closure@', 2), ('Option<', 4), ('StackJob<', 5))


def glue_guess(key):
    for prefix, size in GLUE_SHAPES:
        if key.startswith(prefix):
            return size
    return GLUE_DEFAULT


def norm(text, keep_types=True):
    """Normalise an instance or type so the mono-item and MIR printings compare equal.
    keep_types=None keeps whole paths (the MIR header prints them for ambiguous names such as
    std::net::TcpStream); True drops crate and module segments (lower case) but keeps type segments: the MIR
    header prints trimmed paths (Stream::connect), the mono-item listing full ones
    (wire::Stream::connect). Without it every path segment goes (a fallback for trait paths
    such as Iterator::for_each::call)."""
    if keep_types is not None:
        seg = r'[a-z_]' if keep_types else r'[A-Za-z_]'
        text = re.sub(r'(?<![A-Za-z0-9_])(?:%s[A-Za-z0-9_]*::)+' % seg, '', text)
    text = re.sub(r'\s+', '', text)
    text = re.sub(r"'[A-Za-z_]+,?", '', text)
    return text.replace('::', '')


def strip_args(name):
    """Remove generic argument lists, keeping qualified-path brackets (<T as Trait>)."""
    out, i = [], 0
    while i < len(name):
        c = name[i]
        if c == '<' and i and (name[i - 1].isalnum() or name[i - 1] in '_:') and not name.startswith('<impl ', i):
            depth = 0
            while i < len(name):
                if name[i] == '>' and name[i - 1] == '-':  # the arrow of a fn type
                    i += 1
                    continue
                depth += {'<': 1, '>': -1}.get(name[i], 0)
                i += 1
                if depth == 0:
                    break
            continue
        out.append(c)
        i += 1
    return re.sub(r'::(?=::|$)', '', ''.join(out)).replace('::::', '::')


def cargo(args, target, extra, env_extra=None):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0', RUSTC_BOOTSTRAP='1',
               CARGO_BUILD_JOBS=os.environ.get('CARGO_BUILD_JOBS', '3'),
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(HERE / 'link.sh'))
    cmd = (['cargo', '+1.95.0', 'rustc', '--manifest-path', str(args.manifest), '--offline', '--release',
            '--target', 'x86_64-unknown-linux-gnu']
           + (['-p', args.package, '--lib'] if args.package else ['--bin', args.bin])
           + [a for a in args.cargo_arg] + ['--'] + extra)
    # Force cargo to rerun rustc for the crate even when only the -Z flags changed.
    for fp in Path(target).glob('x86_64-unknown-linux-gnu/release/.fingerprint/%s-*' % (args.package or args.bin)):
        shutil.rmtree(fp, ignore_errors=True)
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode:
        sys.exit(r.stderr[-3000:])
    return r.stdout + r.stderr


def profile_sizes(prof_dir):
    """rustc's own codegen_unit_size_estimate per unit, read from a -Zself-profile file
    (ArtifactSize events, measureme paged format: 8-byte file header, then pages of tag u8,
    length u32, data; stream 0 events of 32 bytes, stream 1 strings ending in 0xff with 0xfe
    plus u64 references and 0x1e separators). Returns {unit index: size}."""
    files = sorted(Path(prof_dir).glob('*.mm_profdata'))
    if not files:
        return {}
    b = files[-1].read_bytes()
    pos, streams = 8, {}
    while pos < len(b):
        n = struct.unpack_from('<I', b, pos + 1)[0]
        streams.setdefault(b[pos], bytearray()).extend(b[pos + 5:pos + 5 + n])
        pos += 5 + n
    sd, ev = bytes(streams[1]), bytes(streams[0])
    label = sd.find(b'codegen_unit_size_estimate\xff')
    base = next(o for o in (100000003 - 8, 100000003) if sd.find(b'\xfe' + struct.pack('<Q', label + o)) >= 0)

    def text(sid):
        i, out = sid - base, ''
        while sd[i] != 0xff:
            if sd[i] == 0xfe:
                out += text(struct.unpack_from('<Q', sd, i + 1)[0])
                i += 9
            else:
                j = i
                while sd[j] not in (0xff, 0xfe):
                    j += 1
                out += sd[i:j].decode('utf-8', 'replace')
                i = j
        return out
    want = label + base
    res = {}
    for off in range(8, len(ev) - 31, 32):
        kind, eid, _, lo, _, hi = struct.unpack_from('<QQIIII', ev, off)
        if eid < base or eid - base >= len(sd) or sd[eid - base] != 0xfe:
            continue
        if struct.unpack_from('<Q', sd, eid - base + 1)[0] != want:
            continue
        name = text(eid).split('\x1e')[-1]
        res[int(re.search(r'cgu\.(\d+)$', name).group(1))] = lo | ((hi >> 16) << 32)
    return res


def partition(text):
    """item -> set of unit indices, from -Zprint-mono-items output. Two items can print the same
    name (crossbeam-epoch Deferred::new has two inner fns called `call`): later ones get a
    ' #n' suffix so both are counted."""
    out = {}
    for line in text.splitlines():
        if not line.startswith('MONO_ITEM '):
            continue
        item, units = line[len('MONO_ITEM '):].rsplit(' @@ ', 1)
        key, n = item, 1
        while key in out:
            n += 1
            key = '%s #%d' % (item, n)
        out[key] = {int(u.split('[')[0].rsplit('.', 1)[1]) for u in units.split()}
    return out


def mir_size(path):
    text = path.read_text(errors='replace', encoding="utf-8")
    head = re.search(r'fn drop_in_place\(_1: \*mut (.*)\) -> \(\) \{', text)
    blocks = re.findall(r'\n    bb\d+(?: \(cleanup\))?: \{\n(.*?)\n    \}', text, re.S)
    size = sum(len([l for l in b.splitlines() if l.strip() and not l.strip().startswith('//')]) for b in blocks)
    return (tuple(norm(head.group(1), k) for k in (None, True, False)) if head else None), size


def skeleton(name):
    """Drop everything inside angle brackets (fn arrows excepted)."""
    out, depth = [], 0
    for k, c in enumerate(name):
        if c == '<':
            depth += 1
        elif c == '>' and not (k and name[k - 1] == '-'):
            depth -= 1
        elif depth == 0:
            out.append(c)
    return ''.join(out)


def unify(key, by_def, index):
    """Match an instance path against impls written with type parameters (`<&T as Trait>::m`,
    `<impl [T]>::m`): single capital letters and `N` in the definition match any text."""
    best = None
    for cand in index.get(skeleton(key), ()):
        parts = re.split(r'\b([A-Z][A-Za-z0-9]?|N)\b(?!::)', cand)
        rx = ''.join(re.escape(x) if n % 2 == 0 else '(.+?)' for n, x in enumerate(parts))
        if re.fullmatch(rx, key):
            wild = len(parts) // 2
            if best is None or wild < best[0]:
                best = (wild, cand)
    return best and best[1]


def candidates(instance, rows):
    """Several definitions share a stripped path (trait impls that differ only in the trait's
    arguments, or a specialising impl): match the full instance against each definition with its
    parameters as wildcards. Returns the matching row indices, most specific (most literal text) first."""
    def unlife(t):
        return re.sub(r"'[A-Za-z_]+(?:, | )?", '', t)
    inst = re.sub(r'::<[^<>]*(?:<[^<>]*(?:<[^<>]*>[^<>]*)*>[^<>]*)*>$', '', unlife(instance))
    hits = []
    for n, row in enumerate(rows):
        parts = re.split(r'(, [A-Z][A-Za-z0-9]?(?=>)|\b[A-Z][A-Za-z0-9]?\b(?!::))', unlife(row['name']))
        rx = ''.join(re.escape(x) if k % 2 == 0 else ('(?:, .+?)?' if x.startswith(', ') else '(.+?)')
                     for k, x in enumerate(parts))
        if re.fullmatch(rx, inst):
            hits.append((-sum(len(x) for x in parts[::2]), n))
    return [n for _, n in sorted(hits)] or list(range(len(rows)))


def assign(insts, rows):
    """Give each instance one of its candidate rows so that every row's copies (instances times
    the initial units holding them) add up to its instantiation_count from -Zdump-mono-stats.
    Bounds decide specialisation (a Copy-only impl), so text matching alone cannot; the counts can.
    Falls back to the most specific candidate when no exact assignment exists."""
    left = [row['instantiation_count'] for row in rows]
    order = sorted(insts, key=lambda t: len(t[2]))
    pick, steps = {}, [0]

    def go(k):
        steps[0] += 1
        if steps[0] > 200000:
            return False
        if k == len(order):
            return not any(left)
        item, copies, cands = order[k]
        for n in cands:
            if left[n] >= copies:
                left[n] -= copies
                pick[item] = n
                if go(k + 1):
                    return True
                left[n] += copies
        return False

    if not go(0):
        pick = {item: cands[0] for item, _, cands in insts}
    return pick


def sizes(items, stats_dir, mir_dir):
    stats = json.loads(next(Path(stats_dir).glob('*.mono_items.json')).read_text(encoding="utf-8"))
    by_def, full = {}, collections.defaultdict(list)
    for row in stats:
        by_def.setdefault(strip_args(row['name']), row['size_estimate'])
        full[strip_args(row['name'])].append(row)
    shared = collections.defaultdict(list)
    index = collections.defaultdict(list)
    for name in by_def:
        index[skeleton(name)].append(name)
    glue = [collections.defaultdict(set) for _ in range(3)]
    for p in Path(mir_dir).rglob('*runtime-optimized.after.mir'):
        keys, size = mir_size(p)
        for table, key in zip(glue, keys or ()):
            table[key].add(size)
    out, missing = {}, []
    for item in items:
        if item.startswith('static ') or item.startswith('global_asm '):
            out[item] = 1
            continue
        body = item[3:] if item.startswith('fn ') else item
        body = re.sub(r' #\d+$', '', body)
        m = re.match(r'(.*) - shim\((.*)\)$', body)
        if m:
            arg = m.group(2)
            if 'drop_in_place' in m.group(1) and arg.startswith('Some('):
                key = norm(arg[5:-1], True)
                found = [t[k] for t, k in zip(glue, (norm(arg[5:-1], mode) for mode in (None, True, False)))
                         if len(t.get(k, ())) == 1]
                if found:
                    out[item] = next(iter(found[0]))
                else:
                    out[item] = glue_guess(key)  # MIR dump not written (file name over 255 bytes)
                    missing.append(item)
            else:
                out[item] = 1  # None drop glue and other shims: their MIR is a lone return
            continue
        key = strip_args(body)
        if re.search(r'::[A-Z][A-Za-z0-9_]*$', key) and key not in by_def:
            out[item] = 2  # tuple-struct or enum-variant constructor: one statement and a return
            continue
        if key in by_def:
            out[item] = by_def[key]
            if len(full[key]) > 1:
                shared[key].append((item, len(items[item]) if isinstance(items, dict) else 1,
                                    candidates(body, full[key])))
            continue
        hit = unify(key, by_def, index)
        dflt = re.match(r'^<.* as (.*)>(::.*)$', key)
        if hit is None and dflt and dflt.group(1) + dflt.group(2) in by_def:
            hit = dflt.group(1) + dflt.group(2)  # default trait method
        if hit is not None:
            out[item] = by_def[hit]
        else:
            out[item] = 1
            missing.append(item)
    for key, insts in shared.items():
        for item, n in assign(insts, full[key]).items():
            out[item] = full[key][n]['size_estimate']
    return out, missing


def solve_missing(initial, size, missing, rustc):
    """Correct the guessed sizes of drop glue whose MIR dump was not written, using rustc's own
    per-unit totals (self-profile): while some unit's total is off and it holds exactly one
    unsolved guessed item, give that item the difference. Changes `size` in place; returns the
    solved items."""
    guessed = [m for m in missing if 'drop_in_place' in m]
    solved = {}
    while rustc:
        est = collections.Counter()
        for item, us in initial.items():
            for u in us:
                est[u] += size[item]
        step = False
        for u in sorted(est):
            if u not in rustc or est[u] == rustc[u]:
                continue
            open_items = [m for m in guessed if u in initial[m] and m not in solved]
            if len(open_items) == 1 and size[open_items[0]] + rustc[u] - est[u] >= 1:
                m = open_items[0]
                size[m] += rustc[u] - est[u]
                solved[m] = size[m]
                step = True
                break
        if not step:
            break
    return solved


def simulate(initial, size, units, default_units=False, trace=None):
    """initial: item -> set of initial unit indices (index = rank in the 256-unit listing)."""
    inlined = {i for i, u in initial.items() if len(u) > 1}
    cgus = collections.defaultdict(dict)
    for item, us in initial.items():
        for u in us:
            cgus[u][item] = True
    cgus = [dict(name=(k,), items=set(v)) for k, v in sorted(cgus.items())]

    def total(c):
        return sum(size[i] for i in c['items'])

    def overlap(a, b):
        small, big = (a, b) if len(a['items']) <= len(b['items']) else (b, a)
        return sum(size[i] for i in small['items'] if i in inlined and i in big['items'])

    while len(cgus) > units:
        cgus.sort(key=lambda c: -total(c))
        dst = cgus[units - 1]
        best, best_i = 0, units
        for i in range(units, len(cgus)):
            if total(cgus[i]) <= best:
                break
            o = overlap(dst, cgus[i])
            if o > best:
                best, best_i = o, i
        src = cgus[best_i]
        if trace is not None:
            trace.append('merge %s (size %d) into %s (size %d), overlap %d' % (
                ','.join(map(str, src['name'])), total(src), ','.join(map(str, dst['name'])), total(dst), best))
        cgus[best_i] = cgus[-1]
        cgus.pop()
        dst['items'] |= src['items']
        dst['name'] = dst['name'] + src['name']
    while default_units and len(cgus) > 1 and any(total(c) < MIN_SIZE for c in cgus):
        cgus.sort(key=lambda c: -total(c))
        small = cgus.pop()
        cgus[-1]['items'] |= small['items']
        cgus[-1]['name'] = cgus[-1]['name'] + small['name']
    cgus.sort(key=lambda c: -total(c))
    pred = collections.defaultdict(set)
    for idx, c in enumerate(cgus):
        for item in c['items']:
            pred[item].add(idx)
    return dict(pred), [(c['name'], total(c), len(c['items'])) for c in cgus]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--manifest', type=Path, required=True)
    ap.add_argument('--package')
    ap.add_argument('--bin')
    ap.add_argument('--units', type=int, required=True)
    ap.add_argument('--default-units', action='store_true')
    ap.add_argument('--cargo-arg', action='append', default=[])
    ap.add_argument('--show', action='append', default=[])
    ap.add_argument('--no-check', action='store_true', help='predict only; do not build at N units')
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--verbose', action='store_true')
    ap.add_argument('--trace', action='store_true', help='print each simulated merge')
    ap.add_argument('--dump', type=Path, help='write the initial partition and item sizes as JSON')
    args = ap.parse_args()
    name = args.package or args.bin
    target = ROOT / 'work' / ('cgusim-%s-%d' % (name, args.units))
    stats, mir, prof, prof_n = target / 'stats', target / 'mir', target / 'prof', target / 'prof-n'
    for d in (stats, mir, prof, prof_n):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    text = cargo(args, target, ['-Ccodegen-units=256', '-Zprint-mono-items=yes', '-Zdump-mono-stats=%s' % stats,
                                '-Zdump-mono-stats-format=json', '-Zdump-mir=drop_in_place', '-Zdump-mir-dir=%s' % mir,
                                '-Zself-profile=%s' % prof, '-Zself-profile-events=default,args'])
    initial = partition(text)
    n_initial = len({u for us in initial.values() for u in us})
    size, missing = sizes(initial, stats, mir)
    rustc = profile_sizes(prof)
    solved = solve_missing(initial, size, missing, rustc)
    out = ['cgusim %s: %d mono items in %d initial units; %d sizes not found (drop glue estimated by shape, others 1)' % (
        name, len(initial), n_initial, len(missing))]
    out.append('sizes solved from rustc unit totals: %d' % len(solved))
    for m in missing[:10]:
        out.append('  no size: ' + m[:160])
    trace = [] if args.trace else None
    pred, units = simulate(initial, size, args.units, args.default_units, trace)
    out.extend('  ' + t for t in trace or [])
    est = collections.Counter()
    for item, us in initial.items():
        for u in us:
            est[u] += size[item]
    out.append('initial unit sizes equal to rustc codegen_unit_size_estimate (self-profile): %d/%d%s' % (
        sum(est[u] == rustc.get(u) for u in est), len(est),
        ''.join(' [unit %d: %d, rustc %s]' % (u, est[u], rustc.get(u)) for u in sorted(est) if est[u] != rustc.get(u))))
    for i, (names, tot, count) in enumerate(units):
        out.append('  predicted cgu.%d: size %d, %d items, initial units %s' % (i, tot, count, ','.join(map(str, names))))
    if not args.no_check:
        flags = ['-Zprint-mono-items=yes', '-Zself-profile=%s' % prof_n, '-Zself-profile-events=default,args'] + (
            [] if args.default_units else ['-Ccodegen-units=%d' % args.units])
        real = partition(cargo(args, target, flags))
        rustc_final = [v for _, v in sorted(profile_sizes(prof_n).items())]
        out.append('final unit sizes: predicted %s, rustc %s' % ([t for _, t, _ in units], rustc_final))
        same = sum(pred.get(i) == u for i, u in real.items())
        # The unit names are ranks by size; report also the agreement up to renaming.
        votes = collections.Counter((tuple(sorted(pred.get(i, ()))), tuple(sorted(u))) for i, u in real.items())
        rename = {}
        for (p, r), n in votes.most_common():
            if len(p) == 1 and len(r) == 1 and p[0] not in rename and r[0] not in rename.values():
                rename[p[0]] = r[0]
        renamed = sum({rename.get(x, -1) for x in pred.get(i, ())} == u for i, u in real.items())
        out.append('up to unit renaming %s: %d/%d items' % (sorted(rename.items()), renamed, len(real)))
        wrong = [i for i, u in real.items() if pred.get(i) != u]
        out.append('check against rustc at %s units: %d/%d items in the predicted units%s' % (
            'default' if args.default_units else args.units, same, len(real),
            '' if not wrong else '; first mismatches:'))
        # Per initial unit: where its root items (items in exactly one initial unit) end up.
        for k in sorted({u for us in initial.values() for u in us}):
            roots = [i for i, us in initial.items() if us == {k}]
            pk = collections.Counter(tuple(sorted(pred.get(i, ()))) for i in roots)
            rk = collections.Counter(tuple(sorted(real.get(i, ()))) for i in roots)
            if args.verbose or {rename.get(x[0], -1) for x in pk if x} != {x[0] for x in rk if x}:
                out.append('  initial unit %d (size %d, %d roots): predicted %s real %s' % (
                    k, sum(size[i] for i, us in initial.items() if k in us), len(roots), dict(pk), dict(rk)))
        if rename:
            wrong = [i for i, u in real.items() if {rename.get(x, -1) for x in pred.get(i, ())} != u]
        for i in wrong[:10]:
            out.append('  %s predicted %s real %s' % (i[:140], sorted(pred.get(i, [])), sorted(real[i])))
    for rx in args.show:
        for item in sorted(initial):
            if re.search(rx, item):
                out.append('  show %s initial %s predicted %s' % (
                    item[:150], sorted(initial[item]), sorted(pred.get(item, []))))
    print('\n'.join(out))
    if args.dump:
        args.dump.write_text(json.dumps(dict(
            units=args.units, initial={k: sorted(v) for k, v in initial.items()}, size=size, missing=missing,
            rustc_initial=[rustc.get(u) for u in range(n_initial)],
            real=None if args.no_check else {k: sorted(v) for k, v in real.items()},
            rustc_final=None if args.no_check else rustc_final), sort_keys=True), encoding="utf-8")
    if not args.keep:
        shutil.rmtree(target, ignore_errors=True)


if __name__ == '__main__':
    main()
