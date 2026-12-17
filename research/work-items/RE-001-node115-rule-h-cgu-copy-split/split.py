"""Split the rule (h) shared-source census by what the differing relocation destinations are.

RE-001-node115-shared-source-rule-h-census lists, for every source body that two or more node #115
windows reuse, the windows whose PC-relative relocation destinations differ from the reference
window (the lowest address of the largest destination class). This script looks at each differing
site and asks whether the two destinations are copies of one another:

  code: both destinations are FDE starts with equal FDE lengths, and the two function bodies are
        byte-equal after masking every rel32 branch immediate and every RIP-relative displacement
        (capstone detail offsets). That is one level deep: the callees of the callees are not compared.
  jump table: int32 entries decoded as base + entry land at equal offsets inside both windows.
  data: the 64 bytes at both destinations are equal, or every differing 8-byte word holds pointers to
        code that is a copy under the rule above, or pointers to data with equal content (one level:
        a fat &str compares its length, any other data pointer 16 bytes).

A data site whose first byte is equal but which differs later is ambiguous: the length of the
referenced object is unknown (the spot check shows 1-byte literals loaded one by one), so 64 bytes can
run past its end. Only a difference at the first byte is counted as different. A window is copy-equivalent when every differing site is a copy, different
when any site reaches non-copy code or data that differs at its first byte (or a field is missing),
and ambiguous otherwise. A
copy-equivalent window is still a rule (h) failure under the strict reading (destination equality);
it is the population for which the owner can decide whether CGU copies count as equal callees.
Read only. Static only; captured binaries are never executed.

    python3 research/work-items/RE-001-node115-rule-h-cgu-copy-split/split.py [--out split.json]
"""
import bisect, collections, importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', HERE.parent / 'RE-001-node115-shared-source-rule-h-census' / 'census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
sys.path.insert(0, str(census.ROOT / 'tools'))
import byte_progress
from elf_index import unwind_index
import capstone

B = census.B
SECS, ENTRIES = unwind_index(B)
STARTS = {e['start']: e for e in ENTRIES}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
EXEC = [s for s in census.SECS if s['flags'] & 4]


def _dynrel():
    """Pointer words of this PIE live in .rela.dyn, not in the file: RELATIVE gives the address,
    R_X86_64_64/GLOB_DAT give a symbol (kept as a tagged value so equal symbols compare equal)."""
    s = next(x for x in census.SECS if x['name'] == '.rela.dyn')
    out = dict()
    for o in range(s['offset'], s['offset'] + s['size'], 24):
        off, info, add = struct.unpack_from('<QQq', B, o)
        t, sym = info & 0xffffffff, info >> 32
        if t == 8:
            out[off] = add
        elif t in (1, 6):
            out[off] = ('sym', sym, add)
    return out


DYN = _dynrel()


def words(va):
    """Eight 8-byte words at va with dynamic relocations applied."""
    raw = fbytes(va, 64)
    if raw is None:
        return None
    return [DYN.get(va + i, struct.unpack_from('<Q', raw, i)[0]) for i in range(0, 64, 8)]


def fbytes(va, n):
    s = census.sec_of(va)
    if s is None or s['type'] == 8 or va + n > s['address'] + s['size']:
        return None
    o = s['offset'] + va - s['address']
    return B[o:o + n]


def fde_len(start):
    e = STARTS.get(start)
    if e is None:
        return None
    return struct.unpack_from('<i', fbytes(e['fde'] + 12, 4))[0]


_shape = {}


def shape(start):
    if start in _shape:
        return _shape[start]
    n = fde_len(start)
    out = None
    if n and n > 0:
        body = bytearray(fbytes(start, n))
        end = 0
        for ins in MD.disasm(bytes(body), start):
            o = ins.address - start
            x = ins.disp_offset if ins.disp_offset else 0
            if x and any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP for op in ins.operands):
                body[o + x:o + x + 4] = bytes(4)
            if ins.imm_offset and ins.imm_size == 4 and ins.group(capstone.CS_GRP_JUMP) | ins.group(capstone.CS_GRP_CALL):
                body[o + ins.imm_offset:o + ins.imm_offset + 4] = bytes(4)
            end = o + ins.size
        out = bytes(body) if end == n else bytes(body) + b'?'
    _shape[start] = out
    return out


def code_copy(a, b):
    sa, sb = shape(a), shape(b)
    return sa is not None and sa == sb


def in_exec(va):
    return any(s['address'] <= va < s['address'] + s['size'] for s in EXEC)


def jump_table_equal(a, b, wa, wb):
    """Jump tables hold int32 offsets relative to the table base, so equal tables at different
    addresses have different bytes. Decode each entry as base + int32 and compare it as an offset into
    its own window. Equal when the first entry lands inside both windows at the same offset and every
    entry up to the first one that leaves either window agrees."""
    if wa is None or wb is None:
        return False
    ra, rb = fbytes(a, 256), fbytes(b, 256)
    if ra is None or rb is None:
        return False
    n = 0
    for i in range(0, 256, 4):
        ta = a + struct.unpack_from('<i', ra, i)[0]
        tb = b + struct.unpack_from('<i', rb, i)[0]
        ina, inb = wa[0] <= ta < wa[1], wb[0] <= tb < wb[1]
        if not ina and not inb:
            break
        if ina != inb or ta - wa[0] != tb - wb[0]:
            return False
        n += 1
    return n > 0


def data_pointer_copy(pa, pb, da, db, i):
    """One level of pointer following for words that point into non-executable data: a fat &str
    (pointer followed by an equal length up to 4096) compares exactly that many bytes, any other data
    pointer compares 16 bytes."""
    if in_exec(pa) or in_exec(pb) or census.sec_of(pa) is None or census.sec_of(pb) is None:
        return False
    n = 16
    if i + 1 < len(da) and da[i + 1] == db[i + 1] and isinstance(da[i + 1], int) and 0 < da[i + 1] <= 4096:
        n = da[i + 1]
    x, y = fbytes(pa, n), fbytes(pb, n)
    return x is not None and x == y


def site_kind(a, b, wa=None, wb=None):
    if a == b:
        return 'equal'
    if in_exec(a) and in_exec(b):
        if a in STARTS and b in STARTS:
            return 'code-copy' if code_copy(a, b) else 'code-different'
        return 'code-not-fde-start'
    if jump_table_equal(a, b, wa, wb):
        return 'jump-table-equal'
    da, db = words(a), words(b)
    if da is None or db is None:
        return 'data-unreadable'
    if da == db:
        return 'data-equal64'
    for i, (pa, pb) in enumerate(zip(da, db)):
        if pa == pb:
            continue
        if isinstance(pa, int) and isinstance(pb, int) and data_pointer_copy(pa, pb, da, db, i):
            continue
        if not (isinstance(pa, int) and isinstance(pb, int) and pa in STARTS and pb in STARTS and code_copy(pa, pb)):
            first = i * 8
            if isinstance(pa, int) and isinstance(pb, int):
                xa, xb = struct.pack('<Q', pa), struct.pack('<Q', pb)
                first += next(j for j in range(8) if xa[j] != xb[j])
            return 'data-different' if first == 0 else 'data-differs-after-byte0'
    return 'data-pointer-copy'


def real_destinations(w):
    """census.destinations() is P + disp32 (enough to compare equal bytes); the real target adds the
    distance from the field to the end of its instruction, taken from decoding the target window."""
    ends = dict()
    body = fbytes(w['start'], w['end'] - w['start']) or b''
    for ins in MD.disasm(body, w['start']):
        for x in (ins.disp_offset, ins.imm_offset):
            if x:
                ends[ins.address + x] = ins.address + ins.size
    out = dict()
    for off, d in census.destinations(w).items():
        P = w['start'] + off
        out[off] = d + (ends.get(P, P + 4) - P)
    return out


def pairs():
    """Registry-free check: three destination pairs whose verdicts the README cites."""
    for a, b in ((0x231e050, 0x43bd910), (0x25e8750, 0x41c6110), (0x60c982, 0x7d0ea0), (0x5fe7b3, 0x7d07c9)):
        print('%#x %#x %s fde_len %s %s' % (a, b, site_kind(a, b), fde_len(a), fde_len(b)))
    a, b, wa, wb = 0x5d8c04, 0x92cc70, (0x1fb1f90, 0x1fb1f90 + 0x5fd), (0x568e750, 0x568e750 + 0x5fd)
    print('%#x %#x %s (jump table of windows 0x1fb1f90 / 0x568e750, bytes differ: %s)' % (a, b, site_kind(a, b, wa, wb), fbytes(a, 4) != fbytes(b, 4)))


def main():
    if '--pairs' in sys.argv:
        return pairs()
    ws = [w for w in byte_progress.load_registry(str(census.ROOT))['windows'] if w.get('target') == 'node115']
    groups = collections.defaultdict(list)
    for w in ws:
        s = w.get('source') or dict()
        if 'path' in s:
            groups[(s['path'], s.get('offset', 0), s.get('body_sha256'))].append(w)
    sites = collections.Counter()
    verdict = collections.defaultdict(lambda: [0, 0])
    comp = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0]))
    rows = []
    for key, g in sorted(groups.items()):
        if len(g) < 2:
            continue
        g.sort(key=lambda w: w['start'])
        classes = collections.OrderedDict()
        for w in g:
            classes.setdefault(tuple(sorted(census.destinations(w).items())), []).append(w)
        if len(classes) == 1:
            continue
        cls = sorted(classes.values(), key=lambda c: (len(c), 0x7fffffffffff - c[0]['start']), reverse=True)
        ref = cls[0][0]
        rd = real_destinations(ref)
        for c in cls[1:]:
            for w in c:
                wd = real_destinations(w)
                kinds = collections.Counter()
                for off in sorted(set(rd) | set(wd)):
                    if off not in rd or off not in wd:
                        kinds['offset-missing'] += 1
                        continue
                    k = site_kind(rd[off], wd[off], (ref['start'], ref['end']), (w['start'], w['end']))
                    if k != 'equal':
                        kinds[k] += 1
                sites.update(kinds)
                if set(kinds) <= set(['code-copy', 'data-equal64', 'data-pointer-copy', 'jump-table-equal']):
                    v = 'copy-equivalent'
                elif set(kinds) & set(['code-different', 'data-different', 'offset-missing']):
                    v = 'different'
                else:
                    v = 'ambiguous'
                n = w['end'] - w['start']
                verdict[v][0] += 1
                verdict[v][1] += n
                ck = str(w.get('component')) + ('/' + w['dependency'] if w.get('dependency') else '')
                comp[ck][v][0] += 1
                comp[ck][v][1] += n
                rows.append(dict(id=w['id'], bytes=n, reference=ref['id'], verdict=v, sites=dict(sorted(kinds.items())),
                                 component=w.get('component'), dependency=w.get('dependency')))
    fp = dict((k, dict(v)) for k, v in sorted(comp.items()) if '/' not in k)
    fp_tot = collections.defaultdict(lambda: [0, 0])
    for v in fp.values():
        for k, (a, b) in v.items():
            fp_tot[k][0] += a
            fp_tot[k][1] += b
    summary = dict(windows_outside_largest_class=sum(v[0] for v in verdict.values()),
                   bytes_outside_largest_class=sum(v[1] for v in verdict.values()),
                   verdict=dict(verdict), first_party_verdict=dict(fp_tot), site_kinds=dict(sorted(sites.items())),
                   by_component=dict((k, dict(v)) for k, v in sorted(comp.items())))
    print(json.dumps(dict((k, v) for k, v in summary.items() if k != 'by_component'), indent=1, sort_keys=True))
    for k, v in sorted(comp.items()):
        print(k, json.dumps(dict(v), sort_keys=True))
    if '--out' in sys.argv:
        doc = dict(target_sha256=census.SHA, summary=summary, windows=rows)
        Path(sys.argv[sys.argv.index('--out') + 1]).write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))


if __name__ == '__main__':
    main()
