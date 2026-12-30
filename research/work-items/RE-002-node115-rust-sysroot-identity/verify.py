"""Link-resolve published rustc sysroot windows inside node #115.

The published-artifact census (RE-002-node115-std-census) matched rustc 1.95.0
rlib function bodies to node #115 FDEs with every relocation field masked. Two
sibling functions that differ only in what they reference (an overflow message,
a panic Location) are indistinguishable under that mask. This tool resolves each
masked field inside the authenticated node image instead and checks what it
reaches:

* code: the callee's own published body must be relocation-qualified at the
  resolved FDE (label-free; no reliance on any registered window);
* data: the referenced source bytes (string, constant, vtable, panic Location)
  must equal node memory, following absolute pointers through .rela.dyn
  RELATIVE slots, GOT slots and .plt/.rela.plt JUMP_SLOT names.

A candidate source function is link-consistent when no resolved reference
contradicts it. For every registered published-sysroot window the tool lists
every same-length relocation-qualified source candidate and keeps the unique
link-consistent one. It also places callees reached from consistent windows
when their published body is relocation-qualified at the call target.

Usage (repository root):
  python3 research/work-items/RE-002-node115-rust-sysroot-identity/verify.py \
      <rustc-1.95.0-x86_64-unknown-linux-gnu-lib> [<rustc-1.94.1-...-lib>]
  python3 research/work-items/RE-002-node115-rust-sysroot-identity/verify.py --check
Writes identity.json beside this script (or compares with it under --check).
Static parsing only; no target execution.
"""
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import RELAXATIONS, compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUSTC_COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'
CENSUS = 'research/work-items/RE-002-node115-std-census/census.json'
LEGACY = 'research/work-items/RE-002-node115-dependency-windows/libcore-REPORT.json'
CRATES = {'libcore-': 'rust-core', 'liballoc-': 'rust-alloc', 'libstd-': 'rust-std',
          'libcompiler_builtins-': 'compiler-builtins', 'libpanic_unwind-': 'rust-std'}
CODE_KINDS = (2, 4, 9, 41, 42)
MIN_BYTES = 16
# Extents already registered by an unmerged sibling packet on origin/develop; left to that packet.
SIBLING_CLAIMED = {}  # 0x5c74d60, 0x168a550 and 0x5c9d1c0 were left to other packets, now registered on main


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ar_members(data):
    if data[:8] != b'!<arch>\n':
        raise ValueError('not an ar archive')
    pos, longnames = 8, b''
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        name, size = header[:16].decode().strip(), int(header[48:58])
        body = data[pos + 60:pos + 60 + size]
        if name == '//':
            longnames = body
        elif name.startswith('/') and name[1:].isdigit():
            off = int(name[1:])
            yield longnames[off:longnames.index(b'/\n', off)].decode(), body
        elif name not in ('/', '/SYM64/'):
            yield name.rstrip('/'), body
        pos += 60 + size + (size & 1)


class Obj:
    """Minimal ELF64 relocatable object view."""

    def __init__(self, rlib, member, data):
        self.rlib, self.member, self.data = rlib, member, data
        shoff = struct.unpack_from('<Q', data, 40)[0]
        es, count, shstrndx = struct.unpack_from('<HHH', data, 58)
        first = struct.unpack_from('<IIQQQQIIQQ', data, shoff)
        if count == 0:          # extended numbering: real count in section 0 sh_size
            count = first[5]
        if shstrndx == 0xffff:  # SHN_XINDEX: real index in section 0 sh_link
            shstrndx = first[6]
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * es) for i in range(count)]
        names = data[self.sh[shstrndx][4]:self.sh[shstrndx][4] + self.sh[shstrndx][5]]
        self.secname = [names[s[0]:names.index(b'\0', s[0])].decode() for s in self.sh]
        st = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        strtab = self.sh[self.sh[st][6]]
        strs = data[strtab[4]:strtab[4] + strtab[5]]
        xindex = next((s for s in self.sh if s[1] == 18 and s[6] == st), None)  # SHT_SYMTAB_SHNDX
        self.syms = []
        for n, pos in enumerate(range(self.sh[st][4], self.sh[st][4] + self.sh[st][5], 24)):
            name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', data, pos)
            if shndx == 0xffff and xindex is not None:
                shndx = struct.unpack_from('<I', data, xindex[4] + 4 * n)[0]
            self.syms.append({'name': strs[name:strs.index(b'\0', name)].decode(errors='replace'),
                              'type': info & 0xf, 'bind': info >> 4, 'shndx': shndx,
                              'value': value, 'size': size})
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                rows = self.rel.setdefault(s[7], [])
                for pos in range(s[4], s[4] + s[5], 24):
                    off, info, addend = struct.unpack_from('<QQq', data, pos)
                    rows.append((off, info & 0xffffffff, info >> 32, addend))
        for rows in self.rel.values():
            rows.sort()
        # Function symbol covering each whole executable section (value 0, full size).
        self.func_of = {}
        for i, sym in enumerate(self.syms):
            if sym['type'] != 2 or not 0 < sym['shndx'] < count or sym['value']:
                continue
            sec = self.sh[sym['shndx']]
            if sec[1] == 1 and sec[2] & 4 and sec[5] == sym['size']:
                prev = self.func_of.get(sym['shndx'])
                if prev is None or (self.syms[prev]['name'].startswith(('_R', '_Z'))
                                    and not sym['name'].startswith(('_R', '_Z'))):
                    self.func_of[sym['shndx']] = i

    def defined(self, i):
        return 0 < self.syms[i]['shndx'] < len(self.sh)

    def section(self, shndx):
        s = self.sh[shndx]
        return self.data[s[4]:s[4] + s[5]]


class Node:
    def __init__(self, data):
        self.data = data
        self.secs = sections(data)
        self.mapped = [s for s in self.secs if s['flags'] & 2 and s['type'] != 8 and s['address']]
        self.nobits = [s for s in self.secs if s['flags'] & 2 and s['type'] == 8]
        _, fdes, _ = fde_extents(data)
        self.fde_at = {f['start']: f for f in fdes if f['section'] == '.text'}
        self.dyn = {}
        for name in ('.rela.dyn', '.rela.plt'):
            sec = next(s for s in self.secs if s['name'] == name)
            for pos in range(sec['offset'], sec['offset'] + sec['size'], 24):
                off, info, addend = struct.unpack_from('<QQq', data, pos)
                self.dyn[off] = (info & 0xffffffff, info >> 32, addend)
        dynsym = next(s for s in self.secs if s['name'] == '.dynsym')
        dynstr = next(s for s in self.secs if s['name'] == '.dynstr')
        strs = data[dynstr['offset']:dynstr['offset'] + dynstr['size']]
        self.dynsym = []
        for pos in range(dynsym['offset'], dynsym['offset'] + dynsym['size'], 24):
            name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', data, pos)
            self.dynsym.append((strs[name:strs.index(b'\0', name)].decode(), shndx, value))
        plt = next(s for s in self.secs if s['name'] == '.plt')
        relaplt = next(s for s in self.secs if s['name'] == '.rela.plt')
        self.plt = {}
        for i, pos in enumerate(range(relaplt['offset'], relaplt['offset'] + relaplt['size'], 24)):
            _, info, _ = struct.unpack_from('<QQq', data, pos)
            self.plt[plt['address'] + 16 + 16 * i] = self.dynsym[info >> 32][0]

    def read(self, va, n):
        for s in self.mapped:
            if s['address'] <= va and va + n <= s['address'] + s['size']:
                o = s['offset'] + va - s['address']
                return self.data[o:o + n]
        return None

    def in_nobits(self, va):
        return any(s['address'] <= va < s['address'] + s['size'] for s in self.nobits)


class Linker:
    """Resolve source relocations against node memory; cache per (object, item, address)."""

    def __init__(self, node, objects, defs):
        self.node, self.objects, self.defs = node, objects, defs
        self.body_cache, self.data_cache = {}, {}

    def body_rows(self, obj, shndx, body, target):
        rows = []
        for off, kind, _, addend in obj.rel.get(shndx, []):
            if kind not in CODE_KINDS:
                return None
            row = {'offset': off, 'kind': kind, 'width': 4, 'addend': addend}
            if kind in (41, 42):
                for name in RELAXATIONS:
                    try:
                        compare(body, target, [dict(row, relaxation=name)])
                        row['relaxation'] = name
                        break
                    except ValueError:
                        pass
            rows.append(row)
        return rows

    def body_match(self, obj, shndx, va):
        """Relocation-qualified comparison of a whole function section at FDE va."""
        key = (id(obj), shndx, va)
        if key not in self.body_cache:
            result = None
            fde = self.node.fde_at.get(va)
            body = obj.section(shndx)
            if fde and fde['end'] - fde['start'] == len(body):
                target = self.node.read(va, len(body))
                rows = self.body_rows(obj, shndx, body, target)
                if rows is not None:
                    try:
                        cmp = compare(body, target, rows)
                    except ValueError:
                        cmp = None
                    if cmp and cmp['relocation_qualified']:
                        result = (rows, cmp)
            self.body_cache[key] = result
        return self.body_cache[key]

    def target_of(self, obj, src_shndx, row, target_body):
        """Return (kind, value) for one relocation field already present in node bytes."""
        off, kind, symi, addend = row
        field = struct.unpack('<i', target_body[off:off + 4])[0]
        resolved = field - addend + off  # relative to window start; caller adds start
        got = kind == 9 or (kind in (41, 42) and target_body[off - 2] == obj.section(src_shndx)[off - 2])
        return resolved, got

    def code_ref(self, obj, symi, va, depth):
        sym = obj.syms[symi]
        if sym['type'] == 3:
            fi = obj.func_of.get(sym['shndx'])
            if fi is None:
                return 'code-unverified', None
            owner, func = obj, fi
        elif obj.defined(symi):
            owner, func = obj, symi
        else:
            hit = self.defs.get(sym['name'])
            if hit is None:
                name = self.node.plt.get(va)
                if name is not None:
                    return ('external-plt-equal' if name == sym['name'].split('@')[0] else 'external-plt-MISMATCH'), None
                return 'external-unresolved', None
            owner, func = hit
        fsym = owner.syms[func]
        if fsym['value'] != 0 or owner.sh[fsym['shndx']][5] != fsym['size']:
            return 'code-unverified', None
        if va not in self.node.fde_at:
            # A local call into the middle of a function (or a jump table base) is not checkable here.
            return 'code-unverified', None
        if self.body_match(owner, fsym['shndx'], va):
            return 'code-equal', (owner, fsym['shndx'], fsym['name'], va)
        return 'code-unverified', None

    def data_ref(self, obj, shndx, offset, va, depth):
        key = (id(obj), shndx, offset, va)
        if key in self.data_cache:
            return self.data_cache[key]
        self.data_cache[key] = 'data-cycle'
        sec = obj.sh[shndx]
        if sec[1] == 8:
            result = 'data-nobits' if self.node.in_nobits(va) or self.node.read(va, 1) is not None else 'data-MISMATCH'
            self.data_cache[key] = result
            return result
        raw = obj.section(shndx)
        if sec[2] & 0x10 and sec[2] & 0x20:      # merged strings: one NUL-terminated entry
            end = raw.find(b'\0', offset)
            length = (len(raw) if end < 0 else end + 1) - offset
        elif sec[2] & 0x10 and sec[9]:          # merged constants: one entsize entry
            length = sec[9]
        else:
            length = len(raw) - offset
        src = raw[offset:offset + length]
        tgt = self.node.read(va, length)
        if tgt is None or length <= 0:
            self.data_cache[key] = 'data-unmapped'
            return 'data-unmapped'
        masked, result = set(), 'data-equal'
        for off, kind, symi, addend in obj.rel.get(shndx, []):
            if not offset <= off < offset + length:
                continue
            rel_off = off - offset
            if kind == 1:
                masked.update(range(rel_off, rel_off + 8))
                slot = self.node.dyn.get(va + rel_off)
                if slot is None or slot[0] != 8:
                    sub = 'data-pointer-MISMATCH'
                else:
                    sub = self.resolve(obj, symi, addend, slot[2], depth + 1, exact=True)
            elif kind == 2:
                masked.update(range(rel_off, rel_off + 4))
                field = struct.unpack('<i', tgt[rel_off:rel_off + 4])[0]
                sub = self.resolve(obj, symi, addend, va + rel_off + field - addend, depth + 1)
            else:
                sub = 'data-unsupported'
            if 'MISMATCH' in sub:
                result = 'data-pointee-MISMATCH'
                break
        if result == 'data-equal' and any(src[i] != tgt[i] for i in range(length) if i not in masked):
            result = 'data-MISMATCH'
        self.data_cache[key] = result
        return result

    def resolve(self, obj, symi, addend, va, depth, exact=False):
        """Check one reference. For exact pointers va = S + A; otherwise va = S."""
        if depth > 3:
            return 'depth-limit'
        sym = obj.syms[symi]
        if not obj.defined(symi):
            hit = self.defs.get(sym['name'])
            if hit is None:
                name = self.node.plt.get(va)
                if name is not None:
                    return 'external-plt-equal' if name == sym['name'] else 'external-plt-MISMATCH'
                return 'external-unresolved'
            obj, symi = hit
            sym = obj.syms[symi]
        sec = obj.sh[sym['shndx']]
        if sec[2] & 4:
            return self.code_ref(obj, symi, va - (addend if exact else 0), depth)[0]
        if sec[2] & 0x400:
            return 'tls'
        if exact:
            offset = sym['value'] + addend
            return self.data_ref(obj, sym['shndx'], offset, va, depth)
        return self.data_ref(obj, sym['shndx'], sym['value'], va, depth)

    def check_function(self, obj, shndx, start):
        """Resolve every relocation of a source function placed at node FDE start."""
        body = obj.section(shndx)
        target = self.node.read(start, len(body))
        tally, callees = Counter(), []
        for row in obj.rel.get(shndx, []):
            off, kind, symi, addend = row
            if kind not in CODE_KINDS:
                tally['unsupported-kind'] += 1
                continue
            rel, got = self.target_of(obj, shndx, row, target)
            S = start + rel
            sym = obj.syms[symi]
            if got:
                slot = self.node.dyn.get(S)
                if slot is None:
                    tally['got-MISMATCH'] += 1
                    continue
                if slot[0] == 8:
                    S = slot[2]
                elif slot[0] == 6:
                    name, dshndx, value = self.node.dynsym[slot[1]]
                    if sym['type'] == 3 or not sym['name']:
                        tally['got-dynamic-unverified'] += 1
                        continue
                    if name != sym['name']:
                        tally['got-dynamic-MISMATCH'] += 1
                        continue
                    if not dshndx:
                        tally['got-dynamic-external-equal'] += 1
                        continue
                    S = value
                else:
                    tally['got-other'] += 1
                    continue
            outcome = self.resolve(obj, symi, 0, S, 0)
            if outcome == 'code-equal':
                hit = self.code_ref(obj, symi, S, 0)[1]
                if hit:
                    callees.append(hit)
            tally[outcome] += 1
        return tally, callees


def load_sysroot(libdir):
    objects, defs, inputs = [], {}, []
    for rlib in sorted(Path(libdir).glob('*.rlib')):
        raw = rlib.read_bytes()
        inputs.append({'file': rlib.name, 'bytes': len(raw), 'sha256': sha(raw)})
        for member, data in ar_members(raw):
            if member.endswith('.o') and data[:4] == b'\x7fELF':
                obj = Obj(rlib.name, member, data)
                objects.append(obj)
                for i, sym in enumerate(obj.syms):
                    if sym['type'] in (1, 2) and sym['bind'] in (1, 2) and obj.defined(i):
                        defs.setdefault(sym['name'], (obj, i))
    return objects, defs, inputs


def dependency(rlib):
    return next((d for p, d in CRATES.items() if rlib.startswith(p)), None)


def candidates_by_length(objects):
    index = {}
    for obj in objects:
        if dependency(obj.rlib) is None:
            continue
        for shndx, fi in obj.func_of.items():
            body = obj.section(shndx)
            if len(body) >= MIN_BYTES:
                index.setdefault(len(body), []).append((obj, shndx))
    return index


_DEMANGLED = {}


def demangle_key(name):
    """Release-independent path: binutils demangling minus crate disambiguators and legacy hashes.

    rustc 1.95.0's published sysroot uses v0 mangling and 1.94.1's uses legacy
    mangling, so raw symbol names never coincide across the two releases.
    """
    if name not in _DEMANGLED:
        import subprocess
        text = subprocess.run(['c++filt'], input=name, capture_output=True, text=True, check=True).stdout.strip()
        text = re.sub(r'\[[0-9a-f]+\]', '', text)
        _DEMANGLED[name] = re.sub(r'::h[0-9a-f]{16}$', '', text)
    return _DEMANGLED[name]


def is_consistent(tally):
    return not any('MISMATCH' in k for k in tally)


def evaluate(linker, index, start, end):
    """All relocation-qualified source candidates for one node FDE, with link outcomes."""
    out = []
    for obj, shndx in index.get(end - start, []):
        if not linker.body_match(obj, shndx, start):
            continue
        tally, callees = linker.check_function(obj, shndx, start)
        name = obj.syms[obj.func_of[shndx]]['name']
        out.append({'symbol': name, 'rlib': obj.rlib, 'member': obj.member, 'shndx': shndx,
                    'body_sha256': sha(obj.section(shndx)), 'tally': tally,
                    'callees': callees, 'consistent': is_consistent(tally)})
    return out


def toolchain_identity(node_data, libdir):
    secs = sections(node_data)
    comment = next(s for s in secs if s['name'] == '.comment')
    strings = [x.decode() for x in node_data[comment['offset']:comment['offset'] + comment['size']].split(b'\0') if x]
    commits = Counter(m.group(1).decode() for m in re.finditer(rb'/rustc/([0-9a-f]{40})/', node_data))
    libs = Counter(m.group(1).decode() for m in
                   re.finditer(rb'/rustc/[0-9a-f]{40}/library/([a-z_]+)/', node_data))
    manifest = Path(libdir).parents[1] / 'multirust-channel-manifest.toml'
    pkg = {}
    if manifest.exists():
        text = manifest.read_text(encoding="utf-8")
        for comp in ('rust-std', 'rustc'):
            m = re.search(r'\[pkg\.%s\.target\.x86_64-unknown-linux-gnu\]\navailable = true\nurl = "([^"]+)"\nhash = "([0-9a-f]{64})"' % comp, text)
            if m:
                pkg[comp] = {'url': m.group(1), 'sha256': m.group(2)}
        m = re.search(r'\[pkg\.rustc\]\nversion = "([^"]+)"', text)
        if m:
            pkg['rustc_version'] = m.group(1)
    # std's vendored crates embed '/rust/deps/<crate>-<version>/' in their panic Locations.
    deps_re = re.compile(rb'/rust/deps/([a-z0-9_-]+?-[0-9]+\.[0-9]+\.[0-9]+)/')
    node_deps = sorted({m.group(1).decode() for m in deps_re.finditer(node_data)})
    sysroot_deps = sorted({m.group(1).decode() for p in sorted(Path(libdir).glob('*.rlib'))
                           for m in deps_re.finditer(p.read_bytes())})
    return {'comment': strings, 'rustc_path_commits': dict(commits), 'rustc_path_libraries': dict(libs),
            'source_tree_paths': len(re.findall(rb'rustlib/src/rust/library', node_data)),
            'std_vendored_crates': {'node': node_deps, 'sysroot': sysroot_deps,
                                    'node_subset_of_sysroot': set(node_deps) <= set(sysroot_deps)},
            'channel_manifest': pkg}


def run(lib195, lib194=None):
    node_data = (ROOT / TARGET).read_bytes()
    if sha(node_data) != TARGET_SHA256:
        raise SystemExit('node #115 digest changed')
    node = Node(node_data)
    registry = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    own = 'research/work-items/' + HERE.name + '/'
    others = [w for w in registry['windows'] if w['target'] == 'node115' and not w['source']['path'].startswith(own)]
    registered = sorted((w['start'], w['end']) for w in others)
    reg_ids = {w['start']: w for w in registry['windows'] if w['target'] == 'node115'}
    census = json.loads((ROOT / CENSUS).read_text(encoding="utf-8"))
    objects, defs, inputs = load_sysroot(lib195)
    linker = Linker(node, objects, defs)
    index = candidates_by_length(objects)

    subjects = [{'start': r['start'], 'end': r['end'], 'label_symbol': r['symbol'], 'origin': 'std-census'}
                for r in census['records']]
    legacy = json.loads((ROOT / LEGACY).read_text(encoding="utf-8"))['bodies'][0]
    legacy_record = next(r for r in census['records'] if r['start'] == 0x167d950)
    legacy_check = {'window_start': 0x167d950, 'rustc_1_94_1_symbol': legacy['source_symbol']['name'],
                    'rustc_1_94_1_body_sha256': legacy['comparison']['official_sha256'],
                    'rustc_1_95_0_symbol': legacy_record['symbol'],
                    'rustc_1_95_0_body_sha256': legacy_record['source_body_sha256'],
                    'rustc_1_95_0_census_record': census['records'].index(legacy_record),
                    'bodies_identical': legacy['comparison']['official_sha256'] == legacy_record['source_body_sha256']}

    windows, placed = [], {}
    for subject in subjects:
        cands = evaluate(linker, index, subject['start'], subject['end'])
        consistent = [c for c in cands if c['consistent']]
        distinct = {c['body_sha256'] for c in consistent}
        label_key = demangle_key(subject['label_symbol'])
        label = [c for c in cands if demangle_key(c['symbol']) == label_key]
        label_ok = any(c['consistent'] for c in label)
        chosen = None
        if label_ok:
            chosen = next(c for c in label if c['consistent'])
            status = 'label-link-consistent'
        elif len(consistent) == 1 or (consistent and len({demangle_key(c['symbol']) for c in consistent}) == 1):
            chosen = consistent[0]
            status = 'relabel'
        elif consistent:
            status = 'ambiguous-consistent'
        else:
            status = 'no-consistent-candidate'
        if chosen:
            placed[chosen['symbol']] = subject['start']
        if status == 'ambiguous-consistent' and len(distinct) == 1:
            body_only = consistent[0]['body_sha256']
        else:
            body_only = None
        windows.append({**{k: subject[k] for k in ('start', 'end', 'label_symbol')},
                        'status': status,
                        'link_symbol': chosen['symbol'] if chosen else None,
                        'link_member': chosen['member'] if chosen else None,
                        'link_rlib': chosen['rlib'] if chosen else None,
                        'link_body_sha256': chosen['body_sha256'] if chosen else body_only,
                        'consistent_symbols': sorted(c['symbol'] for c in consistent),
                        'link_outcomes': dict(sorted(chosen['tally'].items())) if chosen else None,
                        'candidates': [{'symbol': c['symbol'], 'consistent': c['consistent'],
                                        'mismatches': {k: v for k, v in c['tally'].items() if 'MISMATCH' in k}}
                                       for c in cands],
                        '_callees': chosen['callees'] if chosen else []})

    # Callees reached from link-consistent windows whose own body is relocation-qualified at the target.
    import bisect
    reg_starts = [a for a, _ in registered]

    def covered(va):
        i = bisect.bisect_right(reg_starts, va) - 1
        return i >= 0 and registered[i][0] <= va < registered[i][1]
    discovered, frontier = {}, [c for w in windows for c in w.pop('_callees')]
    window_starts = {w['start'] for w in windows}
    while frontier:
        owner, shndx, name, va = frontier.pop()
        if va in window_starts or va in discovered or covered(va):
            continue
        dep = dependency(owner.rlib)
        if dep is None:
            continue
        cands = evaluate(linker, index, va, va + len(owner.section(shndx)))
        consistent = [c for c in cands if c['consistent']]
        named = [c for c in consistent if c['symbol'] == name]
        if not named or len({c['body_sha256'] for c in consistent}) != 1:
            continue
        c = named[0]
        rows, cmp = linker.body_match(owner, shndx, va)
        discovered[va] = {'start': va, 'end': va + len(owner.section(shndx)), 'symbol': name,
                          'rlib': owner.rlib, 'member': owner.member, 'dependency': dep,
                          'body_sha256': c['body_sha256'], 'raw_equal': cmp['raw_equal'],
                          'relocations': rows,
                          'link_outcomes': dict(sorted(c['tally'].items())), 'basis': 'callee'}
        frontier.extend(c['callees'])

    # Sweep every published function: relocation-qualified at an unregistered FDE, link-consistent
    # with at least one positively verified reference, and the only consistent body for that FDE.
    by_len = {}
    for va, fde in node.fde_at.items():
        by_len.setdefault(fde['end'] - va, []).append(va)
    swept = {}
    for length, entries in index.items():
        for obj, shndx in entries:
            if dependency(obj.rlib) is None:
                continue
            for va in by_len.get(length, []):
                if va in window_starts or covered(va) or not linker.body_match(obj, shndx, va):
                    continue
                swept.setdefault(va, None)
    for va in sorted(swept):
        if va in discovered:
            continue
        fde = node.fde_at[va]
        cands = evaluate(linker, index, va, fde['end'])
        consistent = [c for c in cands if c['consistent']]
        if len({c['body_sha256'] for c in consistent}) != 1 or len({demangle_key(c['symbol']) for c in consistent}) != 1:
            continue
        c = consistent[0]
        positive = sum(v for k, v in c['tally'].items() if k.endswith('-equal'))
        if not positive:
            continue
        owner = next(o for o in objects if o.rlib == c['rlib'] and o.member == c['member'])
        rows, cmp = linker.body_match(owner, c['shndx'], va)
        discovered[va] = {'start': va, 'end': fde['end'], 'symbol': c['symbol'],
                          'rlib': c['rlib'], 'member': c['member'], 'dependency': dependency(c['rlib']),
                          'body_sha256': c['body_sha256'], 'raw_equal': cmp['raw_equal'],
                          'relocations': rows, 'link_outcomes': dict(sorted(c['tally'].items())),
                          'basis': 'sweep'}
    # A sweep hit is identity evidence only when its symbol lands at one FDE. Tiny bodies such as
    # <fmt::Error as Debug>::fmt also equal any crate's derived Debug for a unit `Error` struct.
    placements = Counter(d['symbol'] for d in discovered.values())
    placements.update(w['link_symbol'] for w in windows if w['link_symbol'])
    multi = sorted(k for k, v in placements.items() if v > 1)
    rejected = Counter(d['symbol'] for d in discovered.values() if d['basis'] == 'sweep' and placements[d['symbol']] > 1)
    discovered = {k: d for k, d in discovered.items() if d['basis'] == 'callee' or placements[d['symbol']] == 1}

    excluded = {hex(va): SIBLING_CLAIMED[va] for va in discovered if va in SIBLING_CLAIMED}
    discovered = {k: d for k, d in discovered.items() if k not in SIBLING_CLAIMED}
    blob, records = bytearray(), []
    by_member = {(o.rlib, o.member): o for o in objects}
    for va in sorted(discovered):
        d = discovered[va]
        owner = by_member[(d['rlib'], d['member'])]
        shndx = next(sh for sh, fi in owner.func_of.items() if owner.syms[fi]['name'] == d['symbol'])
        body = owner.section(shndx)
        records.append({**{k: d[k] for k in ('start', 'end', 'symbol', 'rlib', 'member', 'dependency', 'basis')},
                        'target_body_sha256': sha(node.read(va, d['end'] - va)),
                        'source_offset': len(blob), 'source_body_sha256': sha(body),
                        'raw_equal': d['raw_equal'], 'link_outcomes': d['link_outcomes'],
                        'relocations': d['relocations']})
        blob += body
    discovered = records

    summary = Counter(w['status'] for w in windows)
    outcomes = Counter()
    for w in windows:
        outcomes.update(w['link_outcomes'] or {})
    result = {'schema_version': 1, 'task': 'RE-002',
              'target': {'path': TARGET, 'sha256': TARGET_SHA256},
              'toolchain': toolchain_identity(node_data, lib195),
              'sysroot_inputs': inputs,
              'method': __doc__.split('\n\n')[1].replace('\n', ' '),
              'summary': {'windows': len(windows), 'status': dict(sorted(summary.items())),
                          'resolved_reference_outcomes': dict(sorted(outcomes.items())),
                          'records': len(discovered),
                          'record_bytes': sum(d['end'] - d['start'] for d in discovered),
                          'records_by_dependency': dict(sorted(Counter(d['dependency'] for d in discovered).items())),
                          'records_by_basis': dict(sorted(Counter(d['basis'] for d in discovered).items())),
                          'excluded_sibling_claims': excluded,
                          'sweep_rejected_multi_placed': dict(sorted(rejected.items()))},
              'rustc_1_94_1_debugstruct_window': legacy_check,
              'bodies': {'path': 'bodies.bin', 'bytes': len(blob), 'sha256': sha(bytes(blob))},
              'windows': windows,
              'records': discovered}
    result['_blob'] = bytes(blob)
    if lib194:
        objects94, defs94, inputs94 = load_sysroot(lib194)
        linker94 = Linker(node, objects94, defs94)
        index94 = candidates_by_length(objects94)
        control = Counter()
        rows = []
        for w in windows:
            if not w['link_symbol']:
                continue
            key = demangle_key(w['link_symbol'])
            cands = [c for c in evaluate(linker94, index94, w['start'], w['end'])
                     if demangle_key(c['symbol']) == key]
            if not cands:
                same = [o for o in objects94 for s, fi in o.func_of.items()
                        if demangle_key(o.syms[fi]['name']) == key]
                state = 'body-differs' if same else 'symbol-absent'
            elif any(c['consistent'] for c in cands):
                state = 'consistent'
            else:
                state = 'link-MISMATCH'
            control[state] += 1
            if state != 'consistent':
                rows.append({'start': w['start'], 'symbol': w['link_symbol'], 'rustc_1_94_1': state})
        deps94 = toolchain_identity(node_data, lib194)['std_vendored_crates']
        result['control_rustc_1_94_1'] = {'sysroot_inputs': inputs94, 'summary': dict(sorted(control.items())),
                                          'std_vendored_crates': {k: deps94[k] for k in ('sysroot', 'node_subset_of_sysroot')},
                                          'windows_not_reproduced': rows}
    return result


def main():
    out = HERE / 'identity.json'
    if sys.argv[1:] == ['--check']:
        saved = json.loads(out.read_text(encoding="utf-8"))
        lib = None
        import subprocess
        sysroot = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True).stdout.strip()
        lib = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/lib'
        fresh = run(lib)
        saved.pop('control_rustc_1_94_1', None)
        blob = fresh.pop('_blob')
        if json.loads(json.dumps(fresh, default=str)) != saved:
            raise SystemExit('identity.json differs from a fresh resolution')
        if (HERE / 'bodies.bin').read_bytes() != blob:
            raise SystemExit('bodies.bin differs from a fresh resolution')
        print('identity.json reproduced')
        return
    result = run(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    (HERE / 'bodies.bin').write_bytes(result.pop('_blob'))
    out.write_text(json.dumps(result, indent=1, default=str) + '\n', encoding="utf-8")
    print(json.dumps(result['summary'], indent=1))
    if 'control_rustc_1_94_1' in result:
        print(json.dumps(result['control_rustc_1_94_1']['summary'], indent=1))


if __name__ == '__main__':
    main()
