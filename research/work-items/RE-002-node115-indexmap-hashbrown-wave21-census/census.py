#!/usr/bin/env python3
"""Wave-21 indexmap/hashbrown family census for node #115: generate and verify complete-FDE
byte windows compiled from unmodified crates.io sources (indexmap 2.7.1, hashbrown 0.15.2 /
0.16.1 and locked transitives) under rustc 1.95.0, opt-level=3, overflow-checks, lto="thin",
tikv-jemallocator =0.6.0. Derived from the Wave-20 vendored-deps census
(RE-002-node115-wave20-vendored-deps-census) with three changes:

  * x86-64 psABI linker relaxations are accepted per target site through the exact named
    rewrites already implemented by tools/byte_progress.py (TLSGD gd-le/gd-ie, GOTTPOFF
    ie-le, GOTPCRELX mov-lea/call). The relaxation name is recorded in each window's
    relocation row; compare() re-checks the rewritten bytes.
  * A crate may be locked at more than one version. The version of a template is the one
    in the dependency closure of the harness program that emitted it, read from the lane's
    committed Cargo.lock (program_versions), never inferred from bytes or hand-listed. A
    crate linked at two versions in one program, or hashbrown in a lane whose sources use
    std::collections::HashMap/HashSet (std's internal hashbrown), is unlabelable there.
  * Independent-audit gates: harness trait impls on crate types (<IndexMap as harness::T>)
    are harness-owned; post-LTO objects of sysroot modules (std's own hashbrown, libc,
    memchr; identified by the sysroot rlib hash in the object name) are never templates;
    every node Location outside z_vendor/, /rustc/ and /rust/deps/ is first-party
    (node #115 records first-party paths relative, e.g. l1/src/..); a site matched by
    templates with different (crate, version) labels is rejected; std-internal
    (/rust/deps/) sites are never credited; --rebuild re-derives program/crate/version.
  * --near reports, for listed target FDEs, the closest equal-length template (analysis aid
    only; never credited).

  python3 census.py --generate <deps dir> [<deps dir> ...] [--out DIR]
  python3 census.py --verify [--rebuild]
  python3 census.py --near <deps dir> [...] --fdes FILE   # FILE: JSON list of hex/int starts

Every window is dependency-tagged ("vendored-crates"); no first-party credit.
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import shutil
import tomllib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate hyperliquid-source repository root')


ROOT = find_repo_root(HERE)
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-w21-ihb-'
HARNESS_DIR = HERE / 'harness'
HARNESS_PREFIX = 'hl_w21_ihb_'  # harness lib/bin crates (several independent ThinLTO programs)
OBJECT_GLOB = '*hl_w21_ihb_bin*.rcgu.o'
MIN_BYTES = 48
TOOLCHAIN = '1.95.0 (59807616e 2026-04-14)'
MIN_UNMASKED_BYTES = 32
# PC32, PLT32, GOTPCREL, TLSGD, GOTTPOFF, GOTPCRELX, REX_GOTPCRELX
SUPPORTED_RELOCS = (2, 4, 9, 19, 22, 41, 42)
BOUNDARY_BASIS = ('Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO rebuild of '
                  'unmodified crates.io indexmap 2.7.1 / hashbrown 0.15.2 / 0.16.1 (Wave-21 indexmap-hashbrown '
                  'family census) with exact psABI relaxations and PIE .data.rel.ro Location gate')
# Crate versions that differ from the single default version in licenses.json, keyed by harness
# program (bin crate name). A program links exactly one version of each listed crate.
# hashbrown is unlabelable in a lane whose own sources name std's hash collections.
_STD_HASH_COLLECTIONS = re.compile(
    r'\bstd::collections::(?:\*|HashMap\b|HashSet\b|\{[^}]*\b(?:HashMap|HashSet|hash_map::(?!RandomState|DefaultHasher)\w+)\b'
    r'|(?:hash_map|hash_set)::(?:\*|HashMap\b|HashSet\b|\w*Entry\b|\{[^}]*\b(?:HashMap|HashSet|\w*Entry)\b))')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, relaxation_bytes  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_licenses():
    """crate ident -> {version: (name, version, license)}; first-listed version is the default."""
    out = {}
    for k, v in json.loads((HERE / 'licenses.json').read_text()).items():
        name, ver = k.rsplit(' ', 1)
        out.setdefault(name.replace('-', '_'), {})[ver] = (name, ver, v)
    return out


LICENSES = load_licenses()


def harness_workspaces():
    """One independent cargo workspace per lane: harness/<lane>/Cargo.toml + Cargo.lock."""
    ws = sorted(p.parent for p in HARNESS_DIR.glob('*/Cargo.toml') if (p.parent / 'Cargo.lock').is_file())
    if not ws:
        raise SystemExit(f'No harness workspaces under {HARNESS_DIR}')
    return ws


def program_versions():
    """harness program (bin crate ident) -> {crate ident: locked version, or None if unlabelable}.

    Derived from each lane's committed Cargo.lock: the transitive registry-dependency closure of
    every hl_w21_ihb_bin* package. A crate present at more than one version in a closure is None
    (its symbols carry no version). hashbrown is None for every program of a lane whose harness
    sources use std::collections::HashMap/HashSet: std's internal hashbrown (sysroot copy) is then
    monomorphized into harness modules under the same legacy symbol paths."""
    out = {}
    for ws in harness_workspaces():
        pkgs = tomllib.loads((ws / 'Cargo.lock').read_text())['package']
        by_name = {}
        for p in pkgs:
            by_name.setdefault(p['name'], []).append(p)

        def resolve(dep):
            parts = dep.split(' ')
            cands = [p for p in by_name[parts[0]] if len(parts) == 1 or p['version'] == parts[1]]
            if len(cands) != 1:
                raise SystemExit(f'{ws.name}/Cargo.lock: unresolvable dependency {dep!r}')
            return cands[0]
        std_hash = any(_STD_HASH_COLLECTIONS.search(f.read_text()) for f in ws.rglob('*.rs'))
        for p in pkgs:
            if 'source' in p or not p['name'].startswith(HARNESS_PREFIX + 'bin'):
                continue
            seen, stack = {}, [p]
            while stack:
                q = stack.pop()
                k = (q['name'], q['version'])
                if k not in seen:
                    seen[k] = q
                    stack.extend(resolve(d) for d in q.get('dependencies', []))
            vers = {}
            for (n, v), q in seen.items():
                if 'source' in q:
                    vers.setdefault(n.replace('-', '_'), set()).add(v)
            m = {c: (next(iter(vs)) if len(vs) == 1 else None) for c, vs in vers.items()}
            if std_hash and 'hashbrown' in m:
                m['hashbrown'] = None
            out[p['name'].replace('-', '_')] = m
    return out


PROGRAM_VERSIONS = program_versions() if HARNESS_DIR.is_dir() else {}

# Mangled outer type of a drop_in_place<...> shim -> owning crate ident.
_DROP_OWNER = re.compile(r'drop_in_place\$LT\$(?:core\.\.option\.\.Option\$LT\$)?([a-z0-9_]+)\.\.')
# Drop glue is credited without a Location only for container types whose glue embeds
# crate-specific code (indexmap's RawTable<usize> index table / hashbrown's own tables and
# scope guards). Glue of plain element types (e.g. indexmap::Bucket<K, V>) is layout-generic
# and indistinguishable from any struct with the same owned fields, so it is never credited.
_DROP_DISTINCTIVE = re.compile(
    r'drop_in_place\$LT\$(?:core\.\.option\.\.Option\$LT\$)?'
    r'(?:indexmap\.\.map\.\.IndexMap\$LT\$|indexmap\.\.map\.\.core\.\.IndexMapCore\$LT\$|'
    r'indexmap\.\.set\.\.IndexSet\$LT\$|hashbrown\.\.raw\.\.RawTable\$LT\$|hashbrown\.\.scopeguard\.\.)')


# <CrateType as harness::Trait>::method is harness code (only Self is a crate type).
_HARNESS_TRAIT_IMPL = re.compile(r'\$u20\$as\$u20\$' + HARNESS_PREFIX)


def symbol_owner(sym: str):
    """Owning crate ident of a mangled symbol (outer type for drop glue), or None."""
    if _HARNESS_TRAIT_IMPL.search(sym):
        return HARNESS_PREFIX + 'trait_impl'
    if 'drop_in_place' in sym:
        m = _DROP_OWNER.search(sym)
        return m.group(1) if m else None
    m_lt = re.match(r'^_ZN\d+_\$LT\$([^$]+)', sym)
    if m_lt:
        return m_lt.group(1).split('..', 1)[0]
    m_zn = re.match(r'^_ZN(\d+)([A-Za-z0-9_]+)', sym)
    return m_zn.group(2)[:int(m_zn.group(1))] if m_zn else None


def program_of(obj_name: str) -> str:
    """Harness program (bin crate) that produced a post-ThinLTO object file."""
    return obj_name.split('-', 1)[0]


def module_crate(obj_name: str):
    """(crate, metadata hash) of the module a post-ThinLTO object was compiled from, if named:
    <bin>-<hash>.<crate>-<hash>.<crate>.<cgu>-cgu.N.rcgu.o.rcgu.o"""
    m = re.match(r'^[A-Za-z0-9_]+-[0-9a-f]+\.([A-Za-z0-9_]+)-([0-9a-f]{16})\.', obj_name)
    return (m.group(1), m.group(2)) if m else None


def _sysroot_rlibs():
    root = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True,
                          check=True).stdout.strip()
    lib = Path(root) / 'lib/rustlib/x86_64-unknown-linux-gnu/lib'
    return [m for p in lib.glob('lib*.rlib') for m in [re.match(r'^lib([A-Za-z0-9_]+)-([0-9a-f]{16})\.rlib$', p.name)] if m]


def sysroot_hashes():
    """Metadata hashes of the rustc 1.95.0 sysroot rlibs (std and its internal deps)."""
    return {m.group(2) for m in _sysroot_rlibs()}


def sysroot_crates():
    """Crate idents std ships its own copy of (hashbrown, memchr, libc, ...). The node links std's
    copy too, so a site of such a crate is credited to vendored-crates only when its own Locations
    are inside z_vendor/<crate>/ (std's copy has /rust/deps/ or no Location)."""
    return {m.group(1) for m in _sysroot_rlibs()}


def classify_symbol(sym: str, program=None):
    """Return (crate, version, license) for a dependency-owned symbol emitted by harness `program`,
    else None. The version is the program's locked one; unlabelable or unlicensed -> None."""
    if re.match(r'^_ZN\d+' + HARNESS_PREFIX, sym):
        return None
    first = symbol_owner(sym)
    if first is None or first.startswith(HARNESS_PREFIX) or first not in LICENSES:
        return None
    ver = PROGRAM_VERSIONS.get(program, {}).get(first)
    return LICENSES[first].get(ver) if ver is not None else None


def drop_glue_needs_location(sym: str) -> bool:
    return 'drop_in_place' in sym and not _DROP_DISTINCTIVE.search(sym)


def object_functions(obj: bytes):
    """Yield (names, body, [(offset, type, addend)]) per function section of a relocatable ELF."""
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    sym_sh = next(s for s in shs if s[1] == 2)
    str_sh = shs[sym_sh[6]]
    shndx_arr = None
    for s in shs:
        if s[1] == 18:
            shndx_arr = struct.unpack_from(f'<{s[5] // 4}I', obj, s[4])
            break
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}
    sec_syms = {}
    for idx in range(sym_sh[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec_i = shndx_arr[idx] if st_shndx == 0xffff and shndx_arr is not None else st_shndx
        if sec_i == 0 or sec_i >= e_shnum or st_value != 0 or st_size != shs[sec_i][5]:
            continue
        off = str_sh[4] + st_name
        sec_syms.setdefault(sec_i, []).append(obj[off:obj.index(b'\x00', off)].decode('utf-8', 'replace'))
    for sec_i, names in sec_syms.items():
        sh = shs[sec_i]
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield names, obj[sh[4]:sh[4] + sh[5]], rels


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    rodata = next(s for s in secs if s['name'] == '.rodata')
    drr = next(s for s in secs if s['name'] == '.data.rel.ro')
    reladyn = next(s for s in secs if s['name'] == '.rela.dyn')
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = drr['address'], drr['offset'], drr['address'] + drr['size']
    loc_by_va = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) != 8 or not (dr_va <= r_off <= dr_end - 24 and ro_va <= r_add < ro_end):
            continue
        flen, line, col = struct.unpack_from('<QII', data, dr_off + (r_off - dr_va) + 8)
        if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and r_add + flen <= ro_end:
            raw = data[ro_off + (r_add - ro_va):ro_off + (r_add - ro_va) + flen]
            if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                loc_by_va[r_off] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, loc_by_va, fde_by_start


def is_first_party_location(loc: str) -> bool:
    """Node #115 records first-party Locations as relative paths (l1/src/.., base/src/..,
    z_forks/..); only vendored crates (absolute .../z_vendor/..), std (/rustc/<hash>/library/..)
    and std-internal deps (/rust/deps/..) are not first-party."""
    return not ('z_vendor/' in loc or loc.startswith('/rustc/') or loc.startswith('/rust/deps/'))


def has_crate_location(crate: str, locs) -> bool:
    """A Location inside z_vendor/<crate>/ or z_vendor/<crate>-<version>/ (exact crate name)."""
    pat = re.compile(r'z_vendor/' + re.escape(crate).replace('_', '[-_]') + r'(?:-\d[^/]*)?/')
    return any(pat.search(l) for l in locs)


def vendor_layout(loc_by_va):
    """crate ident -> versions of the node's versioned z_vendor/<crate>-<ver>/ directories."""
    out = {}
    for loc in set(loc_by_va.values()):
        for name, ver in _VERSIONED_VENDOR.findall(loc):
            out.setdefault(name.replace('-', '_'), set()).add(ver)
    return out


_VERSIONED_VENDOR = re.compile(r'z_vendor/([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+[^/]*)/')


_UNVERSIONED_VENDOR = re.compile(r'z_vendor/([A-Za-z0-9_-]+)/')


def version_conflict(crate: str, version: str, locs, layout=None) -> bool:
    """True if a referenced node Location contradicts the crate_version label: it names a
    different versioned vendor directory of the crate (z_vendor/hashbrown-0.16.1/ for a 0.15.2
    body), or the unversioned z_vendor/<crate>/ directory while the label's version has its own
    versioned directory in the node (cargo vendor gives the plain name to another version)."""
    c = crate.replace('-', '_')
    for loc in locs:
        for name, ver in _VERSIONED_VENDOR.findall(loc):
            if name.replace('-', '_') == c and ver != version:
                return True
        m = _UNVERSIONED_VENDOR.search(loc)
        if m and m.group(1).replace('-', '_') == c and version in (layout or {}).get(c, ()):
            return True
    return False


def is_sysroot_location(loc: str) -> bool:
    """A Location inside a std-internal dependency (e.g. /rust/deps/hashbrown-0.16.1/): the site is
    sysroot code compiled from the same crates.io source, not a vendored (z_vendor) crate, so it is
    never credited to vendored-crates."""
    return '/rust/deps/' in loc


def location_proof(data, text, loc_by_va, start, relocations):
    """Locations referenced by PC32 fields; None if any is first-party (window rejected)."""
    t_va, t_off = text['address'], text['offset']
    locs = []
    for r in relocations:
        if r['kind'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            loc = loc_by_va.get(start + r['offset'] + disp - r['addend'])
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.append(loc)
    return sorted(set(locs))


def linked_census_body(row):
    """A linked ordered-map body can share an FDE with our original build."""
    prior = row.get('prior_candidate', {})
    return (prior.get('id') == f"{WINDOW_PREFIX}{row['start']:x}"
            and prior.get('target') == 'node115'
            and prior.get('start') == row['start'] and prior.get('end') == row['end']
            and row.get('relocations') is None and bool(prior.get('relocations'))
            and row['target_body_sha256'] == prior.get('target_body_sha256')
            and row['source']['body_sha256'] == row['target_body_sha256'])


def occupied_intervals():
    """Registered research/byte-windows.json windows (excluding this packet's own ids)."""
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text())
    iv = sorted((w['start'], w['end']) for w in bw['windows']
                if w.get('target') == 'node115' and not w['id'].startswith(WINDOW_PREFIX)
                and not linked_census_body(w))
    merged = []
    for s, e in iv:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return merged


def overlaps_any(merged, s, e):
    i = bisect.bisect_right(merged, [s, float('inf')]) - 1
    return any(a < e and s < b for a, b in merged[max(i, 0):i + 2])


def mask_of(rels, n):
    return {k for r in rels for k in range(r['offset'], min(r['offset'] + r['width'], n))}


def probe_exclusions(rels, n):
    """Bytes a relocation or a psABI relaxation may rewrite (excluded from the quick probe)."""
    out = set(mask_of(rels, n))
    for r in rels:
        if r['kind'] in (19, 22, 41, 42):
            out |= set(range(max(r['offset'] - 4, 0), min(r['offset'] + (12 if r['kind'] == 19 else 4), n)))
    return out


def gate_ok(body, rels):
    m = mask_of(rels, len(body))
    return len(body) >= MIN_BYTES and len(body) - len(m) >= MIN_UNMASKED_BYTES and len(m) * 2 <= len(body)


def site_relocations(body, tgt, rels):
    """Per-target relocation rows: name the exact psABI relaxation applied at each site, or None
    if a TLS/GOTPCRELX site matches no named rewrite."""
    rows = []
    for r in rels:
        row = dict(r)
        o, k = r['offset'], r['kind']
        if k == 22:
            if relaxation_bytes(body, tgt, o, k, 'gottpoff-ie-le') is None:
                return None
            row['relaxation'] = 'gottpoff-ie-le'
        elif k == 19:
            for rn in ('tlsgd-gd-le', 'tlsgd-gd-ie'):
                if relaxation_bytes(body, tgt, o, k, rn) is not None:
                    row['relaxation'] = rn
                    break
            else:
                return None
        elif k in (41, 42) and body[max(o - 2, 0):o] != tgt[max(o - 2, 0):o]:
            for rn in ('gotpcrelx-mov-lea', 'gotpcrelx-call'):
                if relaxation_bytes(body, tgt, o, k, rn) is not None:
                    row['relaxation'] = rn
                    break
            else:
                return None
        rows.append(row)
    return rows


def _strip_hash(sym: str) -> str:
    """Mangled symbol without the .llvm.N suffix and legacy 17h<hash>E disambiguator."""
    return re.sub(r'17h[0-9a-f]{16}E$', 'E', re.sub(r'\.llvm\.\d+$', '', sym))


def parse_templates(deps_dirs):
    """Dependency-owned function bodies from the harness objects.

    A body (bytes + relocation kinds/addends) emitted under symbols of more than one owner
    (e.g. identical glue for an indexmap type and an alloc/std/harness type), by a sysroot
    module, or under an unlabelable symbol, is ambiguous and dropped, so a window is never
    credited to a crate whose code is not distinguishable. A body reproduced by several locked
    versions of one crate (and nothing else) is kept with all of them in tpl['versions'];
    generate() labels a site only when the node's own Locations name exactly one of them."""
    if isinstance(deps_dirs, (str, Path)):
        deps_dirs = [deps_dirs]
    objs = sorted(p for d in deps_dirs for p in Path(d).glob(OBJECT_GLOB))
    if not objs:
        raise SystemExit(f'No {OBJECT_GLOB} objects in {deps_dirs}')
    templates, owners, names_by_key = {}, {}, {}
    sysroot = sysroot_hashes()
    for p in objs:
        program = program_of(p.name)
        mod = module_crate(p.name)
        in_sysroot = mod is not None and mod[1] in sysroot
        for names, body, rels in object_functions(p.read_bytes()):
            rd = sorted(({'offset': o, 'width': 4, 'kind': t, 'addend': a} for o, t, a in rels),
                        key=lambda r: (r['offset'], r['kind'], r['addend']))
            key = (body, tuple((r['offset'], r['kind'], r['addend']) for r in rd))
            own = owners.setdefault(key, set())
            if in_sysroot:
                own.add('sysroot')
                continue
            for n in names:
                o = symbol_owner(n)
                if o is None or o.startswith(HARNESS_PREFIX):
                    own.add('harness')
                else:
                    cls = classify_symbol(n, program)
                    own.add(f'{o}@{cls[1]}' if cls else o)
            names_by_key.setdefault(key, set()).update(
                (program, *classify_symbol(n, program)[:2], _strip_hash(n)) for n in names if classify_symbol(n, program))
            sym = next((n for n in names if classify_symbol(n, program) is not None), None)
            if sym is None or any(t not in SUPPORTED_RELOCS for _, t, _ in rels) or not gate_ok(body, rd):
                continue
            crate, ver, lic = classify_symbol(sym, program)
            per_ver = templates.setdefault(key, {})
            prev = per_ver.get(ver)
            cand = re.sub(r'\.llvm\.\d+$', '', sym)
            if prev is None or (len(cand), cand, program) < (len(prev['symbol']), prev['symbol'], prev['program']):
                per_ver[ver] = {'symbol': cand, 'crate': crate, 'crate_version': ver, 'license': lic,
                                'body': body, 'relocations': rd, 'program': program}
    out = {}
    for key, per_ver in templates.items():
        own = owners[key]
        crates = {o.split('@', 1)[0] for o in own}
        if len(crates) != 1 or crates & {'harness', 'sysroot'}:
            continue
        vers = {v: per_ver[v] for v in sorted(per_ver)}
        if set(vers) != {o.split('@', 1)[1] for o in own if '@' in o}:
            continue
        tpl = dict(next(iter(vers.values())))
        tpl['versions'] = vers
        # Also emitted by a program where the crate is unlabelable (two versions, or std's copy):
        # the version is then only known from the node site's own Location.
        tpl['version_from_location_only'] = len(vers) > 1 or any('@' not in o for o in own)
        tpl['all_symbols'] = names_by_key[key]
        out[key] = tpl
    return out


def location_versions(crate: str, locs):
    """Versions named by the node's versioned z_vendor/<crate>-<ver>/ Locations of a site."""
    c = crate.replace('-', '_')
    return {ver for l in locs for name, ver in _VERSIONED_VENDOR.findall(l) if name.replace('-', '_') == c}


def resolve_version(tpl, locs):
    """(template of the version to label, resolved_by_location) or (None, False). A body
    reproduced by several locked versions is labelled only when the site's own Locations name
    exactly one versioned directory of the crate and it is one of those versions."""
    vers = tpl['versions']
    if not tpl['version_from_location_only']:
        return next(iter(vers.values())), False
    named = location_versions(tpl['crate'], locs)
    if len(named) != 1 or not named <= set(vers):
        return None, False
    return vers[next(iter(named))], True


def candidates(fde_by_start, occ):
    by_len = {}
    for s, e in fde_by_start.items():
        if e - s >= MIN_BYTES and not overlaps_any(occ, s, e):
            by_len.setdefault(e - s, []).append(s)
    return by_len


def generate(deps_dirs, out_dir=None):
    out_dir = Path(out_dir) if out_dir else HERE
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    templates = parse_templates(deps_dirs)
    layout = vendor_layout(loc_by_va)
    shared = sysroot_crates()
    unlocated_shared = 0
    by_len = candidates(fde_by_start, occ)
    matched, labels, rejected_loc, rejected_sysroot, unresolved_version = {}, {}, 0, 0, 0
    # Deterministic template order: smallest symbol first so labels are stable across rebuilds.
    for tpl in sorted(templates.values(), key=lambda t: (len(t['body']), t['symbol'], t['crate_version'])):
        body, rels = tpl['body'], tpl['relocations']
        m = probe_exclusions(rels, len(body))
        probe = [i for i in range(0, len(body), 7) if i not in m][:24]
        for s in by_len.get(len(body), ()):
            if len(labels.get(s, ())) > 1:
                continue  # already ambiguous
            tgt = data[t_off + s - t_va:t_off + s - t_va + len(body)]
            if any(tgt[i] != body[i] for i in probe):
                continue
            srels = site_relocations(body, tgt, rels)
            if srels is None:
                continue
            try:
                res = compare(body, tgt, srels)
            except ValueError:
                continue
            if not res['relocation_qualified']:
                continue
            locs = location_proof(data, text, loc_by_va, s, srels)
            if locs is None:
                rejected_loc += 1
                continue
            t, resolved = resolve_version(tpl, locs)
            if t is None:
                unresolved_version += 1
                continue
            t = dict(t, version_resolved_by_location=resolved)
            if drop_glue_needs_location(t['symbol']) and not has_crate_location(t['crate'], locs):
                continue
            if t['crate'] in shared and not has_crate_location(t['crate'], locs):
                unlocated_shared += 1
                continue
            if version_conflict(t['crate'], t['crate_version'], locs, layout):
                continue
            if any(is_sysroot_location(l) for l in locs):
                rejected_sysroot += 1
                continue
            labels.setdefault(s, set()).add((t['crate'], t['crate_version']))
            matched.setdefault(s, (s, fde_by_start[s], t, res, locs, sha(tgt), srels))
    # A site reproduced by bodies of different crates or crate versions has no single honest label.
    ambiguous = sorted(s for s, ls in labels.items() if len(ls) > 1)
    for s in ambiguous:
        del matched[s]
    rows = sorted(matched.values(), key=lambda r: r[0])
    bodies, index = bytearray(), {}
    windows, records = [], []
    by_crate = Counter()
    by_crate_b = Counter()
    raw_b = loc_w = 0
    for i, (s, e, tpl, res, locs, tsha, srels) in enumerate(rows):
        body = tpl['body']
        bsha = sha(body)
        if bsha not in index:
            index[bsha] = len(bodies)
            bodies.extend(body)
        boff = index[bsha]
        wid = f'{WINDOW_PREFIX}{s:x}'
        ck = f"{tpl['crate']} {tpl['crate_version']}"
        by_crate[ck] += 1
        by_crate_b[ck] += e - s
        raw_b += res['raw_equal_bytes']
        loc_w += bool(locs)
        windows.append({
            'id': wid,
            'label': f"{tpl['crate']} ({tpl['crate_version']}) {tpl['symbol']}",
            'component': 'foundation',
            'dependency': 'vendored-crates',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tsha,
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': boff, 'body_sha256': bsha},
            'source_kind': 'published-crate rebuild',
            'boundary_basis': BOUNDARY_BASIS,
            'evidence': f'{REL}/windows.json',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']},
        })
        records.append({
            'id': wid, 'start': s, 'end': e, 'source_offset': boff, 'source_body_sha256': bsha,
            'dependency_identity': f"vendored-crates:{tpl['crate']}", 'crate': tpl['crate'],
            'crate_version': tpl['crate_version'], 'license': tpl['license'], 'source_symbol': tpl['symbol'],
            'harness_program': tpl['program'],
            'version_resolved_by_location': tpl['version_resolved_by_location'],
            'bytes': e - s, 'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_bytes': res['relocation_bytes'], 'non_relocation_difference_offsets': [],
            'relocations': srels, 'locations': locs,
        })
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / 'bodies.bin').write_bytes(bytes(bodies))
    total = sum(r[1] - r[0] for r in rows)
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target': {'path': TARGET, 'sha256': TARGET_SHA256, 'registry_name': 'node115'},
        'toolchain': 'rustc ' + TOOLCHAIN,
        'profile': 'opt-level=3, overflow-checks=true, lto="thin", workspace rlib+bin, tikv-jemallocator=0.6.0',
        'window_prefix': WINDOW_PREFIX,
        'summary': {
            'window_count': len(windows), 'total_bytes': total, 'raw_equal_bytes': raw_b,
            'unique_bodies': len(index), 'bodies_bin_bytes': len(bodies), 'bodies_bin_sha256': sha(bytes(bodies)),
            'direct_location_proven_windows': loc_w, 'rejected_first_party_location': rejected_loc,
            'rejected_sysroot_location': rejected_sysroot,
            'rejected_ambiguous_label_sites': len(ambiguous),
            'rejected_unresolved_version_sites': unresolved_version,
            'rejected_unlocated_sysroot_shared_crate_sites': unlocated_shared,
            'version_resolved_by_location_windows': sum(1 for r in records if r['version_resolved_by_location']),
            'relaxed_sites': sum(1 for r in records for x in r['relocations'] if 'relaxation' in x),
            'first_party_windows': 0,
            'by_crate': {k: {'windows': by_crate[k], 'bytes': by_crate_b[k]} for k in sorted(by_crate)},
        },
        'windows': windows,
        'records': records,
    }
    (out_dir / 'windows.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    print(f'GENERATED {len(windows)} windows / {total:,} B (raw-equal {raw_b:,} B), '
          f'{len(index)} unique bodies ({len(bodies):,} B), rejected_fp_loc={rejected_loc} rejected_sysroot={rejected_sysroot} ambiguous={len(ambiguous)} -> {out_dir}')
    print('by_crate', dict(by_crate), dict(by_crate_b))
    return doc


def near(deps_dirs, fdes_file):
    """For each listed target FDE, the equal-length template with the fewest non-relocation
    differences, plus the closest template lengths. Analysis aid only; never credited."""
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    templates = list(parse_templates(deps_dirs).values())
    by_len = {}
    for t in templates:
        by_len.setdefault(len(t['body']), []).append(t)
    lens = sorted(by_len)
    starts = [int(x, 16) if isinstance(x, str) else int(x) for x in json.loads(Path(fdes_file).read_text())]
    out = []
    for s in starts:
        e = fde_by_start.get(s)
        if e is None:
            out.append({'start': hex(s), 'error': 'not an FDE start'})
            continue
        n = e - s
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        best = None
        for t in by_len.get(n, ()):
            m = probe_exclusions(t['relocations'], n)
            diffs = [i for i in range(n) if i not in m and t['body'][i] != tgt[i]]
            if best is None or len(diffs) < best[0]:
                best = (len(diffs), t['symbol'], t['program'], diffs[:16])
        i = bisect.bisect_left(lens, n)
        close = sorted(lens[max(i - 3, 0):i + 3], key=lambda L: abs(L - n))[:4]
        out.append({'start': hex(s), 'size': n,
                    'best_equal_length': None if best is None else
                    {'non_reloc_diffs': best[0], 'symbol': best[1], 'program': best[2], 'first_diff_offsets': best[3]},
                    'closest_template_lengths': [{'len': L, 'symbol': by_len[L][0]['symbol'][:160]} for L in close]})
    print(json.dumps(out, indent=1))


def rebuild_harness(target_dir: Path):
    """Build every lane workspace offline/locked into its own subdirectory; return deps dirs."""
    v = subprocess.run(['rustc', '+1.95.0', '-V'], capture_output=True, text=True, check=True).stdout.strip()
    if v != 'rustc ' + TOOLCHAIN:
        raise SystemExit(f'Toolchain mismatch: {v}')
    base = {k: v for k, v in os.environ.items()
            if not (k.startswith('CARGO_PROFILE_') or k in ('CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_RUSTFLAGS',
                                                         'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'RUSTC'))}
    out = []
    for ws in harness_workspaces():
        td = target_dir / ws.name
        env = dict(base, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(td))
        env.setdefault('CARGO_BUILD_JOBS', '4')
        subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(ws / 'Cargo.toml'),
                        '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked'],
                       env=env, check=True)
        out.append(td / 'x86_64-unknown-linux-gnu/release/deps')
    return out


def verify(rebuild=False, windows_doc=None, bodies=None):
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    doc = windows_doc if windows_doc is not None else json.loads((HERE / 'windows.json').read_text())
    bodies = bodies if bodies is not None else (HERE / 'bodies.bin').read_bytes()
    summ = doc['summary']
    if sha(bodies) != summ['bodies_bin_sha256'] or len(bodies) != summ['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')
    if doc['target']['sha256'] != TARGET_SHA256:
        raise SystemExit('windows.json bound to another target')
    rebuilt = None
    if rebuild:
        # Fresh, isolated cargo target dir (wiped first) so no cached object can satisfy the check.
        td = Path(rebuild if isinstance(rebuild, (str, Path)) else ROOT / 'work/target/w21-ihb/rebuild-verify')
        if td.exists():
            shutil.rmtree(td)
        rebuilt = {}
        for t in parse_templates(rebuild_harness(td)).values():
            rebuilt.setdefault(sha(t['body']), set()).update(t['all_symbols'])
    layout = vendor_layout(loc_by_va)
    shared = sysroot_crates()
    ws, recs = doc['windows'], doc['records']
    if len(ws) != summ['window_count'] or len(recs) != len(ws):
        raise SystemExit('window_count mismatch')
    keys = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256', 'source',
            'source_kind', 'boundary_basis', 'evidence', 'relocations'}
    prev_end, tot, raw = -1, 0, 0
    seen = set()
    for i, (w, r) in enumerate(zip(ws, recs)):
        wid = w['id']
        if set(w) != keys or not wid.startswith(WINDOW_PREFIX) or wid in seen or r['id'] != wid:
            raise SystemExit(f'Malformed/duplicate window entry: {wid}')
        seen.add(wid)
        if w['dependency'] != 'vendored-crates' or w['component'] != 'foundation' or w['target'] != 'node115':
            raise SystemExit(f'Attribution must be dependency-only: {wid}')
        cls = classify_symbol(r['source_symbol'], r['harness_program'])
        if cls is None or cls[0] != r['crate'] or cls[1] != r['crate_version']:
            raise SystemExit(f'Symbol/crate attribution mismatch: {wid}')
        if w['relocations'] != {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']}:
            raise SystemExit(f'Relocation pointer mismatch: {wid}')
        s, e = w['start'], w['end']
        if type(s) is not int or type(e) is not int or s < prev_end or (r['start'], r['end']) != (s, e):
            raise SystemExit(f'Unsorted/overlapping/inconsistent window {wid}')
        prev_end = e
        if fde_by_start.get(s) != e:
            raise SystemExit(f'{wid} is not a complete .eh_frame .text FDE')
        if overlaps_any(occ, s, e):
            raise SystemExit(f'{wid} overlaps research/byte-windows.json')
        src = w['source']
        if src['path'] != f'{REL}/bodies.bin' or src['offset'] != r['source_offset'] \
                or src['body_sha256'] != r['source_body_sha256']:
            raise SystemExit(f'Source reference mismatch: {wid}')
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256']:
            raise SystemExit(f'Body hash/length mismatch: {wid}')
        if rebuilt is not None and (r['harness_program'], r['crate'], r['crate_version'],
                                    _strip_hash(r['source_symbol'])) not in rebuilt.get(src['body_sha256'], ()):
            raise SystemExit(f'Rebuilt harness did not reproduce {wid} (body, program, crate, version, symbol)')
        rels = r['relocations']
        if any(x['kind'] not in SUPPORTED_RELOCS or x['width'] != 4 for x in rels) or not gate_ok(body, rels):
            raise SystemExit(f'Relocation/mask gate failed: {wid}')
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'target_body_sha256 mismatch: {wid}')
        try:
            res = compare(body, tgt, rels)
        except ValueError as exc:
            raise SystemExit(f'byte_progress.compare rejected {wid}: {exc}')
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != r['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed: {wid}')
        locs = location_proof(data, text, loc_by_va, s, rels)
        if locs is None or locs != r['locations']:
            raise SystemExit(f'Location gate failed: {wid}')
        if drop_glue_needs_location(r['source_symbol']) and not has_crate_location(r['crate'], locs):
            raise SystemExit(f'Layout-generic drop glue credited without crate Location: {wid}')
        if version_conflict(r['crate'], r['crate_version'], locs, layout):
            raise SystemExit(f'Node Location contradicts crate_version label: {wid}')
        if r['crate'] in shared and not has_crate_location(r['crate'], locs):
            raise SystemExit(f'Crate std also ships credited without a z_vendor Location: {wid}')
        if r['version_resolved_by_location'] and location_versions(r['crate'], locs) != {r['crate_version']}:
            raise SystemExit(f'Location-resolved crate_version not named by the site: {wid}')
        if any(is_sysroot_location(l) for l in locs):
            raise SystemExit(f'Sysroot (std-internal) site credited to vendored-crates: {wid}')
        tot += e - s
        raw += res['raw_equal_bytes']
    if tot != summ['total_bytes'] or raw != summ['raw_equal_bytes']:
        raise SystemExit('Aggregate totals mismatch')
    print(f'PASS: {len(ws)}/{len(ws)} windows relocation-qualified, {tot:,} B '
          f'({raw:,} raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild={rebuild}')
    return len(ws), tot, raw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', type=Path, nargs='+')
    ap.add_argument('--out', type=Path)
    ap.add_argument('--near', type=Path, nargs='+')
    ap.add_argument('--fdes', type=Path)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true', help='rebuild the harness offline into a fresh target dir')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.out)
    elif a.near:
        near(a.near, a.fdes)
    else:
        verify(rebuild=a.rebuild)


if __name__ == '__main__':
    main()
