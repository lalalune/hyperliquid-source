#!/usr/bin/env python3
"""Derive build-provenance facts from captured ELF bytes without executing them.

Each fact is labelled exact (bytes read at a stated section/offset), inferred
(reasoning stated) or unknown (what evidence would resolve it).
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import load_manifest
from elf_index import sections
import os
import tempfile


def _atomic_write_text(path, data, **kwargs):
    """Write text via a same-directory temp file + os.replace.

    Path.write_text truncates the destination in place first, so a crash,
    kill or disk-full mid-write destroys the previous evidence file and
    leaves a partial one behind. This keeps the old file intact until the
    new content is complete, then swaps it in atomically.
    """
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", **kwargs) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


def _atomic_write_bytes(path, data):
    """Bytes twin of _atomic_write_text (see its docstring)."""
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'research/work-items/RE-002-build-provenance'
TARGETS = {'115': 'artifacts/node/115/hl-node',
           'visor': 'artifacts/visor/captured/hl-visor'}
# Canonical semver only: leading zeros (01.44.2) and empty prerelease or
# build identifiers (1.0.0-alpha..1, 1.0.0-alpha.) are not versions a
# registry/vendor directory can carry, so they must not become facts.
_SEMVER = (r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)'
           r'(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)'
           r'(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?'
           r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')
VERSION = ('(' + _SEMVER + ')').encode()
CRATE = rb'([A-Za-z0-9_][A-Za-z0-9_.-]*?)'


class Facts:
    def __init__(self, data, secs):
        self.data, self.secs, self.items = data, secs, []

    def where(self, offset):
        for s in self.secs:
            if s['type'] != 8 and s['size'] and s['offset'] <= offset < s['offset'] + s['size']:
                return s['name']
        return None

    def exact(self, key, value, offset=None, count=None, note=None):
        ev = {}
        if offset is not None:
            ev = {'file_offset': hex(offset), 'section': self.where(offset)}
        if count is not None:
            ev['occurrences'] = count
        if note:
            ev['note'] = note
        self.items.append({'key': key, 'label': 'exact', 'value': value, 'evidence': ev})

    def inferred(self, key, value, reasoning):
        self.items.append({'key': key, 'label': 'inferred', 'value': value, 'evidence': {'reasoning': reasoning}})

    def unknown(self, key, resolve):
        self.items.append({'key': key, 'label': 'unknown', 'value': None, 'evidence': {'would_resolve': resolve}})


def grouped(data, pattern):
    """Map each distinct match tuple to (first file offset, occurrence count)."""
    seen = {}
    for m in re.finditer(pattern, data):
        key = tuple(g.decode() for g in m.groups())
        first, n = seen.get(key, (m.start(), 0))
        seen[key] = (first, n + 1)
    return dict(sorted(seen.items()))


def section_bytes(data, sec):
    if sec['type'] == 8:
        raise ValueError('Cannot derive file-backed facts from NOBITS section: ' + sec['name'])
    return data[sec['offset']:sec['offset'] + sec['size']]


def program_headers(data):
    phoff = struct.unpack_from('<Q', data, 32)[0]
    entsize, count = struct.unpack_from('<HH', data, 54)
    if count == 0xFFFF:  # PN_XNUM: the real count is section header 0's sh_info
        shoff = struct.unpack_from('<Q', data, 40)[0]
        shentsize = struct.unpack_from('<H', data, 58)[0]
        if shentsize < 64 or shoff + 64 > len(data):
            raise ValueError('Invalid or unsupported ELF64 program-header table')
        count = struct.unpack_from('<I', data, shoff + 44)[0]
    if not count:
        return []
    if entsize != 56 or phoff < 64 or phoff + entsize * count > len(data):
        raise ValueError('Invalid or unsupported ELF64 program-header table')
    return [struct.unpack_from('<IIQQQQQQ', data, phoff + i * entsize) for i in range(count)]


def _section_header(data, index):
    """Raw section header fields sections() does not retain (link/entsize/align)."""
    shoff = struct.unpack_from('<Q', data, 40)[0]
    shentsize = struct.unpack_from('<H', data, 58)[0]
    return struct.unpack_from('<IIQQQQIIQQ', data, shoff + index * shentsize)


def _exact_text(raw, context):
    """Decode one fact string; control bytes are not a stamp or a path."""
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError(f'Invalid {context} encoding') from None
    if any(ord(ch) < 0x20 and ch != '\t' or ord(ch) == 0x7F for ch in text):
        raise ValueError(f'Invalid {context}: control character')
    return text


def dynamic_string(table, offset, context):
    """Read one DT_* string that must be NUL-terminated inside .dynstr."""
    # Exact int only: an int subclass spells a .dynstr offset
    # the caller never named as an int (bool was already refused).
    if type(offset) is not int or offset < 0 or offset >= len(table):
        raise ValueError(f'{context} string offset is outside .dynstr')
    end = table.find(b'\0', offset)
    if end < 0:
        raise ValueError(f'{context} string is not terminated inside .dynstr')
    raw = table[offset:end]
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError(f'{context} string is not UTF-8') from error


# Tags the linker emits at most once; a second, possibly conflicting, entry
# would be silently dropped by the first-match reads in derive() below.
_SINGLETON_TAGS = {15: 'DT_RPATH', 24: 'DT_BIND_NOW', 29: 'DT_RUNPATH',
                   30: 'DT_FLAGS', 0x6FFFFFFB: 'DT_FLAGS_1'}


def dynamic(data, by_name, secs=()):
    if '.dynstr' not in by_name:
        raise ValueError('Missing .dynstr section for .dynamic')
    dyn = by_name['.dynamic']
    if dyn['type'] != 6 or by_name['.dynstr']['type'] != 3:
        raise ValueError('.dynamic/.dynstr section has the wrong type')
    if secs:
        header = _section_header(data, secs.index(dyn))
        if header[9] != 16 or header[6] != secs.index(by_name['.dynstr']):
            raise ValueError('.dynamic entry size or string-table link is invalid')
    dstr = section_bytes(data, by_name['.dynstr'])
    raw = section_bytes(data, dyn)
    if len(raw) % 16:
        raise ValueError('Incomplete .dynamic entry')
    tags = []
    for i in range(0, len(raw) - 15, 16):
        tag = struct.unpack_from('<qQ', raw, i)
        if tag[0] == 0:  # DT_NULL ends the dynamic array; later slots are not entries
            break
        tags.append(tag)
    else:
        raise ValueError('Missing DT_NULL terminator in .dynamic')
    seen = set()
    for tag, _value in tags:
        if tag in _SINGLETON_TAGS:
            if tag in seen:
                raise ValueError(f'Duplicate {_SINGLETON_TAGS[tag]} entry in .dynamic')
            seen.add(tag)
    if 15 in seen and 29 in seen:
        # derive() reports one runpath fact; RPATH and RUNPATH have
        # different loader semantics, so neither may masquerade as it.
        raise ValueError('Both DT_RPATH and DT_RUNPATH present in .dynamic')

    def name(value, context):
        text = dynamic_string(dstr, value, context)
        if not text:
            raise ValueError(f'{context} string is empty')
        return _exact_text(text.encode('utf-8'), context)

    return tags, name


def has_gnu_property_note(data, secs):
    """Identify GNU type-5 records in SHT_NOTE data, independently of names."""
    shoff = struct.unpack_from('<Q', data, 40)[0]
    shentsize = struct.unpack_from('<H', data, 58)[0]
    found = False
    for index, sec in enumerate(secs):
        if sec['type'] != 7:  # SHT_NOTE is file-backed; sections() checks its span.
            continue
        alignment = struct.unpack_from('<Q', data, shoff + index * shentsize + 48)[0]
        if alignment not in (4, 8):
            raise ValueError('Note section alignment is not 4 or 8')
        offset, end = sec['offset'], sec['offset'] + sec['size']
        while offset < end:
            if end - offset < 12:
                raise ValueError('Note header outside section')
            namesz, descsz, kind = struct.unpack_from('<III', data, offset)
            name_start = offset + 12
            name_end = name_start + namesz
            desc_start = sec['offset'] + ((name_end - sec['offset'] + alignment - 1) // alignment) * alignment
            desc_end = desc_start + descsz
            if name_end > end or desc_end > end:
                raise ValueError('Note payload outside section')
            if kind == 5 and data[name_start:name_end] == b'GNU\0':
                # A GNU property note is a tiling of pr_type/pr_datasz
                # records; an empty or ragged descriptor records no
                # property, whatever the note header claims.
                pos = desc_start
                if desc_end == desc_start:
                    raise ValueError('GNU property note has an empty descriptor')
                while pos < desc_end:
                    if desc_end - pos < 8:
                        raise ValueError('GNU property record outside descriptor')
                    _pr_type, pr_datasz = struct.unpack_from('<II', data, pos)
                    pos += 8 + pr_datasz
                    # ELF64 property records pad to 8 bytes (gABI),
                    # whatever the note section alignment declares.
                    pos = desc_start + ((pos - desc_start + 7) // 8) * 8
                    if pos > desc_end:
                        raise ValueError('GNU property record outside descriptor')
                found = True
            offset = (end if desc_end == end else sec['offset'] +
                      ((desc_end - sec['offset'] + alignment - 1) // alignment) * alignment)
            if offset > end:
                raise ValueError('Note padding outside section')
    return found


def derive(data):
    secs = sections(data)
    # The dict below keeps only the last section of a given name, so a
    # duplicate would silently decide which bytes the facts below read.
    # Refuse the ambiguity for every name whose content derive() reads.
    for name in ('.comment', '.interp', '.dynamic', '.dynstr', '.gcc_except_table'):
        if sum(s['name'] == name for s in secs) > 1:
            raise ValueError(f'Duplicate section: {name}')
    by_name = {s['name']: s for s in secs}
    f = Facts(data, secs)

    # An unrecognised type/machine is not an exact fact with value None;
    # this reader only derives provenance for x86-64 EXEC/DYN captures.
    elf_type = {2: 'EXEC', 3: 'DYN'}.get(struct.unpack_from('<H', data, 16)[0])
    if elf_type is None:
        raise ValueError('Unsupported ELF type for build provenance')
    if struct.unpack_from('<H', data, 18)[0] != 0x3E:
        raise ValueError('Unsupported ELF machine for build provenance')
    f.exact('elf.type', elf_type, 16)
    f.exact('elf.machine', 'x86-64', 18)
    f.exact('elf.has_symtab', any(s['type'] == 2 for s in secs), note='section table lookup')
    f.exact('elf.debug_sections', sorted(n for n in by_name if n.startswith(('.debug', '.zdebug'))),
            note='section table lookup')
    f.exact('elf.has_gnu_property_note', has_gnu_property_note(data, secs),
            note='absent note means no IBT/SHSTK property was recorded by the linker')

    comment = by_name.get('.comment')
    if comment:
        raw = section_bytes(data, comment)
        if raw and not raw.endswith(b'\0'):
            raise ValueError('Unterminated .comment string')
        pos = comment['offset']
        for chunk in raw.split(b'\0'):
            if chunk:
                f.exact('comment', _exact_text(chunk, 'comment'),
                        data.index(chunk, pos))
            pos += len(chunk) + 1

    interp = by_name.get('.interp')
    if interp:
        raw = section_bytes(data, interp)
        # Exactly one NUL-terminated absolute loader path: padding NULs,
        # a second string, a relative or empty path are not that fact.
        if len(raw) < 2 or not raw.endswith(b'\0') or b'\0' in raw[:-1]:
            raise ValueError('Invalid .interp: not one NUL-terminated path')
        text = _exact_text(raw[:-1], 'interp')
        if not text.startswith('/'):
            raise ValueError('Invalid .interp: loader path is not absolute')
        f.exact('interp', text, interp['offset'])

    phdrs = program_headers(data)
    kinds = {0x6474E552: 'GNU_RELRO', 0x6474E551: 'GNU_STACK', 0x6474E550: 'GNU_EH_FRAME'}
    seen_segments = set()
    for p_type, p_flags, p_offset, _vaddr, _paddr, p_filesz, p_memsz, _align in phdrs:
        if p_type in kinds:
            if p_type in seen_segments:
                raise ValueError(f'Duplicate {kinds[p_type]} segment')
            seen_segments.add(p_type)
            if p_flags & ~0x7:
                raise ValueError(f'{kinds[p_type]} segment has unknown permission bits')
            if p_filesz > p_memsz or p_offset + p_filesz > len(data):
                raise ValueError(f'{kinds[p_type]} segment lies outside the file')
            perms = ''.join(c for bit, c in ((4, 'R'), (2, 'W'), (1, 'X')) if p_flags & bit)
            f.exact(f'segment.{kinds[p_type]}', perms, note='program header')

    if '.dynamic' in by_name:
        tags, name = dynamic(data, by_name, secs)
        needed = [name(v, 'DT_NEEDED') for t, v in tags if t == 1]
        if len(set(needed)) != len(needed):
            raise ValueError('Duplicate DT_NEEDED entry in .dynamic')
        f.exact('dynamic.needed', needed, by_name['.dynamic']['offset'])
        flags = [v for t, v in tags if t == 30]
        flags1 = [v for t, v in tags if t == 0x6FFFFFFB]
        f.exact('dynamic.bind_now', any(t == 24 for t, _ in tags)  # DT_BIND_NOW
                or bool(flags and flags[0] & 8) or bool(flags1 and flags1[0] & 1),
                by_name['.dynamic']['offset'])
        f.exact('dynamic.pie_flag', bool(flags1 and flags1[0] & 0x08000000), by_name['.dynamic']['offset'])
        f.exact('dynamic.runpath', [name(v, 'DT_RPATH' if t == 15 else 'DT_RUNPATH') for t, v in tags if t in (15, 29)],
                by_name['.dynamic']['offset'])
        names = section_bytes(data, by_name['.dynstr']).decode('ascii', 'replace').split('\0')
        # Fortify imports carry underscores/digits inside the stem
        # (__fgets_unlocked_chk, __getlogin_r_chk) and the failure
        # handler is __chk_fail; a [a-z]+ stem silently dropped them.
        f.exact('dynamic.hardening_imports', sorted({n for n in names if re.fullmatch(
            r'__(?:stack_chk_fail|chk_fail|[a-z0-9]+(?:_[a-z0-9]+)*_chk)', n)}),
                by_name['.dynstr']['offset'])
        versions = collections.defaultdict(list)
        # Only a canonical dotted version counts: a stray dynstr string
        # like GLIBC_2..39 or GLIBC_02.039 is not a symbol version, and
        # must neither crash the derivation nor inflate the maximum.
        for lib, ver in (m.groups() for n in names if (m := re.fullmatch(
                r'(GLIBC|GLIBCXX|CXXABI|GCC|OPENSSL)_((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*)', n))):
            versions[lib].append(ver)
        f.exact('dynamic.max_symbol_versions', {k: max(v, key=lambda s: tuple(map(int, s.split('.'))))
                for k, v in sorted(versions.items())}, by_name['.dynstr']['offset'])

    for (commit,), (off, n) in grouped(data, rb'/rustc/([0-9a-f]{40})/').items():
        f.exact('rustc.commit_path', commit, off, n)
    for (root,), (off, n) in grouped(data, rb'(/home/[\w.-]+/hl/code_\w+)/').items():
        f.exact('source_root', root, off, n)
    for (index,), (off, n) in grouped(data, rb'\.cargo/registry/src/([^/\0]+)/').items():
        f.exact('cargo.registry_index_dir', index, off, n)
    for (name, ver), (off, n) in grouped(data, rb'\.cargo/registry/src/[^/\0]+/' + CRATE + b'-' + VERSION + b'/').items():
        f.exact('crate.registry', {'name': name, 'version': ver}, off, n)
    for (repo, rev), (off, n) in grouped(data, rb'\.cargo/git/checkouts/([A-Za-z0-9_.-]+)/([0-9a-f]{7,40})/').items():
        f.exact('crate.git_checkout', {'checkout': repo, 'short_rev': rev}, off, n)
    for (path,), (off, n) in grouped(data, rb'(/home/[\w.-]+/hl/[A-Za-z0-9_-]+-fork)/').items():
        f.exact('crate.local_fork_path', path, off, n)
    for (name,), (off, n) in grouped(data, rb'z_forks/([A-Za-z0-9_.-]+)/').items():
        f.exact('crate.z_forks_dir', name, off, n)
    for (name,), (off, n) in grouped(data, rb'z_vendor/([A-Za-z0-9_.-]+)/').items():
        m = re.fullmatch(r'(.+?)-(' + _SEMVER + r')', name)
        value = {'dir': name, 'version_in_path': m.group(2) if m else None}
        f.exact('crate.z_vendor_dir', value, off, n)
    for (name, ver), (off, n) in grouped(data, rb'/rust/deps/' + CRATE + b'-' + VERSION + b'/').items():
        f.exact('crate.std_dep', {'name': name, 'version': ver}, off, n)
    for (ver,), (off, n) in grouped(data, rb'\0(\d+\.\d+\.\d+-\d+-g[0-9a-f]{40})\0').items():
        f.exact('jemalloc.version_string', ver, off, n)
    for (msg,), (off, n) in grouped(data, rb'(attempt to (?:add|subtract|multiply) with overflow)').items():
        f.exact('string.overflow_panic', msg, off, n)
    ub = data.find(b'unsafe precondition(s) violated')
    f.exact('string.ub_checks_message_present', ub >= 0, ub if ub >= 0 else None)
    for (triple,), (off, n) in grouped(data, rb'(x86_64-unknown-linux-(?:gnu|musl))').items():
        f.exact('string.target_triple', triple, off, n)
    if '.gcc_except_table' in by_name:
        f.exact('section.gcc_except_table_size', by_name['.gcc_except_table']['size'],
                by_name['.gcc_except_table']['offset'])
    return f.items


def interpret(items):
    """Inferences and unknowns that follow from the exact facts, with reasons."""
    f = Facts(b'', [])
    get = lambda key: [i['value'] for i in items if i['key'] == key]
    comments = get('comment')
    rust = [c for c in comments if c.startswith('rustc version')]
    lld = [c for c in comments if c.startswith('Linker: LLD')]
    if rust and lld and '/checkout/src/llvm-project' in lld[0]:
        f.inferred('linker', 'rust-lld bundled with the stamped rustc',
                   'LLD path /checkout/src/llvm-project is the rust-lang CI build root, and stable '
                   'x86_64-unknown-linux-gnu has linked with self-contained rust-lld by default since 1.90; '
                   'confirm by matching `rustc -vV` LLVM version for the stamped release')
    gcc = [c for c in comments if c.startswith('GCC:')]
    glibc = (get('dynamic.max_symbol_versions') or [{}])[0].get('GLIBC')
    if gcc and 'ubuntu2~24.04' in gcc[0] and glibc == '2.39':
        f.inferred('build_host', 'Ubuntu 24.04 (glibc 2.39, GCC 13.3.0 C runtime objects)',
                   'GCC .comment stamp names the 24.04 package and the newest GLIBC symbol version '
                   'required is 2.39, the 24.04 release glibc; host kernel and image digest are not recorded')
    if get('elf.machine') == ['x86-64'] and get('interp') == ['/lib64/ld-linux-x86-64.so.2']:
        f.inferred('target_triple', 'x86_64-unknown-linux-gnu',
                   'x86-64 ELF using the glibc dynamic loader; no triple string is required to be embedded')
    jem = get('jemalloc.version_string')
    if jem:
        f.inferred('global_allocator', f'jemalloc {jem[0]}',
                   'bundled jemalloc version string present; crate (likely tikv-jemalloc-sys) version '
                   'is not visible unless a registry/vendor path names it')
    except_size = (get('section.gcc_except_table_size') or [0])[0]
    if except_size > 1_000_000:
        f.inferred('panic_strategy', 'unwind',
                   f'.gcc_except_table is {except_size} bytes; panic=abort emits no Rust cleanup landing '
                   'pads, though linked C++ code also contributes; confirm by checking LSDA owners')
    else:
        f.unknown('panic_strategy', 'map LSDA owners to Rust functions; the except table is too small to decide')
    if get('string.ub_checks_message_present') == [False]:
        f.inferred('debug_assertions', 'off (release-like profile)',
                   'std ub_checks precondition message is absent; it is emitted when debug assertions '
                   'are enabled in the calling crate. Weak: absence can also mean no checked API was used')
    debug_sections = (get('elf.debug_sections') or [[]])[0]
    if get('elf.has_symtab') == [False]:
        if debug_sections:
            f.inferred('stripped', 'static symbols absent; debug sections retained',
                       '.symtab is absent but debug sections are present: ' + ', '.join(debug_sections) +
                       '; this does not identify a historical strip command')
        else:
            f.inferred('stripped', 'symbols and debuginfo removed',
                       'no .symtab or .debug* sections; this could be Cargo strip= or a post-link strip')
    else:
        f.inferred('stripped', 'not stripped',
                   '.symtab is present, so static symbols remain; elf.debug_sections records debug sections separately')
    f.unknown('overflow_checks', 'a checked operation constrains that site only. Recover compiler invocations '
              'or equivalent build records for the relevant crates and their overrides')
    for key, resolve in [
        ('opt_level', 'compare instruction patterns of a rebuilt known function at each opt-level'),
        ('lto', 'cross-crate inlining evidence or a matched rebuild; not stored in the ELF'),
        ('codegen_units', 'function ordering/partitioning in a matched rebuild'),
        ('target_cpu_features', 'unconditional AVX/BMI use outside runtime-dispatched paths'),
        ('frame_pointers', 'prologue survey (push rbp; mov rbp,rsp) across FDE-bounded functions'),
        ('rustflags', 'not embedded; needs the original build config or a matched rebuild'),
        ('cargo_lock', 'not embedded; registry/vendor paths give versions only where visible'),
        ('first_party_crate_versions', 'first-party paths carry no versions'),
    ]:
        f.unknown(key, resolve)
    return f.items


def record(release):
    manifest = load_manifest(ROOT)
    rel = TARGETS[release]
    item = next((x for x in manifest['files'] if x['path'] == rel), None)
    if item is None:
        raise ValueError('Invalid artifact manifest')
    missing = [field for field in ('size', 'sha256') if field not in item]
    if missing:
        raise ValueError(f'provenance/artifacts.json entry for {rel} is missing ' + '/'.join(missing))
    path = ROOT / rel
    if not path.is_file():
        raise ValueError(f'Missing artifact: {path}')
    data = path.read_bytes()
    if len(data) != item['size'] or hashlib.sha256(data).hexdigest() != item['sha256']:
        raise ValueError(f'Artifact size/SHA-256 mismatch: {ROOT / rel}')
    facts = derive(data)
    return {'target': rel, 'sha256': item['sha256'], 'size': item['size'],
            'tool': 'tools/build_provenance.py', 'facts': facts + interpret(facts)}


def diff(old, new):
    """Facts whose (key, label, value) appear in only one record; evidence offsets are ignored."""
    def keyed(rec):
        return {(i['key'], i['label'], json.dumps(i['value'], sort_keys=True)) for i in rec['facts']}
    a, b = keyed(old), keyed(new)
    return sorted(a - b), sorted(b - a)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='compare with committed records')
    parser.add_argument('--diff', nargs=2, metavar=('OLD', 'NEW'), choices=sorted(TARGETS), help='print facts that differ between two releases')
    parser.add_argument('releases', nargs='*', choices=sorted(TARGETS))
    args = parser.parse_args()
    if args.check and args.diff:
        parser.error('--check and --diff are mutually exclusive')
    args.releases = list(dict.fromkeys(args.releases)) or list(TARGETS)
    if args.diff:
        removed, added = diff(*(record(r) for r in args.diff))
        for sign, rows in (('-', removed), ('+', added)):
            for key, label, value in rows:
                print(sign, key, label, value)
        return
    stale = []
    for release in args.releases:
        path = OUT / f'provenance-{release}.json'
        text = json.dumps(record(release), indent=1, sort_keys=True) + '\n'
        if args.check:
            # Byte-exact: a text comparison would translate CRLF back to LF
            # and certify a record whose bytes drifted (e.g. a Windows
            # text-mode rewrite) as matching.
            if not path.exists() or path.read_bytes() != text.encode('utf-8'):
                stale.append(str(path.relative_to(ROOT)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_text(path, text, encoding='utf-8', newline='\n')
            print('wrote', path.relative_to(ROOT))
    if stale:
        raise SystemExit('Stale provenance records: ' + ', '.join(stale) + '; run make provenance')
    if args.check:
        print('Provenance records match the verified targets.')


if __name__ == '__main__':
    main()
