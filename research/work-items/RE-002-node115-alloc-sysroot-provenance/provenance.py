import argparse, hashlib, json, os, re, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TOOLCHAIN = '1.95.0'
R_RELATIVE = 8
PANIC_SITE = re.compile(r'(unwrap\(|expect\(|split_at\(|assert!|assert_eq!|panic!|unreachable!|specialize_for_lengths!|\[)')
EXPR_SITE = re.compile(r'([A-Za-z_][A-Za-z0-9_.:]*!|[A-Za-z_][A-Za-z0-9_:]*\(|\(?[A-Za-z_*][A-Za-z0-9_.]*\[|\(?\*?[A-Za-z_][A-Za-z0-9_.]* [-+*/%]=? |extern "rust-call")')
PANIC_SITE_DOT = re.compile(r'(unwrap|expect|split_at)\(')


def sysroot_src():
    try:
        out = subprocess.run(['rustc', '+' + TOOLCHAIN, '--print', 'sysroot'], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return None
    p = Path(out) / 'lib/rustlib/src/rust/library'
    return p if p.is_dir() else None


def rustc_vv():
    try:
        return subprocess.run(['rustc', '+' + TOOLCHAIN, '-vV'], capture_output=True, text=True, check=True).stdout
    except Exception:
        return None


def read_binary():
    data = BIN.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        sys.exit('binary digest mismatch')
    elf = ELFFile(open(BIN, 'rb'))
    secs = [(s.name, s['sh_addr'], s['sh_offset'], s['sh_size'], s['sh_type']) for s in elf.iter_sections() if s['sh_addr']]
    def off(va):
        for n, a, o, sz, t in secs:
            if a <= va < a + sz and t != 'SHT_NOBITS':
                return o + va - a, n
        return None, None
    rel = []
    for s in elf.iter_sections():
        if isinstance(s, RelocationSection) and s.name == '.rela.dyn':
            for r in s.iter_relocations():
                if r['r_info_type'] == R_RELATIVE:
                    rel.append((r['r_offset'], r['r_addend']))
    comment = elf.get_section_by_name('.comment')
    comment = [c.decode() for c in comment.data().split(b'\0') if c] if comment else []
    return data, off, rel, comment


def locations(data, off, rel):
    out = []
    for slot, target in rel:
        so, sname = off(slot)
        to, tname = off(target)
        if so is None or to is None or tname != '.rodata':
            continue
        if data[to:to + 7] != b'/rustc/' and data[to:to + 8] != b'library/':
            continue
        if so + 24 > len(data):
            continue
        ln, line, col = struct.unpack_from('<QII', data, so + 8)
        if not (8 < ln < 400) or line == 0 or col == 0:
            continue
        try:
            path = data[to:to + ln].decode()
        except UnicodeDecodeError:
            continue
        if not path.endswith('.rs'):
            continue
        out.append((slot, sname, path, line, col))
    return out


def classify(path):
    m = re.match(r'/rustc/([0-9a-f]{40})/library/([a-z_]+)/(.*)', path)
    if m:
        return m.group(1), m.group(2), m.group(3)
    return None, None, None


def check_line(src, crate, rel, line, col):
    f = src / crate / rel
    if not f.is_file():
        return 'no-file', ''
    lines = f.read_text(encoding='utf-8').split(chr(10))
    if line > len(lines):
        return 'past-end', ''
    text = lines[line - 1]
    if col > len(text):
        return 'past-eol', ''
    tail = text[col - 1:]
    if tail[:1].isspace():
        return 'space', ''
    tok = tail[:24].strip()
    if PANIC_SITE.match(tail) and (tail[0] in '[' or not PANIC_SITE_DOT.match(tail) or text[col - 2:col - 1] == '.'):
        return 'panic-site', tok
    if EXPR_SITE.match(tail):
        return 'call-index-or-arith', tok
    return 'other', tok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    a = ap.parse_args()
    data, off, rel, comment = read_binary()
    hashes = {}
    for m in re.finditer(rb'/rustc/([0-9a-f]{40})/', data):
        h = m.group(1).decode()
        hashes[h] = hashes.get(h, 0) + 1
    locs = locations(data, off, rel)
    rust_locs = []
    for slot, sname, path, line, col in locs:
        h, crate, relp = classify(path)
        if h:
            rust_locs.append((slot, sname, h, crate, relp, line, col))
    per_crate = {}
    for r in rust_locs:
        per_crate[r[3]] = per_crate.get(r[3], 0) + 1
    crates = ('alloc', 'core', 'std')
    picked = sorted((r[3], r[0]) + r for r in rust_locs if r[3] in crates)
    src = sysroot_src()
    vv = rustc_vv()
    tsv = HERE / 'library-locations.tsv'
    committed = {}
    if tsv.is_file():
        for l in tsv.read_text().splitlines()[1:]:
            f = l.split(chr(9))
            committed[f[0]] = f
    rows = []
    status = {c: {} for c in crates}
    shifted = {c: {} for c in crates}
    unique = {c: set() for c in crates}
    for _, _, slot, sname, h, crate, relp, line, col in picked:
        unique[crate].add((relp, line, col))
        if src is not None:
            st, tok = check_line(src, crate, relp, line, col)
            for d in (-1, 1):
                s2, _ = check_line(src, crate, relp, line + d, col)
                k = str(d) + ' ' + s2
                shifted[crate][k] = shifted[crate].get(k, 0) + 1
        else:
            prev = committed.get(hex(slot))
            st, tok = (prev[6], prev[7]) if prev else ('unchecked', '')
        status[crate][st] = status[crate].get(st, 0) + 1
        rows.append([hex(slot), sname, crate, relp, str(line), str(col), st, tok.replace(chr(9), ' ')])
    licence = {}
    files = {}
    if src is not None:
        for c in crates:
            cargo = (src / c / 'Cargo.toml').read_text()
            m = re.search(r'(?m)^license = "([^"]+)"', cargo)
            licence[c] = m.group(1) if m else None
            files[c + '/Cargo.toml'] = hashlib.sha256(cargo.encode()).hexdigest()
        for u in sorted({(r[2], r[3]) for r in rows}):
            fp = src / u[0] / u[1]
            files[u[0] + '/' + u[1]] = hashlib.sha256(fp.read_bytes()).hexdigest() if fp.is_file() else None
    gated = {}
    for name in ('quicksort.rs', 'drift.rs', 'tiny.rs'):
        gated['core/src/slice/sort/stable/' + name] = sum(1 for r in rows if r[2] == 'core' and r[3] == 'src/slice/sort/stable/' + name)
    feature_lines = {}
    if src is not None:
        mod = (src / 'core/src/slice/sort/stable/mod.rs').read_text().split(chr(10))
        for i, l in enumerate(mod):
            if l.startswith('pub(crate) mod quicksort') or l.startswith('pub(crate) mod drift') or l.startswith('pub(crate) mod tiny'):
                feature_lines['core/src/slice/sort/stable/mod.rs:' + str(i + 1)] = mod[i - 1].strip() + ' ' + l.strip()
        for c in ('core', 'alloc', 'std'):
            for i, l in enumerate((src / c / 'Cargo.toml').read_text().split(chr(10))):
                if l.startswith('optimize_for_size') or l.startswith('panic_immediate_abort'):
                    feature_lines[c + '/Cargo.toml:' + str(i + 1)] = l.strip()
    summary = {
        'binary_sha256': SHA,
        'comment_section': comment,
        'rustc_hashes_in_binary': hashes,
        'rustc_vV': vv.strip().split(chr(10)) if vv else None,
        'location_records': len(locs),
        'rust_library_locations_by_crate': dict(sorted(per_crate.items())),
        'distinct_locations_by_crate': {c: len(unique[c]) for c in crates},
        'files_by_crate': {c: len({r[3] for r in rows if r[2] == c}) for c in crates},
        'location_status_by_crate': {c: dict(sorted(status[c].items())) for c in crates},
        'shifted_line_status_by_crate': shifted,
        'licence_by_crate': licence,
        'optimize_for_size_gated_locations': gated,
        'feature_source_lines': feature_lines,
        'source_sha256': files,
    }
    text = json.dumps(summary, indent=1, sort_keys=True) + chr(10)
    body = chr(9).join(['slot', 'section', 'crate', 'file', 'line', 'col', 'status', 'token']) + chr(10) + ''.join(chr(9).join(r) + chr(10) for r in rows)
    if a.write:
        (HERE / 'summary.json').write_text(text)
        tsv.write_text(body)
    print(text, end='')
    if a.check:
        old = json.loads((HERE / 'summary.json').read_text())
        keys = ['binary_sha256', 'comment_section', 'rustc_hashes_in_binary', 'location_records', 'rust_library_locations_by_crate', 'distinct_locations_by_crate', 'files_by_crate', 'optimize_for_size_gated_locations']
        if src is not None:
            keys += ['location_status_by_crate', 'shifted_line_status_by_crate', 'licence_by_crate', 'source_sha256', 'feature_source_lines']
        bad = [k for k in keys if old.get(k) != summary.get(k)]
        if [l.split(chr(9))[:6] for l in tsv.read_text().splitlines()] != [l.split(chr(9))[:6] for l in body.splitlines()]:
            bad.append('library-locations.tsv')
        if bad:
            sys.exit('MISMATCH ' + ' '.join(bad))
        print('CHECK OK' + ('' if src is not None else ' (binary side only; rust-src 1.95.0 not installed)'))


if __name__ == '__main__':
    main()
