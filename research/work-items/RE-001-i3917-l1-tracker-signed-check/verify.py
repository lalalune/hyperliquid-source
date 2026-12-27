"""Rebuild the l1 RawSignatureTracker voter membership test (0x3f0ed80) and compare it with node #115."""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# -import-instr-limit=60 (LLVM default 100): see README, Negative results.
FLAGS = ['-Csave-temps', '-Cllvm-args=-import-instr-limit=60', '--emit=obj']
START, SIZE, NAME = 0x3F0ED80, 1376, 'has_signed'
CALLER, CALLER_END, CALL_SITE = 0x3691520, 0x36920B4, 0x3691834
MEMCMP = 0x64DFB50
SEARCH = 0x4555910
# Field offsets in the ET_REL section and their independently decoded #115 destinations.
EDGES = {0x20E: MEMCMP, 0x2B0: SEARCH, 0x4AA: MEMCMP, 0x554: SEARCH}
GOT_KINDS = (9, 41, 42)


def tables(raw):
    return {s['name']: raw[s['offset']:s['offset'] + s['size']] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / 'home'), CARGO_INCREMENTAL='0')
    cmd = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release',
           '--lib', '--target-dir', str(tmp), '--', *FLAGS]
    subprocess.run(cmd, check=True, cwd=HERE, env=env)
    found = []
    for path in (tmp / 'release/deps').glob('tracker_signed-*.rcgu.o'):
        raw = path.read_bytes()
        secs = sections(raw)
        data = tables(raw)
        syms = list(struct.iter_unpack('<IBBHQQ', data['.symtab']))
        strings = data['.strtab']

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            require(value == 0, 'nonzero symbol offset')
            name = strings[at:strings.index(b"\0", at)].decode()
            return name or secs[sec]['name'].removeprefix('.text.')

        section = '.text.' + NAME
        if section in data:
            rel = data.get('.rela' + section, bytes())
            found.append((data[section], sorted((off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                                                 for off, info, add in struct.iter_unpack('<QQq', rel))))
    require(len(found) == 1, 'exactly one definition of has_signed')
    return found[0]


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from('<i', code, offset)[0]


def validate(code, body, rows):
    require(len(code) == len(body) == SIZE, 'extent')
    require([r['offset'] for r in rows] == list(EDGES), 'missing or extra field')
    for r in rows:
        off = r['offset']
        dest = EDGES[off]
        require(r['addend'] == -4, 'addend')
        if dest == MEMCMP:
            require(r['kind'] in GOT_KINDS and code[off-3:off] == body[off-3:off] == bytes.fromhex('4c8b25'), 'GOT load')
        else:
            require(r['kind'] == 4 and body[off-1] == 0xE8, 'expected direct call')
        require(body[off:off+4] == bytes(4), 'placed operand')
        require(destination(code, START, off) == dest, 'wrong call or GOT destination')
    result = compare(body, code, rows)
    require(result['relocation_qualified'], 'instruction mismatch')
    return result


def rejected(*args):
    try:
        validate(*args)
    except ValueError:
        return
    raise AssertionError('corruption accepted')


def audit(raw, built):
    bounds = {f['start']: f['end'] for f in eh_frame_records(raw)[1]}
    sec = {s['name']: s for s in sections(raw)}
    data = tables(raw)

    def text(va, size):
        off = va - sec['.text']['address']
        require(0 <= off <= len(data['.text']) - size, 'outside .text')
        return data['.text'][off:off+size]

    (info, add), = [(i, a) for va, i, a in struct.iter_unpack('<QQq', data['.rela.dyn']) if va == MEMCMP]
    name = struct.unpack_from('<I', data['.dynsym'], (info >> 32) * 24)[0]
    require(info & 0xFFFFFFFF == 6 and add == 0 and data['.dynstr'][name:name+7] == b"memcmp\0", 'memcmp GLOB_DAT')
    require(bounds[START] == START + SIZE and bounds[CALLER] == CALLER_END, 'FDE extents')
    require(bounds[SEARCH] == SEARCH + 492, 'search FDE')
    call = text(CALL_SITE, 5)
    require(call[0] == 0xE8 and destination(call, CALL_SITE, 1) == START, 'caller edge')
    body, relocations = built
    code = text(START, SIZE)
    rows, names = [], set()
    for off, kind, add, sym in relocations:
        dest = EDGES[off]
        if dest == MEMCMP:
            require(sym == 'memcmp', 'wrong import')
        else:
            require('binary_search_by' in sym, 'wrong callee')
            names.add(sym)
        rows.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=sym, observed_destination=hex(dest)))
    require(len(names) == 1, 'both searches use one instance')
    result = validate(code, body, rows)
    for i, row in enumerate(rows):
        off = row['offset']
        rejected(code, body, rows[:i] + rows[i+1:])
        shifted = bytearray(code)
        other = MEMCMP + 8 if EDGES[off] == MEMCMP else START
        struct.pack_into('<i', shifted, off, other - START - off - 4)
        rejected(bytes(shifted), body, rows)
    for i in range(SIZE):
        bad = bytearray(body)
        bad[i] ^= 1
        rejected(code, bytes(bad), rows)
    record = dict(start=START, end=START + SIZE, symbol=NAME, component='l1-shared', source_offset=0,
                  source_body_sha256=digest(body), target_sha256=digest(code), relocations=rows,
                  comparison=result, flips_rejected=SIZE, omissions_rejected=len(rows), redirects_rejected=len(rows))
    return body, dict(sha256=SHA, flags=FLAGS, caller=dict(fde=[hex(CALLER), hex(CALLER_END)], call_site=hex(CALL_SITE)),
                      records=[record])


def rows_for_registry(document):
    here, r = HERE.relative_to(ROOT).as_posix(), document['records'][0]
    label = ("l1-shared RawSignatureTracker voter membership test: (Option<Address>, Option<Address>) checked "
             "against the two Address sets of the unit-key entry, both L1Map lookups inlined")
    return [dict(id="node115-i3917-l1-tracker-signed-check-" + format(r['start'], 'x'), component=r['component'],
                 target="node115", start=r['start'], end=r['end'], label=label + " (" + hex(r['start']) + ")",
                 source_kind="first-party clean-room rebuild (Rust 1.95.0, offline locked)",
                 target_body_sha256=r['target_sha256'],
                 boundary_basis=("Complete #115 .eh_frame FDE; relocation-qualified: both calls bind 0x4555910 and both "
                                 "GOT loads resolve to memcmp"),
                 evidence=here + "/records.json",
                 source=dict(path=here + "/bodies.bin", encoding="binary", offset=0, length=r['end'] - r['start'],
                             body_sha256=r['source_body_sha256']),
                 relocations=dict(path=here + "/records.json", pointer=["records", 0, "relocations"]))]


def registry_check(report, before):
    registry = load_registry(ROOT)
    rec = report['records'][0]
    hits = [w for w in registry['windows'] if w['target'] == 'node115'
            and w['start'] < rec['end'] and rec['start'] < w['end']]
    if before:
        require(not hits, 'already covered')
    else:
        w, = hits
        orig = w
        while isinstance(orig, dict) and orig['source']['body_sha256'] != rec['source_body_sha256'] and 'prior_candidate' in orig:
            orig = orig['prior_candidate']
        require((w['start'], w['end'], w['component']) == (rec['start'], rec['end'], 'l1-shared')
                and w.get('dependency') is None and orig['source']['body_sha256'] == rec['source_body_sha256']
                and w['target_body_sha256'] == rec['target_sha256'], 'registration drift')
    print('Registry check passed', 'before' if before else 'after', 'registration')


def stable(text):
    """Drop legacy symbol hashes: they depend on the checkout path, the bodies do not."""
    return re.sub(r'17h[0-9a-f]{16}E', '17h<path-hash>E', text).encode()


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-i3917-l1-tracker-signed-check/verify.py --write --before   (run before the registry row was added; same output lines as below except: Registry check passed before registration)', '$ python3 -B research/work-items/RE-001-i3917-l1-tracker-signed-check/verify.py', 'RE-001-i3917-l1-tracker-signed-check node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '    Finished `release` profile [optimized] target(s) in 7.57s', '    Finished `release` profile [optimized] target(s) in 8.07s', 'Registry check passed after registration', 'rustc 1.95.0 (59807616e 2026-04-14) two clean offline locked builds agree', '0x3f0ed80 1362/1376 raw 1360/1360 outside RELA 1376 flips, 4 omissions, 4 redirects rejected', '', 'Negative results (scratch exploration; the build flags differ only as stated):', '# scratch harness: copy of RE-011-i3917-bridge-deposit-report with has_signed appended (probe.full.rs); b.sh = cargo rustc --release --lib -- -Csave-temps [FLAGS] --emit=obj; od4.py = capstone diff, displacements masked', '$ variant v1, default import limit', 'v1 target insns 350 probe 354 equal 137', '$ variant v2, default import limit', 'v2 target insns 350 probe 356 equal 140', '$ variant v3, default import limit', 'v3 target insns 350 probe 347 equal 294', '$ variant v4, default import limit', 'v4 target insns 350 probe 350 equal 324', '$ variant v4, -Cllvm-args=-import-instr-limit=0', 'lim0 target insns 350 probe 175 equal 48', '$ variant v4, -Cllvm-args=-import-instr-limit=20', 'lim20 target insns 350 probe 202 equal 53', '$ variant v4, -Cllvm-args=-import-instr-limit=40', 'lim40 target insns 350 probe 307 equal 55', '$ variant v4, -Cllvm-args=-import-instr-limit=50', 'lim50 target insns 350 probe 289 equal 119', '$ variant v4, -Cllvm-args=-import-instr-limit=60', 'lim60 target insns 350 probe 350 equal 348', '$ variant v4, -Cllvm-args=-import-instr-limit=70', 'lim70 target insns 350 probe 350 equal 348', '$ variant v4, -Cllvm-args=-import-instr-limit=80', 'lim80 target insns 350 probe 350 equal 348', '$ variant v4, -Cllvm-args=-import-instr-limit=100', 'lim100 target insns 350 probe 350 equal 324', '$ variant v4, -Cllvm-args=-import-instr-limit=150', 'lim150 target insns 350 probe 350 equal 324']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main(argv=None):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--before', action='store_true')
    parser.add_argument('--no-registry', action='store_true')
    args = parser.parse_args(argv)
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'artifact digest')
    print(HERE.name, 'node115', SHA, flush=True)
    (ROOT / 'work').mkdir(exist_ok=True)
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
            builds.append(build(Path(tmp)))
    require(builds[0] == builds[1], 'two clean builds disagree')
    body, report = audit(raw, builds[0])
    report['compiler'] = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    if not args.no_registry:
        registry_check(report, args.before)
    for path, content in [(HERE / 'bodies.bin', body),
                          (HERE / 'records.json', stable(json.dumps(report, indent=2) + "\n"))]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + ' drift')
    print(report['compiler'], 'two clean offline locked builds agree')
    r = report['records'][0]
    c = r['comparison']
    print(hex(r['start']), str(c['raw_equal_bytes']) + '/' + str(c['bytes']), 'raw',
          str(c['equal_non_relocation_bytes']) + '/' + str(c['non_relocation_bytes']), 'outside RELA',
          r['flips_rejected'], 'flips,', r['omissions_rejected'], 'omissions,',
          r['redirects_rejected'], 'redirects rejected')


if __name__ == "__main__":
    main()
