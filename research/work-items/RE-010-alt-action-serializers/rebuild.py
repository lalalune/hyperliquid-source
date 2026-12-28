"""Match the compiled `Action` serializers with #115 and check what each one refers to.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles the harness and searches all target functions again.
--write stores the result and registers the windows nobody else has registered.
"""
import argparse
import collections
from concurrent.futures import ThreadPoolExecutor
import gzip
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
CRATE = 'node115_alt_trading'
# hex.rs stands in for impl-serde 0.4.0 and compiles to that crate's code. The target's copies
# cite z_vendor/impl-serde/src/serialize.rs, so they are compared here but registered as the
# vendored dependency by RE-002 and RE-008, never as payload code.
VENDORED = '_ZN36node115_alt_trading_action_serialize3hex'
PC32, PLT32 = 2, 4
TRIPLE = 'x86_64-unknown-linux-gnu'
CALLEES = ROOT / 'research/work-items/RE-010-i3912-serializer-callee-identity/table.json'
DIFFERS = '#115 calls another function than this source at some call sites (RE-010-i3912-serializer-callee-identity)'
# Cargo hashes the absolute path of path dependencies into crate names, and rustc orders equal codegen
# units by name. Every checkout therefore builds through this one path.
FIXED = Path('/tmp/node115-re010-action-serializers')
# rustc merges its codegen units down to a limit, which decides what LLVM can inline and share.
# The node holds these serializers in several crates with different merges, so no one limit fits.
# `separate-unit` gives the token writer a caller in another unit, as in the node, so it keeps its pointer argument.
# `inline-maps` marks the map writer `#[inline]`: the target has callers with and without it built in.
# Both together at 3 units: since df04e8870d (AssetWire in OrderWireSerde) the plain `separate-unit` merge no longer
# keeps the token writer out of line in the unit with `SpotDeployAction`; this one does (2026-12-19, #3912).
BUILDS = {'': (24, 15, 12, 6, 3, 2), 'inline-maps': (16, 7, 5, 4, 2), 'separate-unit': (4, 3),
          'separate-unit,inline-maps': (3,)}
BASIS = {'literals': 'its string literals and jump tables agree', 'code': 'library generic, identified by code alone'}


class Image:
    def __init__(self, data):
        require(digest(data) == SHA, 'wrong target')
        self.data = data
        self.sections = [s for s in sections(data) if s['address'] and s['type'] != 8]
        self.ends = {r['start']: r['end'] for r in eh_frame_records(data)[1]}

    def at(self, address, size):
        for s in self.sections:
            if s['address'] <= address and address + size <= s['address'] + s['size']:
                start = s['offset'] + address - s['address']
                return self.data[start:start + size]
        return b''

    def body(self, start):
        return self.at(start, self.ends[start] - start)

    def operand(self, start, offset):
        return start + offset + 4 + struct.unpack('<i', self.at(start + offset, 4))[0]


def rows(data):
    return struct.iter_unpack('<QQq', data)


def read_object(path):
    """Functions and data symbols of one ELF object, relocations resolved to their referents."""
    data = path.read_bytes()
    table = sections(data)
    part = lambda s: b'' if s['type'] == 8 else data[s['offset']:s['offset'] + s['size']]
    by_name = {s['name']: s for s in table}
    strings, symbols = part(by_name['.strtab']), []
    for name, info, _, shndx, value, size in struct.iter_unpack('<IBBHQQ', part(by_name['.symtab'])):
        symbols.append((strings[name:strings.index(b'\0', name)].decode(), info & 15, shndx, value, size))
    relocations = {}
    for s in table:
        if s['name'].startswith('.rela'):
            relocations[s['name'][5:]] = list(rows(part(s)))

    def referent(index, addend):
        """('bytes', hex) | ('table', function offsets) | ('data', None) | ('symbol', name)"""
        name, kind, shndx, value, size = symbols[index]
        if not 0 < shndx < len(table) or kind == 2:
            return 'symbol', name
        if table[shndx]['name'].startswith('.text.'):
            return 'symbol', name or table[shndx]['name'][len('.text.'):]
        section, start = table[shndx], value + addend + 4
        size = size if size and addend == -4 else section['size'] - start
        inner = [r for r in relocations.get(section['name'], []) if start <= r[0] < start + size]
        if not inner:
            return 'bytes', part(section)[start:start + size].hex()
        if all(info & 0xffffffff == PC32 for _, info, _ in inner) and len(inner) * 4 == size:
            return 'table', [a + symbols[info >> 32][3] - (at - start) for at, info, a in sorted(inner)]
        return 'data', None

    functions, shared = [], {}
    for index, (name, kind, shndx, value, size) in enumerate(symbols):
        if not name or not 0 < shndx < len(table):
            continue
        if kind == 1:
            shared[name] = referent(index, -4)
        if kind == 2:
            section, fields = table[shndx], []
            for at, info, addend in relocations.get(section['name'], []):
                if value <= at < value + size:
                    what = referent(info >> 32, addend)
                    if what[0] == 'table':
                        what = 'table', [entry - value for entry in what[1]]
                    fields.append((dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend), what))
            functions.append((name, part(section)[value:value + size], sorted(fields, key=lambda f: f[0]['offset'])))
    return functions, shared


def build(target, features, units):
    # Objects left by another source version would be searched too and count as matches.
    require(not target.exists() or not any(target.iterdir()), f'{target} must be a new or empty directory')
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target.resolve()),
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                    '--manifest-path', str(FIXED / REL / 'harness/Cargo.toml'), '--features', features], check=True, env=environment)
    functions, shared = {}, {}
    for path in sorted(target.glob(TRIPLE + '/release/deps/*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            found, data = read_object(path)
            shared.update(data)
            for name, body, fields in found:
                if 'erialize' in name and ('serde' in name or CRATE in name):
                    functions.setdefault((name, body), (name, body, fields))
    ordered = sorted(functions.values(), key=lambda f: (short(f[0]), f[1], f[0]))
    return [(name, body, [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == PC32 else w)
                          for f, w in fields]) for name, body, fields in ordered]


def build_all(directory):
    """Compiled functions of every build setting, in the order of BUILDS."""
    plan = [(directory / f'units-{units}{features and "-"}{features}', features, units)
            for features, limits in BUILDS.items() for units in limits]
    FIXED.symlink_to(ROOT)  # fails if another build is using it
    try:
        with ThreadPoolExecutor(4) as pool:
            return [f for found in pool.map(lambda job: build(*job), plan) for f in found]
    finally:
        FIXED.unlink()


def short(symbol):
    return re.sub(r'17h[0-9a-f]{16}E?(\.llvm\.\d+)?$', '', symbol)


def refers(image, start, offset, what):
    """Whether the target operand has the referent the source has; None if only recorded."""
    kind, value = what
    address = image.operand(start, offset)
    if kind == 'bytes':
        return image.at(address, len(value) // 2).hex() == value
    if kind == 'table':
        raw = image.at(address, 4 * len(value))
        return [address + entry - start for entry, in struct.iter_unpack('<i', raw)] == value
    return None


def own(symbol):
    return CRATE in symbol


def evidence(symbol, size, fields):
    """Why a body that agrees everywhere is this function and not another of the same shape.

    'literals': its keys and names have two characters or more, or it has a jump table.
    'code': a library generic, which makes no claim about a type, with 128 bytes or more.
    Otherwise None: it needs an accepted caller.
    """
    letters = {w[1] for _, w in fields if w[0] == 'bytes' and re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', bytes.fromhex(w[1]))}
    if sum(len(text) // 2 for text in letters) >= 2 or any(w[0] == 'table' for _, w in fields):
        return 'literals'
    if not own(symbol) and size - 4 * len(fields) >= 128:
        return 'code'
    return None


def search(image, functions):
    by_size = collections.defaultdict(list)
    for start, end in image.ends.items():
        by_size[end - start].append(start)
    matches = collections.defaultdict(list)
    for name, body, fields in functions:
        plain = [f for f, _ in fields]
        if len(body) - 4 * len(plain) < 20 or any(f['kind'] not in (2, 4, 9) or f['addend'] != -4 for f in plain):
            continue
        masked = {f['offset'] + i for f in plain for i in range(4)}
        fixed = [i for i in range(len(body)) if i not in masked]
        head = fixed[:12]
        for start in by_size[len(body)]:
            target = image.body(start)
            if (len(target) == len(body) and all(target[i] == body[i] for i in head)
                    and all(target[i] == body[i] for i in fixed)
                    and all(refers(image, start, f['offset'], w) is not False for f, w in fields)):
                matches[start].append((name, body, fields))
    accepted = {}
    for start, found in matches.items():
        for basis in ('literals', 'code'):
            first = next((f for f in found if evidence(f[0], len(f[1]), f[2]) == basis), None)
            if first and start not in accepted:
                accepted[start] = first, basis
    # The rest needs an accepted caller whose source calls exactly this function there.
    queue = collections.deque(sorted(accepted))
    while queue:
        caller = queue.popleft()
        for field, what in accepted[caller][0][2]:
            if what[0] == 'symbol' and field['kind'] == PLT32:
                callee = image.operand(caller, field['offset'])
                for found in matches.get(callee, []):
                    if found[0] == what[1] and callee not in accepted:
                        accepted[callee] = found, caller
                        queue.append(callee)
    return accepted


def records(image, accepted, data):
    """Records of the accepted functions. New bodies go after `data`: other packets use the stored ones by offset."""
    result, offsets = [], {}
    for start, ((name, body, fields), basis) in sorted(accepted.items()):
        if body not in offsets:
            at = data.find(body)
            offsets[body] = len(data) if at < 0 else at
            data += body if at < 0 else b''
        linked = [[w[0], short(w[1]) if w[0] == 'symbol' else w[1]] for _, w in fields]
        result.append(dict(start=start, end=start + len(body), symbol=short(name), basis=basis,
                           source_offset=offsets[body], source_body_sha256=digest(body),
                           relocations=[f for f, _ in fields], refers=linked))
    return result, data


def measure(image, stored, data):
    """Recheck stored records from the bodies and the target; return the totals."""
    starts = {r['start']: r for r in stored}
    total = collections.Counter()
    for r in stored:
        start, size = r['start'], r['end'] - r['start']
        require(image.ends.get(start) == r['end'], f'{start:#x} is not a whole function')
        body, target = data[r['source_offset']:r['source_offset'] + size], image.body(start)
        require(digest(body) == r['source_body_sha256'], 'source body')
        require(compare(body, target, r['relocations'])['relocation_qualified'], f'{start:#x} differs')
        require(len(r['relocations']) == len(r['refers']), 'referents')
        for field, what in zip(r['relocations'], r['refers']):
            checked = refers(image, start, field['offset'], what)
            require(checked is not False, f'{start:#x} refers to something else')
            total['checked_operands' if checked else 'recorded_operands'] += 1
        if isinstance(r['basis'], str):
            require(evidence(r['symbol'], size, list(zip(r['relocations'], r['refers']))) == r['basis'],
                    f'{start:#x} lacks evidence')
        else:
            caller = starts[r['basis']]
            require(any(f['kind'] == PLT32 and image.operand(caller['start'], f['offset']) == start
                        and w == ['symbol', r['symbol']] for f, w in zip(caller['relocations'], caller['refers'])),
                    f'{start:#x} has no accepted caller')
        total['by_' + (r['basis'] if isinstance(r['basis'], str) else 'caller')] += 1
        total['functions'] += 1
        total['bytes'] += size
        total['raw_equal'] += sum(a == b for a, b in zip(body, target))
    return dict(total)


def action_called(image, stored):
    """Starts reached from first-party (own-crate) records through PLT32 calls whose source symbol is the callee.

    Audit 2026-12-17: a library generic is attributed to an Action payload only when such a call reaches it;
    otherwise window() registers it neutrally as a vendored serde/rmp-serde instance under foundation.
    """
    by_start = {r['start']: r for r in stored}
    reached, queue = set(), collections.deque(r['start'] for r in stored if own(r['symbol']))
    while queue:
        caller = by_start[queue.popleft()]
        for field, what in zip(caller['relocations'], caller['refers']):
            if field['kind'] == PLT32 and what[0] == 'symbol':
                callee = image.operand(caller['start'], field['offset'])
                if callee in by_start and by_start[callee]['symbol'] == what[1] and callee not in reached:
                    reached.add(callee)
                    queue.append(callee)
    return reached


def reused(stored):
    """Starts of records whose compiled body an earlier record (by address) already uses.

    search() maps one compiled function to every target FDE it matches. The first copy by address is the
    primary; window() labels the others as reuse of the same compiled body, as the audit of 2026-12-17 asked.
    """
    seen, out = set(), set()
    for r in sorted(stored, key=lambda r: r['start']):
        key = r['source_offset'], r['symbol']
        if key in seen:
            out.add(r['start'])
        seen.add(key)
    return out


# Serialized types defined outside the action modules. EthEventId is the Bridge2 event id (l1/src/bridge2.rs);
# the bridge closure counts its other serde code under bridge (RE-001-node115-function-owners, label and component disagree).
TYPE_OWNER = {'EthEventId': 'bridge'}


def own_component(symbol):
    """The first-party component for a serializer of this symbol's type."""
    name = re.findall(r'\.\.(\w+?)(?:\$GT\$|\$u20\$as)', symbol) if own(symbol) else []
    return TYPE_OWNER.get(name[-1], 'action-wire') if name else 'action-wire'


def window(index, record, image, called=frozenset(), reuse=frozenset(), other=frozenset(), differs=frozenset()):
    start, evidence = record['start'], f'{REL}/comparison.json'
    name = re.findall(r'\.\.(\w+?)(?:\$GT\$|\$u20\$as)', record['symbol']) if own(record['symbol']) else []
    attributed = bool(name) or own(record['symbol']) or start in called
    what = (f'Serialize for {name[-1]}' if name else
            f'Serializer generic instantiated for an Action payload ({record["symbol"]})' if attributed else
            f'serde/rmp-serde generic instance, caller not established ({record["symbol"]})')
    what += ' (same compiled body as a lower copy, but some callees differ: another serializer)' if start in other else ''
    what += f' ({DIFFERS})' if start in differs else ''
    extra = {} if own(record['symbol']) else {'dependency': 'vendored-crates'}
    return dict(id=f'node115-alt-action-serialize-{start:x}', label=what,
                component=own_component(record['symbol']) if attributed else 'foundation', **extra, target='node115',
                start=start, end=record['end'], target_body_sha256=digest(image.body(start)),
                source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=record['source_offset'],
                            body_sha256=record['source_body_sha256']),
                source_kind=('first-party clean-room rebuild' if own(record['symbol']) else 'published-crate rebuild')
                + (' (reused for an additional target copy of the same compiled body)' if start in reuse else ''),
                boundary_basis='Complete #115 .text FDE; ' + BASIS.get(record['basis'], 'called from a matched caller'),
                evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))


def reuse_withdrawn(stored):
    """Copies that call other functions than their canonical (rule h): never registered as reuse.

    research/work-items/RE-005-node115-reuse-callee-audit judged the first-party copies of the first record;
    its table stands. Records found since are compared here with the same comparison, library generics included.
    Returns the copies that are left out, and the new payload copies that are kept although callees differ: their
    own names and keys identify the type, only the serializer they write to is another one. Their label says so.
    """
    home = ROOT / 'research/work-items/RE-005-node115-reuse-callee-audit'
    document = json.loads((home / 'table.json').read_text(encoding="utf-8"))
    out = set(int(r['start'], 16) for r in document['rows'] if r['verdict'] in document['fail'])
    judged = {r['start'] for r in json.loads((home / 'snapshot/first-serializer-record.json').read_text(encoding="utf-8"))['records']}
    spec = importlib.util.spec_from_file_location('reuse_callee_audit', home / 'audit.py')
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    image, first, kept = audit.Image(NODE.read_bytes()), {}, set()
    for r in sorted(stored, key=lambda r: r['start']):
        key = r['source_offset'], r['symbol'], None if own(r['symbol']) else json.dumps(r['refers'])
        canonical = first.setdefault(key, r)
        if canonical is r or r['start'] in judged:
            continue
        if any(audit.site(image, r['start'], canonical['start'], f, w[1])['result'] in audit.FAIL
               for f, w in zip(r['relocations'], r['refers']) if w[0] == 'symbol' and f['kind'] == PLT32):
            (kept if own(r['symbol']) and r['basis'] == 'literals' else out).add(r['start'])
    return out, kept


def callee_identity():
    """Records whose #115 callee is identified as another function and no build gives one that calls it (rule h).

    CALLEES judges every call operand of this record against the functions the 13 builds (or another packet) identify
    at the #115 destination; its verify.py rechecks it. Returns the records left out and the first-party payload
    serializers that stay, labelled, because their own literals name them (as reuse_withdrawn() keeps such copies).
    """
    rows = json.loads(CALLEES.read_text(encoding="utf-8"))['rows']
    return ({int(r['start'], 16) for r in rows if r['verdict'] == 'withdrawn'},
            {int(r['start'], 16) for r in rows if r['verdict'] == 'kept-callee-differs'})


def register(image, stored):
    shard = json.loads(SHARD.read_text(encoding="utf-8"))
    shard['windows'] = [w for w in shard['windows'] if not w['source']['path'].startswith(REL + '/')]
    taken = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                   if w['target'] == 'node115' and not w['source']['path'].startswith(REL + '/'))
    import bisect
    withdrawn, other = reuse_withdrawn(stored)
    gone, differs = callee_identity()
    withdrawn |= gone
    added, called, again = [], action_called(image, stored), reused(stored)
    for index, record in enumerate(stored):
        if record['symbol'].startswith(VENDORED):
            continue
        if record['start'] in withdrawn:
            continue
        at = bisect.bisect_left(taken, (record['end'],))
        if not any(end > record['start'] for _, end in taken[max(0, at - 4):at]):
            added.append(window(index, record, image, called, again, other, differs))
    shard['windows'] += added
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    return len(added), sum(w['end'] - w['start'] for w in added)


def require_corrected(text, data):
    require(digest(text.encode()) == 'efed573b0fb7129884cfe07157bd27ebbb30188e46eaed99373c636ac7949878' and
            digest(data) == '7b2b153fcbc756a1bf71ca872f33c118173cc6d488160174304f2709303ef249', 'corrected evidence differs')


# The seven `separate-unit` SpotDeployAction copies. The correction (delta.json.gz) dropped them, because the 13 builds no
# longer gave them after df04e8870d; the 3-unit `separate-unit,inline-maps` build gives them again (2026-12-19, #3912).
RESTORED = (0x3b57270, 0x3b58cc0, 0x3b5a630, 0x53855a0, 0x5386ff0, 0x5388950, 0x538a2b0)


def restore_separate_unit(text, archive):
    """The corrected record plus the archived records of RESTORED, unchanged; the bodies are already in bodies.bin."""
    document = json.loads(text)
    require(not {r['start'] for r in document['records']} & set(RESTORED), 'restored copies already present')
    document['records'] = sorted(document['records'] + [r for r in json.loads(archive)['records'] if r['start'] in RESTORED],
                                 key=lambda r: r['start'])
    text = json.dumps(document, separators=(',', ':')) + '\n'
    require(digest(text.encode()) == 'b2a7787cfc99f6b7aade9019a3ce808f6f3c7b48c47350447a2310eb929f005c',
            'restored evidence differs')
    return text


# The 14 layouts on main 56d919e15c with `ValidatorProfile` written through `format!` callbacks, as #115's
# 0x57cb520 / 0x57cb780 do (2026-12-23, #3912). The restored record was the result of main 1994295e2c; these are the
# records the current source loses and gains against it (order-wire/rebuild-check.log, step 9).
CURRENT = ('19d6c9c0317f7943be320ad4a2f686b70edb999fe3c36de50afa3602e362ba50',
           '0512d8872985afa6bc2a93f1ef3b0c662212a000e284be6fba6465748a83958e')
SOURCE_CHANGES = dict(
    lost=(0x2631270, 0x291f850, 0x36ab460),
    gained=(0x220a740, 0x220b550, 0x2229af0, 0x2dd30f0, 0x36ab130, 0x3c213c0, 0x3c4baf0, 0x3c4bfa0, 0x41350c0,
            0x4181f60, 0x4196220, 0x46e1690, 0x52871c0, 0x52af510, 0x52e4550, 0x52ee360, 0x53d72b0))


def require_current(text, data, restored):
    """The build of the current source: its pinned digests and exactly SOURCE_CHANGES against the restored record."""
    old = {r['start'] for r in json.loads(restored)['records']}
    new = {r['start'] for r in json.loads(text)['records']}
    require(tuple(sorted(old - new)) == SOURCE_CHANGES['lost'] and tuple(sorted(new - old)) == SOURCE_CHANGES['gained'],
            'build changes other records than SOURCE_CHANGES')
    require((digest(text.encode()), digest(data)) == CURRENT, 'build differs from the current-source result')


def build_projection(archive, bodies, delta):
    """Replay the exact post-#11502 serializer correction without replacing the recorded witnesses."""
    require(digest(archive) == '250123f56244dd94c00a882bb4135c7c326d79540308b78932913c22567f2208' and
            digest(bodies) == '835593cf48c2a8498ffbd85660a1592aa1d29e88d677c557b1f3be810a4f48e3',
            'historical evidence differs')
    require(digest(delta) == '339ca6f0b94a98fecbe9153a669f718308c01657cd27cd7c2ec8217df05c37b5', 'order wire evidence differs')
    document = json.loads(archive)
    edits = json.loads(gzip.decompress(delta))
    by_start = {r['start']: r for r in document['records']}
    for address, fields in edits['records'].items():
        start = int(address, 16)
        if fields is None:
            del by_start[start]
        else:
            by_start.setdefault(start, {}).update(fields)
    document['records'] = [by_start[a] for a in sorted(by_start)]
    text = json.dumps(document, separators=(',', ':')) + '\n'
    data = bodies + bytes.fromhex(edits['append'])
    require_corrected(text, data)
    return text, data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image(NODE.read_bytes())
    document, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.build:
        functions = build_all(args.build)
        found, data = records(image, search(image, functions), bodies.read_bytes())
        text = json.dumps(dict(target_sha256=SHA, records=found), separators=(',', ':')) + '\n'
        if args.write:
            document.write_text(text, encoding="utf-8")
            bodies.write_bytes(data)
        else:
            delta = (HERE / 'order-wire/delta.json.gz').read_bytes()
            projected, appended = build_projection(document.read_bytes(), bodies.read_bytes(), delta)
            restored = restore_separate_unit(projected, document.read_bytes())
            require_current(text, data, restored)
            print('current source', json.dumps(measure(image, found, data)))
    stored = json.loads(document.read_text(encoding="utf-8"))['records']
    print(json.dumps(measure(image, stored, bodies.read_bytes())))
    if args.write:
        print('registered functions, bytes:', *register(image, stored))


if __name__ == '__main__':
    main()
