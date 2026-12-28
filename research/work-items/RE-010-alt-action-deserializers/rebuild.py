"""Match the compiled `Action` decoders with #115 and check what each one refers to.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles the harness and searches all target functions again.
--write stores the result and registers the windows nobody else has registered.
"""
import argparse
import bisect
import collections
from concurrent.futures import ThreadPoolExecutor
import functools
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
# Other packets also register windows that use bodies.bin, so the id tells which are this packet's.
PREFIX = 'node115-alt-action-deserialize-'
ABS64, PC32, PLT32, GOTPCREL = 1, 2, 4, 9
TRIPLE = 'x86_64-unknown-linux-gnu'
# Cargo hashes the absolute path of path dependencies into crate names, and rustc's merging of codegen
# units depends on those names. Every checkout therefore builds through this one path.
FIXED = Path('/tmp/node115-re010-action-deserializers')
# The node holds these decoders in several crates with different codegen-unit merges.
UNITS = (24, 16, 5, 4, 3)
BASIS = {'literals': 'its string literals, type names and jump tables agree',
         'code': 'library generic, identified by code alone'}
NAMED = re.compile(rb'(?:tuple |unit )?(?:struct|enum|variant|tuple)(?: variant)? ([A-Z]\w*)')


class Image:
    def __init__(self, data):
        require(digest(data) == SHA, 'wrong target')
        self.data = data
        table = sections(data)
        self.sections = [s for s in table if s['address'] and s['type'] != 8]
        self.ends = {r['start']: r['end'] for r in eh_frame_records(data)[1]}
        rela = next(s for s in table if s['name'] == '.rela.dyn')
        rows = struct.iter_unpack('<QQq', data[rela['offset']:rela['offset'] + rela['size']])
        self.pointers = {at: addend for at, info, addend in rows if info & 0xffffffff == 8}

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


def read_object(path):
    """Functions of one ELF object and a resolver for its exported constants."""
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
            relocations[s['name'][5:]] = sorted(struct.iter_unpack('<QQq', part(s)))

    def text(index, addend, length):
        """Bytes of a string constant that a pointer refers to."""
        _, _, shndx, value, _ = symbols[index]
        raw = part(table[shndx])[value + addend:value + addend + length] if 0 < shndx < len(table) else b''
        return raw if len(raw) == length else None

    def referent(index, addend):
        """What an operand refers to, from the addressed byte on.

        ('bytes', hex) | ('table', function offsets) | ('strings', [hex]) | ('data', None) | ('symbol', name)
        """
        name, kind, shndx, value, size = symbols[index]
        if not 0 < shndx < len(table) or kind == 2:
            return 'symbol', name
        section = table[shndx]
        if section['name'].startswith('.text.'):
            return 'symbol', name or section['name'][len('.text.'):]
        start = value + addend + 4
        pool = re.search(r'\.cst(\d+)$', section['name'])
        if pool:
            end = (value // int(pool[1]) + 1) * int(pool[1]) if size == 0 and value else (start // int(pool[1]) + 1) * int(pool[1])
        else:
            end = value + size if size else section['size']
        # An operand before the constant (an instruction with a trailing immediate) says nothing about its bytes.
        if not 0 <= start < end:
            return 'data', None
        inner = [r for r in relocations.get(section['name'], []) if start <= r[0] < end]
        raw = part(section)
        if not inner:
            return 'bytes', raw[start:end].hex()
        if all(info & 0xffffffff == PC32 for _, info, _ in inner) and len(inner) * 4 == end - start:
            return 'table', [a + symbols[info >> 32][3] - (at - start) for at, info, a in inner]
        if (end - start == 16 * len(inner) and all(info & 0xffffffff == ABS64 for _, info, _ in inner)
                and [at for at, _, _ in inner] == list(range(start, end, 16))):
            found = [text(info >> 32, a, int.from_bytes(raw[at + 8:at + 16], 'little')) for at, info, a in inner]
            if None not in found:
                return 'strings', [t.hex() for t in found]
        return 'data', None

    functions, shared = [], {}
    for index, (name, kind, shndx, value, size) in enumerate(symbols):
        if not name or not 0 < shndx < len(table):
            continue
        if kind == 1:
            shared[name] = lambda addend, index=index: referent(index, addend)
        if kind == 2:
            section, fields = table[shndx], []
            for at, info, addend in relocations.get(section['name'], []):
                if value <= at < value + size:
                    what = referent(info >> 32, addend)
                    if what[0] == 'table':
                        what = 'table', [entry - value for entry in what[1]]
                    fields.append((dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend), what))
            functions.append((name, part(section)[value:value + size], fields))
    return functions, shared


def build(target, units):
    # Objects left by another source version would be searched too and count as matches.
    require(not target.exists() or not any(target.iterdir()), f'{target} must be a new or empty directory')
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target.resolve()),
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                    '--manifest-path', str(FIXED / REL / 'harness/Cargo.toml')], check=True, env=environment)
    return read_objects(target / TRIPLE / 'release/deps')


def read_objects(directory):
    functions, shared = {}, {}
    for path in sorted(directory.glob('*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            found, data = read_object(path)
            shared.update(data)
            for name, body, fields in found:
                if re.search('serde|' + CRATE, name):
                    functions.setdefault((name, body), (name, body, fields))
    ordered = sorted(functions.values(), key=lambda f: (short(f[0]), f[1], f[0]))
    return [(name, body, [(f, shared[w[1]](f['addend']) if w[0] == 'symbol' and f['kind'] == PC32 and w[1] in shared else w)
                          for f, w in fields]) for name, body, fields in ordered]


def build_all(directory):
    FIXED.symlink_to(ROOT)  # fails if another build is using it
    try:
        with ThreadPoolExecutor(4) as pool:  # results keep the order of UNITS
            return [f for found in pool.map(lambda n: build(directory / f'units-{n}', n), UNITS) for f in found]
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
    if kind == 'strings':
        return all(image.at(address + 16 * k + 8, 8) == struct.pack('<Q', len(text) // 2)
                   and image.at(image.pointers.get(address + 16 * k, 0), len(text) // 2).hex() == text
                   for k, text in enumerate(value))
    return None


def own(symbol):
    return CRATE in symbol


def l1map(symbol):
    """The codec of the base L1Map type itself, which foundation owns; drop glue that only mentions L1Map is not."""
    return own(symbol) and 'types..L1Map$LT$' in symbol and 'drop_in_place' not in symbol


def type_names(fields):
    """Rust type names that the checked expectation strings of a body spell out."""
    texts = [bytes.fromhex(t) for _, w in fields if w[0] in ('bytes', 'strings') for t in ([w[1]] if w[0] == 'bytes' else w[1])]
    return sorted({m[1].decode() for t in texts for m in [NAMED.match(t)] if m})


def evidence(symbol, size, fields):
    """Why a body that agrees everywhere is this function and not another of the same shape.

    'literals': its keys and names have two characters or more, or it has a jump table.
    'code': a library generic, which makes no claim about a type, with 128 bytes or more.
    Otherwise None: it needs an accepted caller.
    """
    texts = {t for _, w in fields if w[0] in ('bytes', 'strings') for t in ([w[1]] if w[0] == 'bytes' else w[1])}
    letters = {t for t in texts if re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', bytes.fromhex(t))}
    if sum(len(t) // 2 for t in letters) >= 2 or type_names(fields) or any(w[0] == 'table' for _, w in fields):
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
        if len(body) - 4 * len(plain) < 20 or any(f['kind'] not in (PC32, PLT32, GOTPCREL) for f in plain):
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
    # The rest needs an accepted caller whose source calls exactly this function there. A library generic
    # that names no type and has no such caller itself cannot say which type a decoder of this crate reads.
    tied = {s for s, ((name, _, fields), _) in accepted.items() if own(name) or type_names(fields)}
    for roots in (sorted(tied), sorted(set(accepted) - tied)):
        queue = collections.deque(roots)
        while queue:
            caller = queue.popleft()
            for field, what in accepted[caller][0][2]:
                if what[0] == 'symbol' and field['kind'] == PLT32:
                    callee = image.operand(caller, field['offset'])
                    for found in matches.get(callee, []):
                        if found[0] != what[1] or own(found[0]) and caller not in tied:
                            continue
                        if callee not in accepted:
                            accepted[callee] = found, caller
                        elif callee in tied or caller not in tied or accepted[callee][0][0] != found[0]:
                            continue
                        if caller in tied:
                            tied.add(callee)
                        queue.append(callee)
    # Library helpers known only by their caller are small and shared by every decoder. They stay out
    # unless another accepted function is identified through them.
    kept = {}
    for start, ((name, _, fields), basis) in accepted.items():
        if isinstance(basis, str) or own(name) or type_names(fields):
            while not isinstance(start, str) and start not in kept:
                kept[start] = accepted[start]
                start = kept[start][1]
    return kept


SOURCE = 'symbol', 'source_offset', 'source_body_sha256', 'relocations', 'refers'


def records(image, accepted, data):
    """Records of the accepted functions. New bodies go after `data`: other packets may use the stored ones by offset."""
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


def pack(records):
    """The stored document: each compiled function once, and the target functions that use it."""
    sources, index, short_records = [], {}, []
    for r in records:
        source = {k: r[k] for k in SOURCE}
        key = json.dumps(source)
        if key not in index:
            index[key] = len(sources)
            sources.append(source)
        short_records.append(dict(start=r['start'], end=r['end'], basis=r['basis'], source=index[key]))
    return dict(target_sha256=SHA, sources=sources, records=short_records)


def unpack(document):
    return [dict(document['sources'][r['source']], **r) for r in document['records']]


def measure(image, stored, data):
    """Recheck stored records from the bodies and the target; return the totals."""
    starts, called = {r['start']: r for r in stored}, reached(image, stored)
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
            require(not own(r['symbol']) or start in called, f'{start:#x} is named by an untied caller')
            require(any(f['kind'] == PLT32 and image.operand(caller['start'], f['offset']) == start
                        and w == ['symbol', r['symbol']] for f, w in zip(caller['relocations'], caller['refers'])),
                    f'{start:#x} has no accepted caller')
        total['by_' + (r['basis'] if isinstance(r['basis'], str) else 'caller')] += 1
        total['functions'] += 1
        total['bytes'] += size
        total['raw_equal'] += sum(a == b for a, b in zip(body, target))
    return dict(total)


def reached(image, stored):
    """Starts that a first-party record, or a library record naming a type, reaches through matched calls."""
    by_start = {r['start']: r for r in stored}
    found, queue = set(), collections.deque(r['start'] for r in stored if own(r['symbol']) or types(r))
    while queue:
        caller = by_start[queue.popleft()]
        for field, what in zip(caller['relocations'], caller['refers']):
            if field['kind'] == PLT32 and what[0] == 'symbol':
                callee = image.operand(caller['start'], field['offset'])
                if callee in by_start and by_start[callee]['symbol'] == what[1] and callee not in found:
                    found.add(callee)
                    queue.append(callee)
    return found


def types(record):
    return type_names(list(zip(record['relocations'], record['refers'])))


def canonicals(stored):
    """Start of each record -> the lowest record backed by the same compiled function."""
    first, out = {}, {}
    for r in sorted(stored, key=lambda r: r['start']):
        # Two instances of a library generic share their symbol here, so their referents must agree as well.
        key = r['source_offset'], r['symbol'], None if own(r['symbol']) else json.dumps(r['refers'])
        out[r['start']] = first.setdefault(key, r)
    return out


def reused(stored):
    """Starts of records whose compiled body a lower record with the same symbol already uses."""
    seen, out = set(), set()
    for r in sorted(stored, key=lambda r: r['start']):
        key = r['source_offset'], r['symbol']
        if key in seen:
            out.add(r['start'])
        seen.add(key)
    return out


def other_callees(stored):
    """Reused copies that call other functions than the first copy does (rule h). They are never registered.

    The comparison of two callees is that of RE-005-node115-reuse-callee-audit, which checks first-party records.
    Here it covers library records too, and follows calls through the GOT.
    """
    path = ROOT / 'research/work-items/RE-005-node115-reuse-callee-audit/audit.py'
    spec = importlib.util.spec_from_file_location('reuse_callee_audit', path)
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    image, slots = audit.Image(NODE.read_bytes()), Image(NODE.read_bytes()).pointers
    image.masked = functools.lru_cache(None)(image.masked)
    direct = image.operand
    image.operand = lambda start, offset: slots.get(direct(start, offset), direct(start, offset))
    out, first = set(), canonicals(stored)
    for r in stored:
        for field, what in zip(r['relocations'], r['refers']):
            if what[0] == 'symbol' and first[r['start']] is not r and r['start'] not in out:
                if audit.site(image, r['start'], first[r['start']]['start'], field, what[1])['result'] in audit.FAIL:
                    out.add(r['start'])
    return out


def window(record, image, called=frozenset(), reuse=frozenset()):
    start, evidence = record['start'], f'{REL}/comparison.json'
    mine, named = own(record['symbol']), types(record)
    parent = re.findall(r'\.\.(\w+?)(?:\$GT\$|\$u20\$as)', record['symbol']) if mine else []
    attributed = mine or bool(named) or start in called
    what = (f'base L1Map<K, V> Deserialize rows visitor ({start:#x}; compiled in the action-wire harness)' if l1map(record['symbol']) else
            f'drop glue of a first-party type ({record["symbol"]})' if parent and 'drop_in_place' in record['symbol'] else
            f'Deserialize for {parent[0]}' if parent else
            f'Decoder of {", ".join(named[:4])} ({record["symbol"]})' if named else
            f'Decoder generic reached from an Action payload ({record["symbol"]})' if attributed else
            f'serde/rmp-serde/serde_json generic instance, caller not established ({record["symbol"]})')
    extra = {} if mine else {'dependency': 'vendored-crates'}
    return dict(id=f'{PREFIX}{start:x}', label=what,
                component='action-wire' if attributed and not l1map(record['symbol']) else 'foundation', **extra, target='node115',
                start=start, end=record['end'], target_body_sha256=digest(image.body(start)),
                source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=record['source_offset'],
                            body_sha256=record['source_body_sha256']),
                source_kind=('first-party clean-room rebuild' if mine else 'published-crate rebuild')
                + (' (reused for an additional target copy of the same compiled body)' if start in reuse else ''),
                boundary_basis='Complete #115 .text FDE; ' + BASIS.get(record['basis'], 'called from a matched caller'),
                evidence=evidence, relocations=dict(path=evidence, pointer=['sources', record['source'], 'relocations']))


# Owners reviewed elsewhere (RE-001-node115-chain-decoder-owners, issue 11362): variant literals of these copies
# name another type and component than the compiled projection does. register() keeps them.
REVIEWED_OWNERS = {
    0x2416260: ('exchange', 'Deserialize for UserAbstraction'),
    0x268fe60: ('constants', 'Deserialize for Chain'),
    0x21d2400: ('orderbook', 'Deserialize for Oid'),
    0x3b2ce60: ('orderbook', 'Deserialize for Oid'),
    0x579e240: ('orderbook', 'Deserialize for Oid'),
    0x2690710: ('exchange', 'Deserialize for BoleOperation'),
    0x3c2a060: ('exchange', 'Deserialize for UserAbstraction'),
    # RE-015-node115-chain-awsname-decoders
    0x2674e40: ('constants', 'global_constants <Chain as Deserialize>::deserialize, serde_json StrRead (0x2674e40)'),
    0x467fc30: ('constants', 'global_constants <Chain as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x467fc30)'),
    0x467fec0: ('constants', 'global_constants <Chain as Deserialize>::deserialize::__Visitor::visit_enum, serde borrowed Content (0x467fec0)'),
    0x57c23c0: ('constants', 'global_constants <Chain as Deserialize>::deserialize, serde_json StrRead (0x57c23c0)'),
    0x57c2930: ('constants', 'global_constants <Chain as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x57c2930)'),
    # RE-001-node115-unit-enum-type-ties
    0x23c1930: ('staking', 'staking <ProposalCategory as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x23c1930)'),
    0x241c5b0: ('staking', 'staking <ProposalCategory as Deserialize>::deserialize, serde_json StrRead (0x241c5b0)'),
    0x269baf0: ('exchange', 'exchange <BoleOperation as Deserialize>::deserialize, serde_json StrRead (0x269baf0)'),
    0x3bd70a0: ('staking', 'staking <ProposalCategory as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x3bd70a0)'),
    0x3c31740: ('staking', 'staking <ProposalCategory as Deserialize>::deserialize, serde_json StrRead (0x3c31740)'),
    0x3d43700: ('exchange', 'exchange <BoleOperation as Deserialize>::deserialize::__Visitor::visit_enum, serde borrowed Content (0x3d43700)'),
    0x3d43ae0: ('exchange', 'exchange <BoleOperation as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x3d43ae0)'),
    0x4d69e90: ('staking', 'staking <ProposalCategory as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x4d69e90)'),
    0x57c2e00: ('exchange', 'exchange <BoleOperation as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x57c2e00)'),
}


def replaced_copies():
    path = HERE / 'replaced-copies.json'
    rows = json.loads(path.read_text(encoding="utf-8"))['windows'] if path.exists() else []
    return {w['start']: w for w in rows}


def register(image, stored):
    shard = json.loads(SHARD.read_text(encoding="utf-8"))
    shard['windows'] = [w for w in shard['windows'] if not w['id'].startswith(PREFIX)]
    taken = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                   if w['target'] == 'node115' and not w['id'].startswith(PREFIX))
    added, called, again, other = [], reached(image, stored), reused(stored), other_callees(stored)
    prior = replaced_copies()
    for record in stored:
        if record['start'] in other:
            continue
        at = bisect.bisect_left(taken, (record['end'],))
        if not any(end > record['start'] for _, end in taken[max(0, at - 4):at]):
            added.append(window(record, image, called, again))
            if record['start'] in REVIEWED_OWNERS:
                added[-1]['component'], added[-1]['label'] = REVIEWED_OWNERS[record['start']]
            if record['start'] in prior:
                added[-1]['prior_candidate'] = prior[record['start']]
    shard['windows'] += added
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    return len(added), sum(w['end'] - w['start'] for w in added)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image(NODE.read_bytes())
    document, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.build:
        found, data = records(image, search(image, build_all(args.build)), bodies.read_bytes() if bodies.exists() else b'')
        text = json.dumps(pack(found), separators=(',', ':')) + '\n'
        if args.write:
            document.write_text(text, encoding="utf-8")
            bodies.write_bytes(data)
        else:
            require(document.read_text(encoding="utf-8") == text and bodies.read_bytes() == data, 'build differs from stored result')
    stored = unpack(json.loads(document.read_text(encoding="utf-8")))
    print(json.dumps(measure(image, stored, bodies.read_bytes())))
    if args.write:
        print('registered functions, bytes:', *register(image, stored))


if __name__ == '__main__':
    main()
