"""Static comparison of map Debug monomorphizations. Run from repository root."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import byte_progress as bp
from fde_extents import eh_frame_records
from vaults_registry_i3925 import upsert_windows

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Start, xref, representative K and V, B-tree next, K and V vtables (ELF VAs).
CASES = [
    (0x2d48240, 0x241f175, 'Account', 'StateA', 0x23872a0, 0x64330c0, 0x6433200),
    (0x2d488f0, 0x64331b8, 'Validator', 'Round', 0x23863d0, 0x6433160, 0x6433180),
    (0x2d48f30, 0x25ffea7, 'Ip', 'Status', 0x23898c0, 0x6433240, 0x64332e0),
    (0x2d49da0, 0x241e5d5, 'Account', 'StateB', 0x23872a0, 0x64330c0, 0x6433220),
    (0x2e35db0, 0x241e5a0, 'Id', 'OrderA', 0x2388170, 0x6433100, 0x6433380),
    (0x2e35fc0, 0x2a8d5ef, 'Client', 'OrderId', 0x2388170, 0x64331c0, 0x64331e0),
    (0x2e361d0, 0x2e12caa, 'Validator', 'M<Validator, Round>', 0x2385b20, 0x6433160, 0x64331a0),
    (0x2e363e0, 0x241f140, 'Id', 'OrderB', 0x2388170, 0x6433100, 0x6433120),
    (0x2e365f0, 0x2b4764c, 'OrderId', 'Client', 0x2388170, 0x64331e0, 0x64331c0),
    (0x2e36960, 0x642fd70, 'Priority', 'Id', 0x2390e10, 0x6433140, 0x6433100),
    (0x2e36b70, 0x2a8d480, 'OrderId', 'OrderKey', 0x2388170, 0x64331e0, 0x64333c0),
    (0x2e36d80, 0x2a8d683, 'User', 'Tracker', 0x2388170, 0x6433260, 0x6433280),
    (0x2d48000, 0x642d8f0, 'LevelKey', 'LevelA', 0x2389af0, 0x64332a0, 0x6433300),
    (0x2d494a0, 0x642d8d0, 'LevelKey', 'LevelB', 0x2389af0, 0x64332a0, 0x64332c0),
    (0x2d496c0, 0x642fe30, 'Oid', 'OrderRowA', 0x2389d20, 0x6433320, 0x6433340),
    (0x2d49b80, 0x642fe50, 'Oid', 'OrderRowB', 0x2389d20, 0x6433320, 0x6433360),
]
FLAGS = ['-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin', '-Ccodegen-units=16',
         '-Csymbol-mangling-version=v0', '-Csave-temps', '-Cllvm-args=-import-instr-limit=40']


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 • hybrid map debug formatting in the unowned residual', '', 'Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference c7571fdad1. Snapshot-3 residual, empty neighbour column.', 'Foundation allocation for the eight direct Debug bodies. The four &M', 'instances carry rust-core dependency tags because their outer symbol is', 'the blanket reference implementation. All 12 comparisons are partial.', '', '## Evidence', '', 'Half-open ELF VAs. Xrefs are RIP-relative address loads, direct calls or', 'R_X86_64_RELATIVE slots (0x64331b8 and 0x642fd70). The methods are the', 'target relocations at +24 of each paired table. See comparison.json for', 'instruction bytes, symbols, FDE records, tables and every displacement.', '', '| Start | End | Example xref | Probe type | Key method | Value method |', '| --- | --- | --- | --- | --- | --- |', '| 0x2d48240 | 0x2d48447 | 0x241f175 | `&M<Account, StateA>` | 0x24a64c0 | 0x241f4f0 |', '| 0x2d488f0 | 0x2d48af7 | 0x64331b8 | `&M<Validator, Round>` | 0x292c660 | 0x2d487c0 |', '| 0x2d48f30 | 0x2d49137 | 0x25ffea7 | `&M<Ip, Status>` | 0x26a0fe0 | 0x2c7c740 |', '| 0x2d49da0 | 0x2d49fa7 | 0x241e5d5 | `&M<Account, StateB>` | 0x24a64c0 | 0x241f5f0 |', '| 0x2e35db0 | 0x2e35fb7 | 0x241e5a0 | `M<Id, OrderA>` | 0x241ec10 | 0x25eae10 |', '| 0x2e35fc0 | 0x2e361c7 | 0x2a8d5ef | `M<Client, OrderId>` | 0x26a0640 | 0x241e670 |', '| 0x2e361d0 | 0x2e363d7 | 0x2e12caa | `M<Validator, M<Validator, Round>>` | 0x292c660 | 0x2d488f0 |', '| 0x2e363e0 | 0x2e365e7 | 0x241f140 | `M<Id, OrderB>` | 0x241ec10 | 0x25eb0d0 |', '| 0x2e365f0 | 0x2e367f7 | 0x2b4764c | `M<OrderId, Client>` | 0x241e670 | 0x26a0640 |', '| 0x2e36960 | 0x2e36b67 | 0x642fd70 | `M<Priority, Id>` | 0x241ff40 | 0x241ec10 |', '| 0x2e36b70 | 0x2e36d77 | 0x2a8d480 | `M<OrderId, OrderKey>` | 0x241e670 | 0x241f9e0 |', '| 0x2e36d80 | 0x2e36f87 | 0x2a8d683 | `M<User, Tracker>` | 0x24a77e0 | 0x27725c0 |', '', 'The four &M functions first load the map pointer from the argument. The', 'other eight take it directly. All open a map with a single brace, test', 'the capacity niche and walk either two wrapped spans or a B-tree iterator.', 'On passing the first span end they move the second span into place. Each', 'pair goes to the registered DebugMap::entry via 0x64e1ec0 → 0x167e3c0.', 'The finish path checks the error and partial-entry flags, writes the', 'closing brace or calls panic_fmt via 0x64df6b8 → 0x1680e80. The tagged', 'length 0x5d corresponds to 46 literal bytes at 0x46e84f. The Location', 'at 0x6407830 resolves to core/src/fmt/builders.rs line 1201 column 13.', '', '## Inference', '', 'This matches the storage and iteration model of src/node115-base/src/l1_map.rs.', 'mapfmt.rs independently implements a map formatter over that representation.', 'The formatter emits entries for both representations and hides the storage', 'variant. This finding concerns the selected instances only. Names are', 'layout stand-ins informed by registered Debug methods and the crossed-book', 'callers in RE-006-i3915-crossed-book-format. For example 0x241e5a0 and', '0x241e5d5 reference OrderA and StateB maps from one caller. The nested', 'Validator map uses the reference formatter at 0x2d488f0 as its value', 'method. Exact user types and the semantics of the field methods are open.', '', '## Reproduce', '', 'Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),', 'pyelftools 0.33, GNU c++filt 2.42. Static only. The ThinLTO probe is linked', 'for data inspection and never run. No captured program runs.', '', '```sh', 'P=research/work-items/RE-001-node115-residual-map-debug', 'python3 "$P/check.py"', '# To regenerate', 'python3 "$P/check.py" --register', 'git add "$P/README.md"', 'make catalogue', 'make verify catalogue-check', '```', '', '## Implementation and comparison', '', 'check.py records the rustc invocation. It compiles twice under work/ and', 'requires identical selected bytes, symbols, relocation descriptions and', 'referenced literal/Location values. The import limit 40 and inline hints', 'are probe choices. A preliminary single-pair build at the default ThinLTO', 'limit inlined more of DebugMap and gave 1,151 bytes instead of 519.', 'The retained object bytes in bodies.bin are unlinked. Only the nine ELF', 'relocations per function (six PC32, two GOTPCREL and one PLT32, each', 'four bytes with addend -4) are masked. Every target destination is checked.', 'The PC32 checks include the brace literals, panic message, Location and', 'two 32-byte vtables with no drop, size/alignment 8 and a Debug method.', 'Distinct K and V types must preserve the one-to-one table assignment', 'across the packet. Method targets are checked as actual FDE starts.', 'The tree calls resolve to registered Iter::next starts. The checker rejects', 'a shortened target, one-bit opcode corruption and separate mutations of', 'all nine displacements per function.', '', '## Results and limitations', '', '12 distinct STT_FUNC instances, 12 complete FDEs, 6,228 bytes. All 5,796', 'non-relocation bytes agree. All 432 relocation bytes differ. No raw-equal', 'function. Equal instruction sequences with different field tables use', 'different compiled symbols and distinct offsets in bodies.bin. No method', 'or data bytes are counted separately. Table shape and method assignment', 'do not prove equivalence of the stand-in Debug method bodies. The', 'write_str dispatch, transitive helpers, CFI and final link remain open.', 'No gate change. Next check the larger-stride 535-byte reference formatters', 'against their book-specific layouts and methods.', '', '## Four order-book map reference formatters', '', 'Reference checkout 52e95ee4ad. The same #115 digest, command sequence,', 'compiler flags and controls above apply. These four no-file rows of', 'RE-006-i3915-orderbook-ownership-inventory occur as open method slots in', 'RE-006-i3915-orderbook-data-inventory/slots.tsv. Each incoming R_X86_64_RELATIVE', 'at the fourth word follows an unrelocated (0, 8, 8) header. Each body', 'loads the map through a reference. Compiling the Debug implementation', 'for &M produces the four matching core blanket-impl symbols. These are', 'rust-core dependencies under the foundation allocation. The two field', 'methods per row, not the caller allocation, connect them to the book.', '', '| VA range | Incoming slot | Row stride | Key method | Value method | Iter::next |', '| --- | --- | ---: | --- | --- | --- |', '| 0x2d48000–0x2d48217 | 0x642d8f0 | 136 | 0x241e7a0 | 0x241f210 | 0x2389af0 |', '| 0x2d494a0–0x2d496b7 | 0x642d8d0 | 136 | 0x241e7a0 | 0x241fb10 | 0x2389af0 |', '| 0x2d496c0–0x2d498d7 | 0x642fe30 | 224 | 0x241ed40 | 0x241f7d0 | 0x2389d20 |', '| 0x2d49b80–0x2d49d97 | 0x642fe50 | 224 | 0x241ed40 | 0x241fd30 | 0x2389d20 |', '', 'In the ring path each value begins eight bytes after its key. The', 'registered LevelKey and Oid methods and the strides suggest an eight-byte', 'key and 128- or 216-byte value. LevelA/B and OrderRowA/B are independent', 'layout representatives. Market identities and exact types remain open.', 'The two Oid value targets have unmatched candidates in the registry.', 'The pairs share instruction bytes in the unlinked object. They have', 'different symbols and value method relocations. A swapped value table', 'must fail even with identical unlinked text.', '', 'The four additional bodies contribute 1,997/2,140 raw-equal bytes and', '1,996/1,996 outside the 36 relocation fields. The expanded build changes', 'some anonymous object symbol labels. All twelve earlier body hashes', 'remain the same. The packet now measures 16/16 relocation-qualified FDEs', '(7,793/8,368 raw bytes equal, 7,792/7,792 outside relocations, zero whole', 'raw matches). No gate change. Next resolve the 216-byte value methods', 'at 0x241f7d0 and 0x241fd30 before claiming the full formatting path.', '', '### Iterator comparison', '', 'The formatter build emits shorter Iter::next bodies (488 and 505 bytes', 'against 548 and 537). As a separate control the checker compiles the', 'same source with two codegen units and the default ThinLTO import limit.', 'One representative symbol per layout survives in this build, LevelA', 'and OrderRowA respectively. Both match the complete helper extents', 'outside four relocation fields each. The two PC32 destinations are', "0x642fbc0 and 0x642e318. Their Location records match the compiler's", '95-byte alloc path ending in collections/btree/navigate.rs, line 534', 'column 47 and line 161 column 36. Reversing the two fails. Both GOT', 'references resolve to the unwrap_failed slot at 0x64df830. These helpers', 'are already registered under rust-alloc. No helper credit here, and no', 'claim that a single build reproduces the full chain.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def sha(b):
    return hashlib.sha256(b).hexdigest()


def demangle(name):
    return subprocess.check_output(['c++filt', '-s', 'rust', '-i', name], text=True).strip().replace('mapfmt::', '')


def relatives(elf):
    return {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_info_type'] == 8}


def read(elf, address, size):
    offset, = elf.address_offsets(address, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def location(elf, rel, va, expected_size=80):
    _, length, line, column = struct.unpack('<QQII', read(elf, va, 24))
    assert length == expected_size
    return [read(elf, rel[va], length).decode(), line, column]


def build(out):
    subprocess.run(['rustc', '+1.95.0', *FLAGS, '--out-dir', out, P/'mapfmt.rs'], check=True)
    linked = ELFFile(io.BytesIO((out/'mapfmt').read_bytes()))
    rel = relatives(linked)
    found = {}
    for path in out.glob('mapfmt.mapfmt*.rcgu.o'):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or sym['st_size'] not in (519, 535):
                continue
            name = demangle(sym.name)
            if not name.startswith(('<M<', '<&M<')):
                continue
            sec = obj.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sec.data_size == sym['st_size']
            refs = []
            for r in obj.get_section_by_name('.rela' + sec.name).iter_relocations():
                dest = syms.get_symbol(r['r_info_sym'])
                kind = r['r_info_type']
                assert r['r_addend'] == -4
                label = dest.name or obj.get_section(dest['st_shndx']).name
                entry = dict(offset=r['r_offset'], type=kind, addend=-4, symbol=label)
                if label.startswith('.data.rel.ro.'):
                    assert kind == 2
                    vt = obj.get_section(dest['st_shndx'])
                    assert struct.unpack('<QQQQ', vt.data()) == (0, 8, 8, 0)
                    method, = obj.get_section_by_name('.rela' + label).iter_relocations()
                    assert (method['r_offset'], method['r_info_type'], method['r_addend']) == (24, 1, 0)
                    m = syms.get_symbol(method['r_info_sym'])
                    label = m.name or obj.get_section(m['st_shndx']).name.removeprefix('.text.')
                    entry['method'] = demangle(label)
                elif label.startswith('anon.'):
                    assert kind == 2
                    ref, = linked.get_section_by_name('.symtab').get_symbol_by_name(label)
                    addr, n = ref['st_value'], ref['st_size']
                    if n == 24:
                        entry['location'] = location(linked, rel, addr)
                    else:
                        entry['literal'] = read(linked, addr, n).decode()
                else:
                    entry['demangled'] = demangle(label)
                refs.append(entry)
            assert name not in found
            found[name] = (sym.name, sec.data(), refs)
    assert len(found) == len(CASES)
    return found


def matches(start, source, target, refs, expected):
    return (len(source) == len(target) and bp.compare(source, target, refs)['relocation_qualified']
            and [start+r['offset']+4+struct.unpack_from('<i', target, r['offset'])[0]
                 for r in refs] == expected)


def iterator_probes(out):
    # The 16-CGU formatter build emits shorter variants of both iterators.
    aux = out/'iter'
    aux.mkdir()
    subprocess.run(['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Clto=thin', '-Ccodegen-units=2', '-Csymbol-mangling-version=v0',
                    '--emit=obj', '--out-dir', aux, P/'mapfmt.rs'], check=True)
    found = {}
    for path in aux.glob('mapfmt.mapfmt*.rcgu.o'):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or sym['st_size'] not in (548, 537):
                continue
            name = demangle(sym.name)
            if 'btree::map::Iter<' not in name or not name.endswith('>::next'):
                continue
            sec = obj.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
            refs = []
            for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
                dest = syms.get_symbol(r['r_info_sym'])
                assert r['r_addend'] == -4
                entry = dict(offset=r['r_offset'], type=r['r_info_type'], addend=-4)
                if r['r_info_type'] == 9:
                    assert dest.name == '_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed'
                    entry['symbol'] = dest.name
                else:
                    assert r['r_info_type'] == 2
                    loc = obj.get_section(dest['st_shndx'])
                    ptr, n, line, col = struct.unpack('<QQII', loc.data())
                    assert (ptr, n) == (0, 95)
                    link, = obj.get_section_by_name('.rela'+loc.name).iter_relocations()
                    assert (link['r_offset'], link['r_info_type']) == (0, 1)
                    string = syms.get_symbol(link['r_info_sym'])
                    offset = string['st_value'] + link['r_addend']
                    text = obj.get_section(string['st_shndx']).data()[offset:offset+n]
                    entry.update(symbol=loc.name, location=[text.decode(), line, col])
                refs.append(entry)
            assert [r['type'] for r in refs] == [2, 9, 2, 9]
            assert name not in found
            found[name] = (sym.name, sec.data(), refs)
    return found


def compare_iters(probes, elf, rel, frames):
    assert rel[0x64df830] == 0x1680c10
    dest = [0x642fbc0, 0x64df830, 0x642e318, 0x64df830]
    records = []
    for va, pair in [(0x2389af0, 'LevelKey, LevelA'), (0x2389d20, 'Oid, OrderRowA')]:
        (symbol, source, refs), = [v for k, v in probes.items() if f'Iter<{pair}>' in k]
        target = read(elf, va, frames[va]['end']-va)
        assert matches(va, source, target, refs, dest)
        for i in (0, 2):
            assert refs[i]['location'] == location(elf, rel, dest[i], 95)
            assert refs[i]['location'][0].endswith('/collections/btree/navigate.rs')
        for r, addr in zip(refs, dest):
            r['destination'] = addr
        assert not matches(va, source, target, refs, dest[2:]+dest[:2])
        records.append(dict(frame=frames[va], symbol=symbol, source_body_sha256=sha(source),
                            target_body_sha256=sha(target), relocations=refs,
                            comparison=bp.compare(source, target, refs)))
    return records


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    rel = relatives(elf)
    frames = {r['start']: r for r in eh_frame_records(data)[1]}
    with tempfile.TemporaryDirectory(dir='work') as folder:
        a, b = Path(folder)/'one', Path(folder)/'two'
        a.mkdir()
        b.mkdir()
        built = build(a)
        assert built == build(b)
        probes = iterator_probes(a)
        assert probes == iterator_probes(b)
        helpers = compare_iters(probes, elf, rel, frames)
    records, blob, tables = [], b'', {}
    assert rel[0x64e1ec0] == 0x167e3c0 and rel[0x64df6b8] == 0x1680e80
    for va, incoming, key, value, tree, kt, vt in CASES:
        size = 535 if key in ('LevelKey', 'Oid') else 519
        assert frames[va]['end'] == va + size and frames[va]['lsda'] is None
        if incoming in rel:
            assert rel[incoming] == va
            if size == 535:
                assert struct.unpack('<QQQ', read(elf, incoming-24, 24)) == (0, 8, 8)
                assert all(incoming-i not in rel for i in (24, 16, 8))
            xref = 'R_X86_64_RELATIVE'
        else:
            ins = read(elf, incoming, 7)
            assert ins[0] == 0xe8 or ins.startswith(bytes.fromhex('488d05'))
            count = 5 if ins[0] == 0xe8 else 7
            assert incoming+count+struct.unpack_from('<i', ins, count-4)[0] == va
            xref = ins[:count].hex()
        prefix = '&' if va < 0x2e00000 else ''
        name = f'<{prefix}M<{key}, {value}> as core::fmt::Debug>::fmt'
        symbol, source, refs = built.pop(name)
        target = read(elf, va, size)
        expected = [0x46eadb, kt, vt, 0x64e1ec0, tree, 0x46e84c, 0x46e84f, 0x6407830, 0x64df6b8]
        assert [r['type'] for r in refs] == [2,2,2,9,4,2,2,2,9]
        assert matches(va, source, target, refs, expected)
        assert not matches(va, source, target[:-1], refs, expected)
        if size == 535:
            other, = [row[-1] for row in CASES if row[2] == key and row[3] != value]
            swapped = expected.copy()
            swapped[2] = other
            assert not matches(va, source, target, refs, swapped)
        for i in [0] + [r['offset'] for r in refs]:
            bad = bytearray(target)
            bad[i] ^= 1
            assert not matches(va, source, bad, refs, expected)
        for i in (0,5,6):
            literal = refs[i]['literal'].encode()
            assert literal == read(elf, expected[i], len(literal))
        assert refs[7]['location'] == location(elf, rel, expected[7])
        assert 'DebugMap>::entry' in refs[3]['demangled']
        assert 'panic_fmt' in refs[8]['demangled']
        assert tree in frames and f'Iter<{key}, {value}>' in refs[4]['demangled']
        for i, field in ((1,key), (2,value)):
            addr = expected[i]
            assert refs[i]['method'] == f'<&{field} as core::fmt::Debug>::fmt'
            assert tables.setdefault(field, addr) == addr
            assert struct.unpack('<QQQ', read(elf, addr, 24)) == (0,8,8)
            refs[i]['node_method'] = rel[addr+24]
            assert rel[addr+24] in frames
        for ref, dest in zip(refs, expected):
            ref['destination'] = dest
        records.append(dict(start=va, end=va+size, frame=frames[va], xref_va=incoming, xref=xref,
                            symbol=symbol, name=name, source_offset=len(blob),
                            source_body_sha256=sha(source), target_body_sha256=sha(target),
                            relocations=refs, comparison=bp.compare(source, target, refs)))
        blob += source
    assert len(set(tables.values())) == len(tables)
    return dict(target_sha256=SHA, rust_sha256=sha((P/'mapfmt.rs').read_bytes()),
                flags=FLAGS, records=records, iterator_helpers=helpers,
                totals=bp.summarize([r['comparison'] for r in records])), blob


def register(doc, files):
    windows = []
    path = str(P/'comparison.json')
    for i, r in enumerate(doc['records']):
        va = r['start']
        w = dict(id=f'node115-residual-map-debug-{va:x}', component='foundation',
                 label=f"{r['name']} ({va:#x}, hybrid layout probe, formatter methods open)",
                 target='node115', start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                             body_sha256=r['source_body_sha256']),
                 source_kind='independent Rust layout probe, rustc 1.95.0',
                 boundary_basis='Complete node #115 FDE and equal-length ThinLTO STT_FUNC',
                 evidence=path, relocations=dict(path=path, pointer=['records',i,'relocations']))
        if r['name'].startswith('<&'):
            w['dependency'] = 'rust-core'
        windows.append(w)
    for old in bp.load_registry(Path.cwd())['windows']:
        for w in windows:
            if old['target']=='node115' and old['start'] < w['end'] and old['end'] > w['start']:
                assert old['id'] == w['id']
    for dep, shard in [('rust-core','dep-rust-core-02'), (None,'fp-foundation')]:
        upsert_windows([w for w in windows if w.get('dependency') == dep],
                       shard=f'research/byte-windows/{shard}.json',
                       evidence={str(p):sha(d) for p,d in files.items()})


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        for path, content in files.items():
            path.write_bytes(content)
        register(doc, files)
    else:
        for path, content in files.items():
            assert path.read_bytes() == content
    print(doc['totals'])
