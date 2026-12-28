"""Verify the Tokio handoff used by both shell wait polls in Linux node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, eh_frame_records, rebuild, unwind

HERE = Path(__file__).resolve().parent
START = 0x2b3c9d0
DESTS = [
    0x64e0848, 0x64e16c0, 0x6449b00, 0x64df590, 0x64df508, 0x64e7718,
    0x64dfdc8, 0x64dfdb8, 0x64df490, 0x64df4b0, 0x431a60, 0x64df6b8,
    0x64df4c0, 0x64df4a0, 0x63f0a50, 0x2ab0780, 0x64df4c0, 0x2aaf700,
    0x2ab55b0, 0x63f0a50, 0x64df4c0, 0x64df4c0,
]
GOT = {
    0x64e0848: (0x5cf2b50, 'Handle::current'),
    0x64e16c0: (0x64fee40, 'Id::next::NEXT_ID'),
    0x64df590: (0x63577f0, '_rjem_mallocx'),
    0x64e7718: (0x5cf5100, 'Spawner::spawn_task'),
    0x64dfdc8: (0x5ce8da0, 'drop_slow'),
    0x64dfdb8: (0x5ce86d0, 'drop_slow'),
    0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df4b0: (0x5ca84b0, 'Error as core::fmt::Display'),
    0x64df6b8: (0x1680e80, 'panic_fmt'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
}
DROPS = {
    0x2ab0780: ('std::io::error::Error', 209, 209),
    0x2aaf700: ('task::core::Cell<tokio::runtime::blocking', 229, 194),
    0x2ab55b0: ('runtime::handle::Handle', 43, 43),
}
SLOTS = [
    (0x2b1d460, 'poll'), (0x2b2d620, 'schedule'), (0x2b2d580, 'dealloc'),
    (0x2b15630, 'try_read_output'), (0x2b19230, 'drop_join_handle_slow'),
    (0x2b17ab0, 'drop_abort_handle'), (0x2b2f8d0, 'shutdown'),
]


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · The shell worker handoff at 0x2b3c9d0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Foundation, vendored-crates dependency, as for 0x2b3b6d0 in', 'RE-001-node115-foundation-blocking-handoff. Baseline 1ea4c907f5', 'plus RE-001-foundation-shell-wait-2c7fa40. Four full dependency comparisons,', '1,771/2,018 bytes raw and 1,771/1,771 outside verified fields. No first-party or gate credit requested.', '', '## Evidence', '', 'ELF VAs. The calls at 0x2c7fb66 in 0x2c7fa40 and 0x2a913a6 in', '0x2a91280 both reach [0x2b3c9d0,0x2b3ccb6), FDE 0x1182a80.', 'The following interpretation uses the symbols and table from', 'two independent output directories, recorded in offline.log.', '', 'The call through 0x64e0848 takes the location passed in RSI.', 'The locked exchange-add on the word reached through 0x64e16c0', "retries on zero. That word at 0x64fee40 is consistent with Tokio's", 'next task ID. The instructions copy 32 bytes from the capture, set', 'the initial task state to 0xcc and install table 0x6449b00. They', 'request 256 bytes with allocator flags 7, check the pointer, copy', '256 bytes and call through 0x64e7718 to 0x5cf5100. The rebuilt', 'symbol is Spawner::spawn_task. The panic path uses the 33-byte', 'format at 0x431a60 and the I/O error Display slot at 0x64df4b0.', '', 'The seven table entries resolve through ELF relative relocations.', 'The compiled symbol order maps them to poll 0x2b1d460, schedule', '0x2b2d620, dealloc 0x2b2d580, try_read_output 0x2b15630,', 'drop_join_handle_slow 0x2b19230, drop_abort_handle 0x2b17ab0 and', 'shutdown 0x2b2f8d0. The final three words are trailer, scheduler', 'and task ID offsets 96, 32 and 48. The neighboring scheduler', 'handoff table at 0x6449ec0 has trailer offset 88. The table order', 'and data agree with the Rust shell request model. This does not', 'prove the worker or each method implementation.', '', '## Implementation and comparison', '', 'build.sh uses the locked RE-001-node115-foundation-blocking', 'and RE-001-node115-foundation-occurrences dependencies. It adapts', 'the handoff build from 64667fec4e by adding the independently', 'authored shell module from RE-001-foundation-shell-wait-2c7fa40,', 'using the existing allocator and retaining the shell poll alongside', 'the earlier blocking examples. The driver keeps the I/O destructor', 'address available. The worker is an opaque capture and return-layout', 'model. No exact original dependency graph or compiler flags are', 'inferred from this experiment.', '', 'Two builds reproduce 654/742 bytes raw and 654/654 outside exactly', '22 four-byte PC32, PLT32 and GOTPCREL fields, each with addend -4.', 'bodies.bin is the unlinked post-ThinLTO function. census.json contains', 'the full comparison, destinations and LSDA. The verifier checks', 'the two imports, resolved GOT entries, direct callees, literal,', 'table bytes, method relocations and incoming calls separately.', 'The 80 LSDA bytes at 0x265fcc agree. The unwind comparison checks', 'CIE 0x103d604 and the FDE outside the personality, CIE reference,', 'initial address and LSDA address fields. The personality slot is', '0x64efa28. See RE-001-node115-foundation-json-time/replay.py.', '', 'The 209-byte I/O destructor 0x2ab0780 matches 189/189 outside', 'five fields. Runtime Handle cleanup 0x2ab55b0 matches 35/35 outside', 'two and calls through the same pair 0x64dfdc8 and 0x64dfdb8 in the', 'same order as the spawn. The Cell cleanup at 0x2aaf700 is 194 bytes', 'versus 229 compiled. These are supplemental checks only.', '', 'The isolated shell driver with the same dependencies and explicit', 'I/O destructor retention also emits a 742-byte function. It matches', '653/654 outside fields. At +0x28c its MOV reads the stack slot while', 'the captured LEA takes its address. The distinction affects the', 'cleanup call at +0x290. The verifier rejects single-bit changes at', 'every byte, short and extended bodies and a shifted start. Replacing', 'the task table with 0x6449ec0, exchanging the Arc targets or calling', 'the scheduler Cell cleanup 0x2aba1d0 still passes masked comparison', 'and fails the destination check.', '', "## Result layout and the poll's two table calls", '', 'result.sh uses the same shell module with anyhow::Result<()> in', 'place of Option<Box<String>> and a formatted anyhow error. The', 'dependency is the locked anyhow 1.0.86 from the foundation-time-errors', 'probe. This is a new layout hypothesis. The indirect drop on the', 'success arm at 0x2aae243 and the previously compiled join diagnostic', 'motivate the one-word error. Neither establishes its nominal type.', '', '| Start | End exclusive | FDE | Role | Units | Raw | Outside fields | LSDA bytes |', '|---|---|---|---|---|---|---|---|', '| 0x2aae1b0 | 0x2aae280 | 0x1175e74 | Stage drop | 4 | 192/208 | 192/192 | 16 |', '| 0x2b15630 | 0x2b157a9 | 0x117dc38 | try_read_output | 1 | 337/377 | 337/337 | 52 |', '| 0x2b19230 | 0x2b194e3 | 0x117ec10 | drop_join_handle_slow | 1 | 588/691 | 588/588 | 84 |', '', 'The first is core::ptr::drop_in_place, assigned to rust-core as', 'for the Cell comparison in RE-001-node115-wave20-unattributed-a-census.', 'The other two are Tokio methods. The table at 0x6449b00 selects them', 'at +24 and +32. In the new four-unit build the spawn still qualifies', 'and its Cell destructor matches 156/194 raw and 154/154 outside', 'fields, including 52 LSDA bytes. The target calls 0x2aae1b0 from', '0x2aaf724 and 0x2aaf76e with the field at +56. At 0x2aae1b0 state', '0 drops the optional pending capture, checking the capacity sentinel', 'and zero. State 1 splits a returned value from the join failure.', 'The latter handles an optional erased payload, destructor, size', 'and alignment. The equal-sized CoreStage control only matches', '95/192 outside fields.', '', 'The output reader calls through 0x64dfe80 to 0x5cdb250. Its invalid', 'state message at 0x6068d2 and the core.rs 427:22 site agree. The', 'slow release tests the join-interest and reference-count invariants,', 'using state.rs 387:13 and 502:9. The verifier compares the two', 'assertions, filename suffixes, lines and columns. Build directory', 'prefixes and lengths differ. All three additional functions have', 'matching unwind records using the same CIE and FDE exclusions as', 'the spawn. These are separate function comparisons. The Cell', 'destructor and both table methods reference a 199-byte Stage', 'instance in their builds. The qualifying 208-byte Stage is a', 'separate compiler instance. These builds leave that link unresolved.', '', 'In particular the 199-byte variant uses TEST and signed JLE on', 'the capture capacity. The target at +0x68 uses MOV, NEG, JO and', 'JAE. Zero and the 0x8000000000000000 sentinel skip release in both', 'and 1 through signed MAX reach the buffer release. On larger unsigned', 'bit patterns above that sentinel the shorter form also skips release.', 'check.py verifies the instructions and tests both predicates at the', 'boundaries. This is a static comparison of the branch conditions.', 'It does not imply that those extra bit patterns are reachable.', '', 'The Stage and reader use 4 and 10 ordinary PC-relative fields.', 'The release uses 22 ordinary fields and three thread-local fields.', 'At +0x5b the GOTTPOFF field has displacement -0x1130 and the', 'gottpoff-ie-le rewrite changes 4c 8b 25 to 49 c7 c4. The two', 'TPOFF32 fields at +0x229 and +0x234 have base -0x460 and addends', '0 and 8. The verifier checks the FS instructions, the displacements', 'and the slow path at 0x5c9f140. Each one-bit mutation at every byte', 'of these functions fails either the destination check or the body', 'comparison, including its named relaxation and TLS checks.', '', '## Reproduce', '', 'Run from repository root on Linux x86-64 with Python 3.12.3,', 'Capstone 5.0.7, rustc 1.95.0 (59807616e), LLVM 22.1.2 and the locked', 'Cargo dependencies cached. Static ELF reads and compilation only.', 'The Tokio 1.53.1 dependency build uses 64 codegen units. The driver', 'and probe use four, checked overflow, optimization level 3, PIC for', 'the library, ThinLTO for the driver and saved objects. No captured', 'or rebuilt program is run.', '', '```sh', 'p=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0', 'd=$(mktemp -d "$PWD/work/spawn.XXXXXXXX")', 'bash "$p/build.sh" "$d/a"', 'bash "$p/build.sh" "$d/b"', 'bash "$p/build.sh" "$d/a" --alone', 'bash "$p/result.sh" "$d/a"', 'bash "$p/result.sh" "$d/b"', 'python3 -B "$p/check.py" "$d/a/combined" "$d/b/combined" "$d/a/alone" >"$d/log"', 'cmp "$p/offline.log" "$d/log"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', 'objdump -d -Mintel --start-address=0x2b3c9d0 --stop-address=0x2b3ccb6 artifacts/node/115/hl-node', '```', '', 'Use --write on check.py for initial generation. Remaining gaps', 'include helper identity, the actual closure, type parameters, table', 'method bodies, final placement, other unwind paths and whole ELF.', 'Next test whether the destructor partition can reproduce the 208-byte', 'Stage at the actual object call targets and recover poll 0x2b1d460.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['a214269b355dc67603f0917c8230ad8976c97a448631fd31a52c8ad946003ef8  README.md', '9cb9f94a492ac8e76d237a41be3e1dca5fda62d819550f7394559f80c7ba7b06  build.sh', '796c9dfa4d23080b50e8288c12d74e20248065a72d5bee122ca4c7cf6f9d6ff9  result.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '751413fa8c9a5158a02f9fcbcc9423bdbfe814dccbee24a1a05c692594e3f466  offline.log', '8e4407ec60a0ed8137c1305ae154e12cce18d394bd905f7644b11a0857b0c861  plan.json', 'b63d8b76791be0e717a36984e2b3b657707305062f39aad028712965b08c9a40  bodies.bin', '86c8df3278393040b88cd1424862c42080061164a88955dda7216edb5018c8ec  census.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def digest(data):
    return sha256(data).hexdigest()


def resolve(a, code, off):
    return a + off + 4 + struct.unpack_from('<i', code, off)[0]


def symbol(obj, sym):
    return sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')


def extract(path):
    entries, funcs, defs = [], {}, {}
    for p in sorted(path.glob('driver.blocking.*.rcgu.o.rcgu.o')):
        obj = c.Obj(p)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append(fn)
            if '14spawn_blocking' in fn[0] and len(fn[1]) == 742:
                entries.append((obj, fn))
    (obj, fn), = entries
    name, = c.demangle([fn[0]])
    assert name.startswith('tokio::runtime::blocking::pool::spawn_blocking::')
    return obj, fn, name, funcs, defs


def table(t, defs, sym):
    obj, s = defs[sym.name]
    j = s['st_shndx']
    assert s['st_value'] == 0 and s['st_size'] == 80
    assert obj.bytes(j) == t.read(0x6449b00, 80) == bytes(56)+struct.pack('<QQQ', 96, 32, 48)
    assert sorted(obj.relocs[j]) == list(range(0, 56, 8))
    for i, (va, role) in enumerate(SLOTS):
        kind, ref, add = obj.relocs[j][8*i]
        assert kind == 1 and add == 0
        label, = c.demangle([symbol(obj, ref)])
        assert label.startswith('tokio::runtime::task::raw::'+role+'::')
        assert t.rel[0x6449b00+8*i] == va and va in t.fde
        print('slot', hex(0x6449b00+8*i), hex(va), role)


def cleanup(target, funcs, key, va):
    fn, = funcs[key]
    body, ref = fn[1], target.body(va)
    role, m, n = DROPS[va]
    assert role in c.demangle([key])[0] and (len(body), len(ref)) == (m, n)
    info = dict(compiled=m, target=n, compiled_sha256=digest(body), target_sha256=digest(ref))
    if m == n:
        fields = c.rows_for(fn)
        stats = c.byte_progress.compare(body, ref, fields)
        assert stats['relocation_qualified']
        edges = [resolve(va, ref, r['offset']) for r in fields]
        expected = [0x64dfdc8, 0x64dfdb8] if m == 43 else [0x64df4a0]*4+[0x63f0a50]
        assert edges == expected
        info.update(raw=stats['raw_equal_bytes'], outside=stats['equal_non_relocation_bytes'],
                    edges=list(map(hex, edges)))
    print('cleanup', hex(va), info)
    return info


def compare(t, target, frame, path):
    obj, fn, name, funcs, defs = extract(path)
    body, ref = fn[1], target.body(START)
    assert len(body) == len(ref) == frame['end']-START == 742
    rel = c.rows_for(fn)
    stats = c.byte_progress.compare(body, ref, rel)
    assert stats['relocation_qualified'] and stats['raw_equal_bytes'] == 654
    labels, helpers = [], {}
    for r, (i, kind, sym, add), dest in zip(rel, fn[2], DESTS, strict=True):
        assert add == -4 and resolve(START, ref, i) == dest
        r.pop('symbol')
        key = symbol(obj, sym)
        label, = c.demangle([key])
        if dest == 0x6449b00:
            assert i == 0xba and kind == 2
            table(t, defs, sym)
            label = 'blocking task table'
        elif dest == 0x431a60:
            assert kind == 2 and sym['st_size'] == 33
            begin = sym['st_value']
            compiled = obj.bytes(sym['st_shndx'])[begin:begin+33]
            assert compiled == t.read(dest, 33) == b"\x1eOS can't spawn worker thread: \xc0\0"
            label = compiled.hex()
        elif dest == 0x64df508:
            assert kind == 9 and target.imports[dest] == label == 'memcpy'
        elif dest in GOT:
            va, token = GOT[dest]
            assert kind == 9 and t.rel[dest] == va and token in label
            assert va in t.fde or va == 0x64fee40
        elif dest == 0x63f0a50:
            assert kind == 4 and label == target.plt_import(dest) == '_Unwind_Resume'
        else:
            assert kind == 4 and 'drop_in_place' in label
            helpers[hex(dest)] = cleanup(target, funcs, key, dest)
        labels.append(label)
        print(hex(START+i), kind, add, hex(dest), label)

    def valid(buf):
        return (len(buf) == len(ref) and
                [resolve(START, buf, r['offset']) for r in rel] == DESTS and
                c.byte_progress.compare(body, buf, rel)['relocation_qualified'])

    assert valid(ref) and not valid(ref[1:]) and not valid(ref[:-1]) and not valid(ref+b'\0')
    assert not valid(t.read(START+1, len(ref)))
    for i in range(len(ref)):
        mutant = bytearray(ref)
        mutant[i] ^= 1
        assert not valid(mutant)
    for index, new in [(2, 0x6449ec0), (6, DESTS[7]), (7, DESTS[6]), (17, 0x2aba1d0)]:
        off = rel[index]['offset']
        mutant = bytearray(ref)
        struct.pack_into('<i', mutant, off, new-START-off-4)
        assert c.byte_progress.compare(body, mutant, rel)['relocation_qualified']
        assert not valid(mutant)
        print('rejected', hex(START+off), hex(new))
    assert t.read(0x6449ec0+56, 24) == struct.pack('<QQQ', 88, 32, 48)
    lsda = unwind(t, frame, obj, fn)
    print(hex(START), hex(frame['fde']), len(body), 654, len(rel), len(lsda)//2)
    row = dict(start=START, end=frame['end'], offset=0, component='foundation',
               dependency='vendored-crates', symbol='Shell task '+name,
               body_sha256=digest(body), target_body_sha256=digest(ref), relocations=rel,
               destinations=list(map(hex, DESTS)), names=labels, exception_table=lsda,
               got={hex(k): hex(v[0]) for k, v in GOT.items()}, helper_checks=helpers,
               slots={role: hex(va) for va, role in SLOTS},
               **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=742, raw_equal_bytes=654,
               windows=[row])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


STAGE, READ, RELEASE = 0x2aae1b0, 0x2b15630, 0x2b19230
EDGES = {
    STAGE: [0x64df4a0]*3 + [0x63f0a50],
    READ: [0x64dfe80, 0x64df4a0, 0x6068d2, 0x644a460, 0x64df6b8, 0x64df4a0,
           0x63f0a50, STAGE, 0x63f0a50, 0x64df4c0],
    RELEASE: [-0x1130, 0x94cfc6, 0x64c5f08, 0x64df730, 0x5cdf410, 0x64e0510,
              STAGE, 0x5cdf410, 0x64e0510, 0x2aaf700, 0x64df4a0, 0x94cff5,
              0x64c5f20, 0x64df730, STAGE, 0x63f0a50, 0x64df4a0, 0x63f0a50,
              0x64e18e0, 0x64dfe88, 0x64dfe90, -0x460, -0x458, 0x64df4a0, 0x64df4c0],
}
TASK_GOT = {
    **GOT, 0x64dfe80: (0x5cdb250, 'can_read_output'),
    0x64df730: (0x1680e60, 'panicking::panic'), 0x64e0510: (0x5ca0d20, 'register'),
    0x64e18e0: (0x5cf6e20, 'TaskIdGuard'), 0x64dfe88: (0x5bb19f0, 'rust_panic_cleanup'),
    0x64dfe90: (0x6500090, 'GLOBAL_PANIC_COUNT'),
}


def data_label(t, obj, sym, defs, va):
    if va == 0x5cdf410:
        label = c.demangle([symbol(obj, sym)])[0]
        assert 'eager::destroy' in label and va in t.fde
        return label
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    j = sym['st_shndx']
    data = obj.bytes(j)
    if va in (0x6068d2, 0x94cfc6, 0x94cff5):
        assert data and data == t.read(va, len(data))
        return data.decode()
    size, line, col = struct.unpack('<QII', data[8:])
    actual_size, l, n = struct.unpack('<QII', t.read(va+8, 16))
    assert (l, n) == (line, col)
    kind, source, add = obj.relocs[j][0]
    assert kind == 1
    i = source['st_value'] + add
    path = obj.bytes(source['st_shndx'])[i:i+size]
    suffix = b'/src/runtime/task/' + (b'core.rs' if va == 0x644a460 else b'state.rs')
    assert path.endswith(suffix) and t.read(t.rel[va], actual_size).endswith(suffix)
    return f'{suffix.decode()}:{line}:{col}'


def capacity_branch(compiled, captured):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    short = {i: (m, op) for i, _, m, op in md.disasm_lite(compiled, 0)}
    long = {i: (m, op) for i, _, m, op in md.disasm_lite(captured, 0)}
    assert short[0x60] == long[0x64] == ('mov', 'rsi, qword ptr [rdi + 8]')
    assert short[0x64] == ('test', 'rsi, rsi') and short[0x67] == ('jle', '0x8c')
    assert long[0x68] == ('mov', 'rax, rsi') and long[0x6b] == ('neg', 'rax')
    assert long[0x6e] == ('jo', '0x95') and long[0x70] == ('jae', '0x95')
    assert short[0x69] == long[0x72] == ('mov', 'rdi, qword ptr [rdi + 0x10]')
    assert short[0x8c] == long[0x95] == ('pop', 'rbx')
    for x in [0, 1, 2**63-1, 2**63, 2**63+1, 2**64-1]:
        # NEG overflows at signed MIN and clears CF only for zero.
        skip_target = x == 2**63 or x == 0
        skip_short = x >= 2**63 or x == 0
        assert (skip_target == skip_short) == (x <= 2**63)
        print('capacity', hex(x), 'skip target/short', skip_target, skip_short)


def result_rows(t, target, frames, directory):
    # Independently check the local panic-count TLS displacement in its slow path.
    assert t.rel[0x64e06b0] == 0x5c9f140
    assert t.read(0x5c9f140, 14) == bytes.fromhex('6448833c25a0fbffff000f94c0c3')
    selected = {}
    for units in (4, 1):
        defs, functions = {}, {}
        for path in sorted((directory/f'result{units}').glob('driver.*rcgu.o')):
            obj = c.Obj(path)
            for sym in obj.st.iter_symbols():
                if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                    defs[sym.name] = obj, sym
            if 'driver.blocking.' not in path.name:
                continue
            for fn in obj.funcs:
                functions[fn[0]] = obj, fn
        if units == 4:
            _, spawn, _, _, _ = extract(directory/'result4')
            assert c.byte_progress.compare(spawn[1], target.body(START), c.rows_for(spawn))['relocation_qualified']
            spawn_obj = functions[spawn[0]][0]
            cell_ref, = [s for i, _, s, _ in spawn[2] if i == 0x2c4]
            obj, cell = functions[symbol(spawn_obj, cell_ref)]
            cell_ref = target.body(0x2aaf700)
            stats = c.byte_progress.compare(cell[1], cell_ref, c.rows_for(cell))
            assert stats['relocation_qualified'] and len(cell_ref) == 194
            assert [resolve(0x2aaf700, cell_ref, i) for i, k, _, _ in cell[2] if k == 4] == [
                STAGE, STAGE, 0x2ab8fe0, 0x63f0a50]
            print('result cell', stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'],
                  'LSDA', len(unwind(t, frames[0x2aaf700], obj, cell))//2)
            for i, _, s, _ in cell[2]:
                if i in (0x25, 0x6f):
                    assert len(functions[symbol(obj, s)][1][1]) == 199
            capacity_branch(functions[symbol(obj, cell[2][1][2])][1][1], target.body(STAGE))
            cases = [(STAGE, '::core::Stage<', 208)]
        else:
            cases = [(READ, '::raw::try_read_output::', 377),
                     (RELEASE, '::raw::drop_join_handle_slow::', 691)]
        if units == 4:
            alternate, = [fn for key, (_, fn) in functions.items() if len(fn[1]) == 208
                          and 'shell' in key and 'CoreStage' in key]
            control = c.byte_progress.compare(alternate[1], target.body(STAGE), c.rows_for(alternate))
            assert not control['relocation_qualified'] and control['equal_non_relocation_bytes'] == 95
            print('CoreStage', digest(alternate[1]), control['equal_non_relocation_bytes'], 192)
        for a, marker, size in cases:
            (obj, fn), = [(o, f) for o, f in functions.values() if len(f[1]) == size
                          and marker in c.demangle([f[0]])[0]]
            selected[a] = obj, fn, defs, functions
    rows = []
    for a, (obj, fn, defs, functions) in selected.items():
        body, code, rel = fn[1], target.body(a), c.rows_for(fn)
        frame = frames[a]
        assert len(body) == len(code) == frame['end']-a
        labels = []
        for r, (i, k, sym, ad), va in zip(rel, fn[2], EDGES[a], strict=True):
            r.pop('symbol')
            key = symbol(obj, sym)
            label, = c.demangle([key])
            if k in (22, 23):
                assert struct.unpack_from('<i', code, i)[0] == va
                if k == 22:
                    assert 'CONTEXT' in label and ad == -4
                    r['relaxation'] = 'gottpoff-ie-le'
                else:
                    assert 'LOCAL_PANIC_COUNT' in label and va == -0x460+ad
                    r['tls_offset'] = -0x460
            else:
                assert resolve(a, code, i) == va and ad == -4
                if k == 2:
                    label = data_label(t, obj, sym, defs, va)
                elif k == 9:
                    resolved, token = TASK_GOT[va]
                    assert t.rel[va] == resolved and token in label
                else:
                    assert k == 4
                    if va == 0x63f0a50:
                        assert label == target.plt_import(va) == '_Unwind_Resume'
                    else:
                        assert 'drop_in_place' in label
                        assert {STAGE: '::Stage<', 0x2aaf700: '::Cell<'}[va] in label
                        assert len(functions[key][1][1]) == (199 if va == STAGE else 194)
            labels.append(label)
            print(hex(a+i), k, ad, hex(va), label)
        stats = c.byte_progress.compare(body, code, rel)
        assert stats['relocation_qualified']
        table_bytes = unwind(t, frame, obj, fn)
        print(hex(a), hex(frame['fde']), len(body), stats['raw_equal_bytes'],
              stats['equal_non_relocation_bytes'], len(rel), len(table_bytes)//2)
        def decoded(buf):
            return [struct.unpack_from('<i', buf, r['offset'])[0] if r['type'] in (22, 23)
                    else resolve(a, buf, r['offset']) for r in rel]

        assert decoded(code) == EDGES[a]
        for i in range(len(code)):
            changed = bytearray(code)
            changed[i] ^= 1
            if any(r['offset'] <= i < r['offset']+4 for r in rel):
                assert decoded(changed) != EDGES[a]
            else:
                try:
                    result = c.byte_progress.compare(body, changed, rel)
                except ValueError:
                    assert a == RELEASE
                    continue
                assert not result['relocation_qualified']
        row = dict(start=a, end=frame['end'], component='foundation',
                   dependency='rust-core' if a == STAGE else 'vendored-crates',
                   symbol='Shell task '+c.demangle([fn[0]])[0].split('.llvm.')[0],
                   body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
                   destinations=list(map(hex, EDGES[a])), names=labels, exception_table=table_bytes,
                   got={hex(k): hex(v[0]) for k, v in TASK_GOT.items() if k in EDGES[a]},
                   **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
        rows.append((row, body))
    return rows


def bundle(t, target, frames, directory):
    body, data = compare(t, target, frames[START], directory)
    entries = [(json.loads(data)['windows'][0], body)] + result_rows(t, target, frames, directory.parent)
    pool, rows = bytearray(), []
    for row, code in sorted(entries, key=lambda e: e[0]['start']):
        row['offset'] = len(pool)
        pool.extend(code)
        rows.append(row)
    doc = dict(target_sha256=c.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    return bytes(pool), json.dumps(doc, indent=2).encode()+b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 3
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print(c.SHA, capstone.__version__)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == START]
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, site in [(0x2c7fa40, 0x2c7fb66), (0x2a91280, 0x2a913a6)]:
        assert (site, 5, 'call', hex(START)) in md.disasm_lite(target.body(a), a)
        print(hex(a), hex(site), 'calls', hex(START))
    frame_map = {f['start']: f for f in frames if f['start'] in [STAGE, READ, RELEASE, START, 0x2aaf700]}
    assert all(cies[f['cie']]['personality_slot'] == 0x64efa28 for f in frame_map.values())
    first, second = [bundle(t, target, frame_map, p) for p in args.dirs[:2]]
    assert first == second
    negative = extract(args.dirs[2])[1]
    ctrl = c.byte_progress.compare(negative[1], target.body(START), c.rows_for(negative))
    assert not ctrl['relocation_qualified'] and ctrl['equal_non_relocation_bytes'] == 653
    assert negative[1][0x28c] == 0x8b and first[0][-742+0x28c] == 0x8d
    print('alone', digest(negative[1]), ctrl['raw_equal_bytes'], ctrl['equal_non_relocation_bytes'])
    for file, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
        print(file, digest(data))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
