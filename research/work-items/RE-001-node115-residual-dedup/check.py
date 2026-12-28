"""RE-001 #3929. Static comparison of alloc's duplicate-key iterator in node #115."""
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
drops = P.parent / 'RE-001-node115-residual-collection-drops/check.py'
lib = runpy.run_path(str(drops))
bp, digest, ABI = lib['bp'], lib['digest'], lib['ABI']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, END, SITE = 0x36576c0, 0x36578d8, 0x3557761
CALLS = [
    ('btree..map..IntoIter', 4, 0x3939710),
    ('vec_deque..VecDeque', 4, 0x458ca60),
    ('_rjem_je_sdallocx', 9, 0x64df4a0),
    ('_rjem_je_sdallocx', 9, 0x64df4a0),
    ('_Unwind_Resume', 4, 0x63f0a50),
]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — duplicate-key iterator at 0x36576c0', '', 'Static Linux x86-64 hl-node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', "Reference checkout `19867c072255e95a838f735d3df8da4567577522` plus this lane's", 'collection-drops packet. This empty-attribution entry in the s3 FDE ledger', 'belongs to rust-alloc. Foundation is the registry allocation. No gate requested.', '', '## Reproduce', '', 'Run from the repository root on Linux x86-64 with Python 3, Capstone 5.0.7,', 'pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).', '', '```sh', 'd=research/work-items/RE-001-node115-residual-dedup', '(cd "$d" && sha256sum -c MANIFEST.sha256)', 'python3 "$d/check.py"', 'objdump -d -Mintel --start-address=0x36576c0 --stop-address=0x36578d8 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x3557758 --stop-address=0x355778c artifacts/node/115/hl-node', '```', '', 'The checker builds the layout probe twice in separate temporary directories', 'under work/ with rustc +1.95.0, edition 2021, opt-level 3, overflow checks,', '16 codegen units, ThinLTO, LLVM inline threshold 350 and object emission.', "It compiles the repository's sysroot-btree-fromiter-census jem_abi rlib", 'directly. No Cargo graph or execution. The checker reuses collection-drops', 'for ELF unwind parsing, PLT checks and comparison with decoded destinations.', 'Use the same command with `--register` to regenerate the two binary comparison', 'inputs and upsert the alloc shard. The threshold is a probe parameter. At 225', 'the same layout emits 445 bytes, a rejected control retained in comparison.json.', '', '## Evidence', '', 'All addresses are ELF VAs. The s3 entry at [0x36576c0, 0x36578d8) has', 'a 536-byte .eh_frame extent. The direct call at 0x3557761', '(`e8 5a ff 0f 00`) in the FDE starting at 0x35575b0 follows an entry store', 'and counter increment. The caller checks the returned niche at +8, then', 'compares a node length to 11. Compare the bulk_push attribution in', 'RE-008-alt-vote-trackers, whose alternative layout witnesses do not', 'identify the original concrete type.', '', 'At 0x3657776 the input pointer advances by 48. At 0x36577e4 the next', 'entry is buffered. After testing the sentinel 0x8000000000000001 the', 'code compares the 8-byte keys at 0x365781c. An unequal key returns the', 'older entry. An equal key drops the older value and keeps scanning. The', 'tree branch constructs iterator state before calling 0x3939710. The ring', 'branch calls 0x458ca60 and multiplies capacity by 64 before deallocation.', 'The successful Rust witness collects a Vec of pairs into a BTreeMap.', 'Its nested Result types model the tree and deque layouts. Neither the', 'logical value type nor its domain is established.', '', '## Implementation and comparison', '', "The complete STT_FUNC for alloc's DedupSortedIter::next has 518/536 bytes", 'equal before masking, 516/516 equal outside five object relocations.', 'One relocation-qualified FDE, zero raw-equal FDEs. bodies.bin is the', 'unmodified object section. comparison.json retains both hashes, symbol,', 'all differing offsets, object relocation names and target call destinations.', 'The two builds agree, including the relocation records and unwind bytes.', '', '| Offset | Four-byte object field, addend -4 | Target |', '| --- | --- | --- |', '| 0x9b | PLT32 tree IntoIter drop | 0x3939710 |', '| 0x173 | PLT32 VecDeque drop | 0x458ca60 |', '| 0x190, 0x20c | GOTPCREL sdallocx | slot 0x64df4a0, RELATIVE to 0x635de30 |', '| 0x214 | PLT32 _Unwind_Resume | 0x63f0a50 via JUMP_SLOT 0x64ee178 |', '', 'The checker requires the decoded call sites and destinations as well as', 'the masked comparison. A one-byte truncation, mutations in the entry and', 'last call opcode regions and mutations of each relocation are rejected.', 'The 24 bytes of the object exception table agree at 0x2b98b4. The FDE', 'range and augmentation size agree, and the CFI agrees apart from four', 'extra trailing zero DW_CFA_nop bytes in the object. The record length,', 'CIE pointer, initial location and LSDA pointer are outside this equality.', '', '## Results and limitations', '', 'The call targets have real FDE starts. The 16-unit build emits 1,180 vs', '1,797 bytes for the tree destructor and 516 vs 262 for the ring destructor.', "A separate two-unit build of the same Rust source, with LLVM's default", 'inlining threshold, reproduces the full ring helper at 0x458ca60 twice.', 'Its 226 unmasked bytes agree. All nine call operands resolve as recorded', 'in ring_control, including four row drops at 0x452dd80 and a cleanup', 'dropper at 0x45338c0. This is a separate build control outside the lane.', 'Neither helper receives additional coverage credit. The allocator implementation,', 'CIE personality, final linking, caller identity, whole ELF and runtime', 'behavior remain open. No vtable calls appear in this extent. Next test the tree helper', 'with an explicit BTreeMap iterator drop witness at lower import limits.', '', '## Second s3 empty extent — BTreeSet collection at 0x2eed380', '', 'The integration queue also received `node115-info-capped-markets-2eed380`', 'for this interval. The comparison here is a control. Only 0x36576c0 is', 'registered by this packet, so the two builds cannot count twice.', '', 'The same checker covers [0x2eed380, 0x2eed480), another full FDE owned', 'by rust-alloc in #115. Source reference `42f46792e2`. Reproduce both', 'records with the commands above. Additional focused disassembly:', '', '```sh', 'objdump -d -Mintel --start-address=0x2a4eb9d --stop-address=0x2a4ebe7 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x2eed380 --stop-address=0x2eed480 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x2eec960 --stop-address=0x2eecaa6 artifacts/node/115/hl-node', '```', '', 'The checker decodes calls at 0x2a4ebe2, 0x2a4ed6f and 0x2b81488.', 'Before the first call the caller stores five words (pointer, zero,', 'length from +16, pointer, pointer). The callee copies 40 bytes into its', 'stack frame. Its first helper at 0x2eec960 multiplies the word at +80', 'by 10,000, adds an index, tests a predicate, then uses quotient and', 'remainder to access a 32-byte row and copy bytes. The outer function', 'handles lengths zero and one separately. At length 2 through 20 it', 'uses insertion sort. At 21 or more it calls through a GOT slot.', 'The bulk builder consumes entries with a stride of 24.', '', 'nameslib.rs models the iterator with a range, map, filter and map yielding', 'owned strings. The predicate and fallback are layout witnesses. The', 'Vec collection helper differs in size (1,186 vs 987), so neither the', 'exact mapping nor the original element type is claimed. The probe', 'identifies the outer BTreeSet FromIterator specialization. With the same', 'toolchain, optimization, overflow checks, ThinLTO and 16 units as above,', 'but default LLVM thresholds, the single-crate control emits 255 bytes', 'and calls driftsort_main directly (PLT32). Compiling sortlib.rs as an', 'rlib with embedded bitcode and retaining its String slice sort via', '`--cfg shared_sort --extern sortlib=...` yields a GOTPCREL call.', 'No recovered crate graph is implied.', '', 'Two builds agree on this complete 256-byte symbol at bodies.bin offset', '536. There are 231 equal bytes raw, 228/228 outside seven four-byte', 'relocations with addend -4. The checker decodes every operand and', 'rejects truncation, mutations at offsets 0 and 0xb8 and changes in every', 'relocation. The 20 LSDA bytes at 0x28fdc4 agree. The same four additional', 'object CFI padding bytes and pointer exclusions apply here.', '', '| Offset | Object reference | #115 destination |', '| --- | --- | --- |', '| 0x31 | PLT32 Vec SpecFromIter | 0x2eec960 |', '| 0x74 | PLT32 bulk_build_from_sorted_iter | 0x2f08dc0 |', '| 0xa4 | GOTPCREL sdallocx | 0x64df4a0 to 0x635de30 |', '| 0xcc | PLT32 insertion_sort_shift_left | 0x2eda090 |', '| 0xe2 | GOTPCREL driftsort_main | 0x64e8b58 to 0x2eee500 |', '| 0xf4 | PLT32 Vec of String drop glue | 0x2eee420 |', '| 0xfc | PLT32 _Unwind_Resume | 0x63f0a50 |', '', 'Equal lengths alone for the bulk builder, insertion sort and cleanup', 'do not establish their identity. In particular the registry also uses', 'a RawArgs layout label at 0x2eee420. The next question is which predicate', 'at slot 0x64e5a78 determines the original Vec helper. Across both primary', 'records there are two relocation-qualified FDEs, 792 bytes, zero raw', 'matches and no gate change.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['45d4d2bd85b3d10c6767e4ceb211990cc5ec9e27e1fe2c4a3a17930391db63b0  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'c296acefda6af343249439890ddb742ca9ab68db3e9dfe8de1c651fe0b7605ab  iter48.rs', '48299c9f7066f8cc355bd54c0d3f234accce17e6e96eac97391b71beb20debc9  nameslib.rs', '05f63fd70518c32fe9ea5ff0d324b487314298a91e4022dd635bfc5b22fb2012  sortlib.rs', 'f5d329c1317120d4a2fc56a70f1d28d60efc3bec9cc0ceb8c4ac4828ef03dde7  comparison.json', 'ceb54fd4ca85b02068055d89b211f3b824a7bb3e1bc6cf36570b8eb662faddba  bodies.bin']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def compile_probe(out, threshold):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                   '-Clto=thin', '-Ccodegen-units=16', '--emit=obj',
                   f'-Cllvm-args=-inline-threshold={threshold}', P/'iter48.rs'], check=True)
    candidates, sizes = [], {}
    for path in out.glob('iter48.iter48.*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            sizes[sym.name] = sym['st_size']
            if 'dedup_sorted_iter..DedupSortedIter' in sym.name and '4next' in sym.name:
                candidates.append((elf, sym))
    (elf, sym), = candidates
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    body = sec.data()
    if threshold == 225:
        assert len(body) == 445
        return dict(inline_threshold=threshold, length=len(body), sha256=digest(body))
    reloc = elf.get_section_by_name('.rela' + sec.name)
    refs = []
    for r, (fragment, kind, dest) in zip(reloc.iter_relocations(), CALLS, strict=True):
        name = elf.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
        assert (r['r_info_type'], r['r_addend']) == (kind, -4)
        offset = r['r_offset']
        assert body[offset:offset+4] == bytes(4)
        ref = dict(offset=offset, type=kind, addend=-4, symbol=name, expected=dest)
        if fragment.startswith('_'):
            assert name == fragment
        else:
            assert fragment in name and 'ops..drop..Drop' in name and '4drop' in name
            ref['helper_probe_size'] = sizes[name]
        refs.append(ref)
    return sym.name, body, refs, lib['object_unwind'](elf, sym)


def check_ring(out, data, frames):
    """Verify the deque specialization separately at two codegen units."""
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                   '-Clto=thin', '-Ccodegen-units=2', '--emit=obj', P/'iter48.rs'], check=True)
    va = 0x458ca60
    frame, = [f for f in frames if f['start'] == va]
    target = data[va-4096:frame['end']-4096]
    matches = []
    for path in out.glob('iter48.iter48.*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if ('vec_deque..VecDeque' in sym.name and 'ops..drop..Drop' in sym.name
                    and '4drop' in sym.name and sym['st_size'] == len(target)):
                matches.append((elf, sym))
    (elf, sym), = matches
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sec.data_size == len(target) == 262
    reloc = elf.get_section_by_name('.rela' + sec.name)
    refs = []
    for r in reloc.iter_relocations():
        name = elf.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
        if 'drop_in_place' in name and 'vec_deque..VecDeque' in name:
            kind, expected = 4, (0x45338c0 if 'Dropper' in name else 0x452dd80)
        else:
            kind, expected = {
                '_Unwind_Resume': (4, 0x63f0a50),
                '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup': (9, 0x64df4c0),
            }[name]
        assert (r['r_info_type'], r['r_addend']) == (kind, -4)
        refs.append(dict(offset=r['r_offset'], type=kind, addend=-4,
                         symbol=name, expected=expected))
    assert len(refs) == 9 and lib['qualified'](va, sec.data(), target, refs)
    return dict(codegen_units=2, symbol=sym.name, source_sha256=digest(sec.data()),
                target_sha256=digest(target), relocations=refs,
                comparison=bp.compare(sec.data(), target, refs))


SET = 0x2eed380
SET_CALLS = [
    ('SpecFromIter', 4, 0x2eec960),
    ('bulk_build_from_sorted_iter', 4, 0x2f08dc0),
    ('_rjem_je_sdallocx', 9, 0x64df4a0),
    ('insertion_sort_shift_left', 4, 0x2eda090),
    ('driftsort_main', 9, 0x64e8b58),
    ('drop_in_place$LT$alloc..vec..Vec$LT$alloc..string..String', 4, 0x2eee420),
    ('_Unwind_Resume', 4, 0x63f0a50),
]


def compile_set(out, shared):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    flags += ['-Ccodegen-units=16']
    if shared:
        subprocess.run(flags + ['--crate-type=rlib', '-Cembed-bitcode=yes', P/'sortlib.rs'], check=True)
        flags += ['--cfg', 'shared_sort', '--extern', f'sortlib={out}/libsortlib.rlib']
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                   '-Clto=thin', '--emit=obj', P/'nameslib.rs'], check=True)
    candidates, sizes = [], {}
    for path in out.glob('nameslib.*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            sizes[sym.name] = sym['st_size']
            if 'BTreeSet' in sym.name and 'FromIterator' in sym.name:
                candidates.append((elf, sym))
    (elf, sym), = candidates
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    body = sec.data()
    reloc = elf.get_section_by_name('.rela' + sec.name)
    refs = []
    for r, (fragment, kind, dest) in zip(reloc.iter_relocations(), SET_CALLS, strict=True):
        name = elf.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
        assert fragment in name and r['r_addend'] == -4
        if fragment == 'driftsort_main' and not shared:
            kind = 4
        assert kind == r['r_info_type']
        refs.append(dict(offset=r['r_offset'], type=kind, addend=-4, symbol=name,
                         expected=dest, probe_size=sizes.get(name)))
    if not shared:
        assert len(body) == 255
        return dict(length=len(body), sha256=digest(body), driftsort_type=refs[4]['type'])
    return sym.name, body, refs, lib['object_unwind'](elf, sym)


def measure_set(data, elf, frames, relative, source_offset):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first = compile_set(Path(tmp)/'first', True)
        assert first == compile_set(Path(tmp)/'again', True)
        negative = compile_set(Path(tmp)/'single', False)
    symbol, body, refs, unwind = first
    frame, = [f for f in frames if f['start'] == SET]
    assert frame['end'] == SET + len(body) == 0x2eed480
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    incoming = []
    for site in [0x2a4ebe2, 0x2a4ed6f, 0x2b81488]:
        caller, = [f for f in frames if f['start'] <= site < f['end']]
        code = data[caller['start']-4096:caller['end']-4096]
        xref, = [i for i in md.disasm(code, caller['start']) if i.address == site]
        assert (xref.mnemonic, xref.op_str) == ('call', hex(SET))
        incoming.append(dict(site=hex(site), caller=caller, call_hex=xref.bytes.hex()))
    target = data[SET-4096:frame['end']-4096]
    assert relative[0x64e8b58] == 0x2eee500
    calls = [i for i in md.disasm(target, SET) if i.mnemonic == 'call']
    for i, ref in zip(calls, refs, strict=True):
        assert i.address + i.size == SET + ref['offset'] + 4
        assert i.bytes[:-4] == (b'\xff\x15' if ref['type'] == 9 else b'\xe8')
        dest = ref['expected']
        if ref['type'] == 9:
            dest = relative[dest]
        if dest != 0x63f0a50 and dest != 0x635de30:
            ref['helper_fde'], = [f for f in frames if f['start'] == dest]
    obj = bytes.fromhex(unwind['fde_hex'])
    raw = lib['frame_record'](data, frame['fde'])
    assert obj[12:17] == raw[12:17] and obj[21:] == raw[21:] + bytes(4)
    table = bytes.fromhex(unwind['lsda_hex'])
    offset, = elf.address_offsets(frame['lsda'], len(table))
    assert len(table) == 20 and data[offset:offset+len(table)] == table
    unwind.update(target_fde_hex=raw.hex(), extra_object_nops=4)
    qualified = lib['qualified']
    assert qualified(SET, body, target, refs)
    assert not qualified(SET, body, target[:-1], refs)
    for pos in [0, 0xb8] + [r['offset'] for r in refs]:
        corrupt = bytearray(target)
        corrupt[pos] ^= 1
        assert not qualified(SET, body, corrupt, refs)
    return dict(start=SET, end=frame['end'], fde=frame, incoming=incoming,
                dependency='rust-alloc', label='alloc BTreeSet::from_iter (String layout probe)',
                symbol=symbol, source_offset=source_offset, source_body_sha256=digest(body),
                target_body_sha256=digest(target), relocations=refs, unwind=unwind,
                negative=negative, comparison=bp.compare(body, target, refs)), body


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr'] - text['sh_offset'] == 4096
    frames = lib['eh_frame_records'](data)[1]
    frame, = [f for f in frames if f['start'] == VA]
    assert (frame['end'], frame['lsda']) == (END, 0x2b98b4)
    caller, = [f for f in frames if f['start'] <= SITE < f['end']]
    assert caller['start'] == 0x35575b0
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code = data[caller['start']-4096:caller['end']-4096]
    xref, = [i for i in md.disasm(code, caller['start']) if i.address == SITE]
    assert (xref.mnemonic, xref.op_str) == ('call', hex(VA))
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        a = compile_probe(Path(tmp)/'a', 350)
        assert a == compile_probe(Path(tmp)/'b', 350)
        negative = compile_probe(Path(tmp)/'negative', 225)
        ring = check_ring(Path(tmp)/'ring', data, frames)
        assert ring == check_ring(Path(tmp)/'repeat', data, frames)
    symbol, body, refs, unwind = a
    target = data[VA-4096:END-4096]
    assert len(body) == len(target) == 536
    calls = [i for i in md.disasm(target, VA) if i.mnemonic == 'call']
    for i, r in zip(calls, refs, strict=True):
        assert i.address + i.size == VA + r['offset'] + 4
        assert i.bytes[:-4] == (b'\xff\x15' if r['type'] == 9 else b'\xe8')
        if 'helper_probe_size' in r:
            helper, = [f for f in frames if f['start'] == r['expected']]
            r['helper_fde'] = helper
            assert r['helper_probe_size'] != helper['end'] - helper['start']
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}
    assert relative[0x64df4a0] == 0x635de30
    lib['check_unwind_slots'](elf, data, relative)
    # The last FDE in the object has four additional DW_CFA_nop bytes.
    obj = bytes.fromhex(unwind['fde_hex'])
    raw = lib['frame_record'](data, frame['fde'])
    assert obj[12:17] == raw[12:17] and obj[21:] == raw[21:] + bytes(4)
    table = bytes.fromhex(unwind['lsda_hex'])
    offset, = elf.address_offsets(frame['lsda'], len(table))
    assert len(table) == 24 and data[offset:offset+len(table)] == table
    unwind.update(target_fde_hex=raw.hex(), extra_object_nops=4)
    qualified = lib['qualified']
    assert qualified(VA, body, target, refs)
    assert not qualified(VA, body, target[:-1], refs)
    for pos in [0, len(target)-5] + [r['offset'] for r in refs]:
        corrupt = bytearray(target)
        corrupt[pos] ^= 1
        assert not qualified(VA, body, corrupt, refs)
    record = dict(start=VA, end=END, fde=frame, caller=caller, site=hex(SITE),
                  call_hex=xref.bytes.hex(), dependency='rust-alloc',
                  label='alloc BTreeMap DedupSortedIter::next (48-byte layout probe)',
                  symbol=symbol, source_offset=0, source_body_sha256=digest(body),
                  target_body_sha256=digest(target), relocations=refs, unwind=unwind,
                  comparison=bp.compare(body, target, refs))
    second, set_body = measure_set(data, elf, frames, relative, len(body))
    return dict(target_sha256=SHA, names_sha256=digest((P/'nameslib.rs').read_bytes()),
                sort_sha256=digest((P/'sortlib.rs').read_bytes()), source_sha256=digest((P/'iter48.rs').read_bytes()),
                abi_sha256=digest(ABI.read_bytes()), negative=negative,
                ring_control=ring, records=[record, second],
                totals=bp.summarize([record['comparison'], second['comparison']])), body + set_body


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        for path, data in files.items():
            path.write_bytes(data)
        # Use the repository's shard writer, with a single alloc group.
        evidence = str(P/'comparison.json')
        windows = []
        existing = bp.load_registry(Path.cwd())['windows']
        for index, r in enumerate(doc['records']):
            start, end = r['start'], r['end']
            if start == 0x2eed380:  # Reserved by node115-info-capped-markets-2eed380.
                continue
            window = dict(
                id=f'node115-residual-dedup-{start:x}', label=f"{r['label']} ({start:#x})",
                component='foundation', dependency='rust-alloc', target='node115',
                start=start, end=end, target_body_sha256=r['target_body_sha256'],
                source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                            body_sha256=r['source_body_sha256']),
                source_kind='rustc 1.95.0 sysroot with layout stand-ins',
                boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
            for w in existing:
                if w['target'] == 'node115' and start < w['end'] and end > w['start']:
                    assert w['id'] == window['id']
            windows.append(window)
        lib['upsert_windows'](windows, shard='research/byte-windows/dep-rust-alloc-02.json',
                              evidence={str(p): digest(b) for p, b in files.items()})
    else:
        for path, data in files.items():
            assert path.read_bytes() == data
    print(doc['totals'])
