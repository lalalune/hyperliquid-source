"""Static node #115 collection drop comparisons. Run from repository root."""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import byte_progress as bp
from fde_extents import eh_frame_records
from vaults_registry_i3925 import upsert_windows

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ABI = P.parent / 'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Target, size, incoming call, symbol fragment, allocation, layout
CASES = [
    (0x2e4ba50, 257, 0x29ec5c9, 'linked_list..LinkedList', 'rust-alloc',
     'LinkedList<Vec<Item48>>::drop with nested Vec of 152-byte elements'),
    (0x3d00480, 129, 0x3c6dc13, 'layout..Entry', 'rust-core',
     'drop_in_place<Vec<Entry64>> with optional Vec of 16-byte elements'),
]


# Result<Ok, E> drop glue, ordered by target VA. E is a layout stand-in.
RESULTS = [
    (0x30025c0, 86, 0x30edc71, 'result..Raw', 'Raw'),
    (0x3005060, 125, 0x3200f6c, 'result..Two', 'Two'),
    (0x30097e0, 188, 0x2f46477, 'Result$LT$alloc..vec..Vec', 'Vec<(Vec<[u64;4]>,[u64;3])>'),
    (0x30098a0, 180, 0x314ae7d, 'Result$LT$alloc..vec..Vec', 'Vec<(String,[u64;4])>'),
    (0x300fe20, 184, 0x310e8ed, 'result..Many', 'Many'),
    (0x3012f60, 96, 0x30f2c83, 'result..Optional', 'Optional'),
    (0x30160a0, 132, 0x328cd81, 'result..WithSideBig', 'WithSideBig'),
    (0x3018b20, 161, 0x3118e0b, 'result..Four', 'Four'),
    (0x3019310, 243, 0x32de69d, 'result..Big', 'Vec<Big>'),
    (0x3019410, 204, 0x320d53d, 'Result$LT$alloc..vec..Vec', 'Vec<(String,String)>'),
    (0x301e440, 94, 0x32b9082, 'Result$LT$alloc..vec..Vec', 'Vec<[u8;22]>'),
    (0x301e5b0, 188, 0x31834d6, 'result..Five', 'Five'),
    (0x301e980, 77, 0x328b26f, 'result..WithSide$', 'WithSide'),
]
ELEMENTS = {0x30186b0: 0x3d83020, 0x3019210: 0x3d838a0}
RESULTS.extend([
    (0x30186b0, 276, 0x2f73605, 'fall..Large', 'Vec<Large288>'),
    (0x3019210, 253, 0x30db2b0, 'fall..Small', 'Vec<Small104>'),
])
# Hybrid map probes. Keep distinct monomorphizations even for equal row widths.
MAPS = [
    (0x300fee0, 107, 0x32bf6e8, 'u8$u3b$$u20$32', 33, 0x39310d0),
    (0x3017910, 101, 0x30dab28, 'u8$u3b$$u20$20', 32, 0x392cc20),
    (0x30179d0, 101, 0x30cf588, 'u32$u3b$$u20$5', 56, 0x3932310),
    (0x3017de0, 101, 0x32a98c8, 'u64$u3b$$u20$1', 16, 0x3933a30),
    (0x301b260, 105, 0x318b3b8, 'u8$u3b$$u20$20', 40, 0x392e6b0),
    (0x301b3f0, 101, 0x32b7c58, 'u32$u3b$$u20$0', 56, 0x3933d10),
    (0x301f840, 105, 0x316b468, 'u64$u3b$$u20$1', 96, 0x392d320),
]
TREE = {va: callee for va, _, _, _, _, callee in MAPS}
RESULTS.extend((va, n, site, 'maps..Hybrid$LT$$u5b$' + tag, f'Hybrid with {stride}-byte rows')
               for va, n, site, tag, stride, _ in MAPS)
CASES.extend((va, size, site, tag, 'rust-core',
              f'drop_in_place<Result<{ok}, decode error>> (layout probe)')
             for va, size, site, tag, ok in RESULTS)


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 • collection cleanup in the empty-attribution residual', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference checkout c50f97b5a3204031f7cb91cc633e09974b70ca08. Both entries were', 'unregistered in the snapshot-3 empty-attribution lane. The foundation allocation', 'carries dependency credit only.', '', 'Upstream e581b217f3 subsequently registered 0x3d00480 as', '`node115-xcopy-3d00480` in the exact-copies shard under rust-alloc.', 'Its 129-byte compiled body and this independent drop probe have the same', 'SHA-256, `87efb2dc7638f3ead9aea19a633c5a11f0207175812036347a1c4fac976afcb7`.', 'The comparison below remains a control. Registration skips this address,', 'so the existing upstream window carries all credit for the extent.', '', 'Upstream 6c8f24d1d6 also registered the LinkedList drop at 0x2e4ba50', 'as `node115-xcopy-2e4ba50` from 0x567a600. Both independent probes produced', 'the same 257 bytes (SHA-256', '`15ac4f5b51ba4af40223daa73b3a63d0207a6f601d4d3772ad9165f6d780cf13`).', "This second control also stays out of the packet's registry additions.", '', '## Evidence', '', '| ELF VA range, end exclusive | Incoming direct call | Compiler symbol family | Raw equal | Equal outside relocations |', '| --- | --- | --- | ---: | ---: |', '| 0x2e4ba50–0x2e4bb51 | 0x29ec5c9 | rust-alloc LinkedList Drop | 253/257 | 253/253 |', '| 0x3d00480–0x3d00501 | 0x3c6dc13 | rust-core drop_in_place of Vec | 121/129 | 121/121 |', '', 'The checker decodes actual .eh_frame ranges, disassembles each selected caller', 'from its FDE start and checks the direct call. File offsets in .text are VA', 'minus 0x1000. The selected callers are examples, not an exhaustive xref census.', '', '* The first caller starts at 0x29ec5b0, registered as Rayon JobResult cleanup', '  for paired lists. The callee unlinks a 40-byte node through links at +24/+32,', '  decrements the list length and walks 48-byte elements. At 0x2e4bb05 it', "  multiplies the nested capacity by 152. The caller probe's Vec<String> type", '  cannot explain this stride. Item models a droppable vector at offset 24.', '* The second caller passes rsp+48 to cleanup, then calls _Unwind_Resume at', '  0x3c6dc1b. The callee walks 64-byte elements, skips a nested field for the', '  signed-minimum capacity niche or zero capacity (0x3d004c1–0x3d004c8),', '  and scales surviving allocations by 16. Entry models Option<Vec<_>> at +24.', '  Both layouts are inferences. Original field identities remain unknown.', '', '## Reproduce', '', 'From repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2),', 'pyelftools 0.33 and Capstone 5.0.7, static only. No captured or built program runs.', '', '```sh', 'P=research/work-items/RE-001-node115-residual-collection-drops', 'python3 "$P/check.py"', '# To regenerate and upsert the remaining dependency windows', 'python3 "$P/check.py" --register', 'make catalogue', 'make verify catalogue-check', '```', '', '## Implementation and comparison', '', "layout.rs instantiates sysroot code and uses the repository's jem_abi", 'probe from RE-002-i3929-sysroot-btree-fromiter-census. check.py records the', 'rustc invocations (edition 2021, opt-level 3, overflow checks, ThinLTO,', '16 codegen units, object output). It requires two builds in separate directories', 'to give equal chosen STT_FUNC bytes, symbols and relocation records.', 'bodies.bin contains those unlinked compiler bytes. comparison.json preserves', 'hashes, FDEs, raw differences, xrefs and original relocation tuples.', '', 'Only three four-byte R_X86_64_GOTPCREL fields with addend -4 differ. The', 'compiler names _rjem_je_sdallocx in the probe. All three target fields resolve', 'to 0x64df4a0, whose R_X86_64_RELATIVE selects 0x635de30 (registered tikv', 'jemalloc _rjem_sdallocx). Mutating the first opcode, mutating each displacement', 'separately and shortening either extent by one byte must fail.', '', '## Results and limitations', '', 'The initial two complete FDE bodies qualify by relocation, zero raw-equal.', 'No additional data or vtable references occur in these bodies. Neither FDE', 'has an LSDA. CFI equality, allocator implementation equivalence, final link', 'placement, runtime behavior and full identity remain open. No gate changes.', 'Next investigate the 80-byte element list at 0x2e4bdc0 and its unwinding', 'guard at 0x2df1660. A probe dispatching through Vec Drop instead of the', 'slice helper produced 222/188 bytes against 227/193 and receives no credit.', '', '## Result cleanup in MessagePack callers', '', 'The second probe adds 13 rust-core drop_in_place<Result<T,E>> functions.', 'All 13 belonged to the same empty-attribution residual and have distinct', 'target and compiler bodies. The base packet and these additions together', 'give 15 relocation-qualified FDEs covering 2,344 bytes (2,112 raw bytes equal,', '2,092/2,092 outside relocation fields). No new whole-body raw match.', '', '### Observations', '', 'Addresses below are ELF VAs. The final two columns count equal bytes before', 'masking and bytes outside all relocation fields. Every unmasked byte matches.', '', '| Start | End exclusive | Caller start | Direct call | Table | Raw | Unmasked |', '| --- | --- | --- | --- | --- | ---: | ---: |', '| 0x30025c0 | 0x3002616 | 0x30ebf00 | 0x30edc71 | 0x655ed8 | 71 | 70 |', '| 0x3005060 | 0x30050dd | 0x31fe860 | 0x3200f6c | 0x656220 | 106 | 105 |', '| 0x30097e0 | 0x300989c | 0x2f459d0 | 0x2f46477 | 0x656760 | 173 | 172 |', '| 0x30098a0 | 0x3009954 | 0x314a710 | 0x314ae7d | 0x65677c | 165 | 164 |', '| 0x300fe20 | 0x300fed8 | 0x310dc30 | 0x310e8ed | 0x657074 | 169 | 168 |', '| 0x3012f60 | 0x3012fc0 | 0x30f2310 | 0x30f2c83 | 0x657560 | 81 | 80 |', '| 0x30160a0 | 0x3016124 | 0x328c360 | 0x328cd81 | 0x657af4 | 114 | 112 |', '| 0x3018b20 | 0x3018bc1 | 0x31182d0 | 0x3118e0b | 0x657f1c | 135 | 133 |', '| 0x3019310 | 0x3019403 | 0x32ddf30 | 0x32de69d | 0x657f8c | 229 | 227 |', '| 0x3019410 | 0x30194dc | 0x320cdd0 | 0x320d53d | 0x657fa8 | 190 | 188 |', '| 0x301e440 | 0x301e49e | 0x32b88e0 | 0x32b9082 | 0x658654 | 80 | 78 |', '| 0x301e5b0 | 0x301e66c | 0x3182aa0 | 0x31834d6 | 0x65868c | 158 | 156 |', '| 0x301e980 | 0x301e9cd | 0x328a950 | 0x328b26f | 0x658718 | 67 | 65 |', '', 'The registered callers include rmp_serde::decode::Deserializer::any_inner', '(e.g. 0x30ebf00 and 0x314a710) and the AccessList newtype reader at', '0x2f459d0. Each cleanup dispatches through a seven-entry relative jump table.', 'Tags 0 and 1 tail-call the registered std::io::Error drop at 0x3025e80.', 'Tags 2 through 4 have no drop work. Tags 5 and 6 check capacity and free', 'byte storage. The other error tags skip cleanup. This ordering agrees with', 'the nine variants at src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs:28.', '', '### Inference and controls', '', 'result.rs uses an independently declared layout for E, with the above', 'error ownership pattern. The success representations differ. For example,', '0x30097e0 handles tag 9 with a 48-byte record containing a vector of', '32-byte elements. At 0x3019310 the stride is 272, the dword value 2 skips', 'element cleanup, and capacities at +80 and +120 scale by 8 and 32.', 'The second capacity can encode absence. A probe testing the active tag', 'against zero instead disagreed at offsets 81 and 82. Big represents the', 'observed inactive case and one active case. Other live tags and exact', 'source types cannot be determined from this drop path alone.', '', 'The reproduction commands above build result.rs separately using the same', 'flags and ABI helper. The 13 bodies have 60 compiler-recorded four-byte', 'fields with addend -4. Each PLT32 tail branch selects 0x3025e80. Each', 'GOTPCREL load or jump uses the sized-free slot checked above. For each', 'PC32 table reference the checker reads the target .rodata, then derives', "all seven expected branch offsets from the compiler's table relocations", '(addend minus slot offset). It checks all 91 destinations relative to each', 'function start and rejects a one-bit mutation in every slot separately.', 'The starts of equivalent tables are not uniquely constrained by this test.', 'comparison.json includes the target table bytes and decoded offsets.', 'No data bytes receive registry credit. The helper addresses identify', 'existing dependencies. This comparison does not independently rebuild', 'their transitive calls or prove the producing deserializers equivalent.', '', '## Seven hybrid map results', '', 'The third increment compares seven more rust-core Result drops. For the', 'combined packet, 22/22 FDEs qualify by relocation (3,065 bytes, 2,714 raw', 'bytes equal, 2,673/2,673 equal outside the 98 fields). There are zero', 'whole-body raw matches. The seven tree helpers below already have registry', 'entries and receive no new credit.', '', '| Start | End exclusive | Direct call | Row bytes | Tree drop |', '| --- | --- | --- | ---: | --- |', '| 0x300fee0 | 0x300ff4b | 0x32bf6e8 | 33 | 0x39310d0 |', '| 0x3017910 | 0x3017975 | 0x30dab28 | 32 | 0x392cc20 |', '| 0x30179d0 | 0x3017a35 | 0x30cf588 | 56 | 0x3932310 |', '| 0x3017de0 | 0x3017e45 | 0x32a98c8 | 16 | 0x3933a30 |', '| 0x301b260 | 0x301b2c9 | 0x318b3b8 | 40 | 0x392e6b0 |', '| 0x301b3f0 | 0x301b455 | 0x32b7c58 | 56 | 0x3933d10 |', '| 0x301f840 | 0x301f8a9 | 0x316b468 | 96 | 0x392d320 |', '', 'On success the capacity word at +8 selects between deallocation at', 'capacity times stride and dropping the tree at +16 (signed minimum).', 'This is consistent with the L1Map representation in src/node115-base/src/l1_map.rs.', 'maps.rs instantiates a two-way enum with VecDeque and BTreeMap and uses', 'representative types inferred from the stride and the registered tree drops.', 'The actual K and V are unresolved, especially for the zero-sized key model.', '', 'check.py builds maps.rs with 16 codegen units for the callers and 2 for', 'independent helper checking. With 16 the nearest helper bodies had 14', 'non-relocation differences each, including reordered moves. At 2 each', "caller relocation's exact mangled BTreeMap Drop symbol yields a full", 'helper FDE match outside relocation fields. The checker requires exactly', 'one qualifying helper per destination. The 56-byte pair has identical', 'unlinked caller bytes but distinct symbols, tree relocations and tables.', 'Swapping their helpers fails. Each extent is registered once. As above,', 'the seven new tables have all 49 branch destinations checked and mutated.', '', 'Helper references resolve to sized free, the unwrap_failed slot 0x64df830', '(relative to 0x1680c10), and the panic Location at 0x646ebc0. Both the', 'object and node give the same 95-byte rustc path ending in', 'alloc/src/collections/btree/navigate.rs, line 600 column 48. The 16-unit', "probe's io::Error drop is 173 bytes against 209 at 0x3025e80. That existing", 'registry attribution is used only to check the branch destination.', 'A single linked build matching every dependency and unwind record remains open.', '', '## Result cleanup with unwinding element drops', '', 'Two more empty-attribution rust-core extents from snapshot 3, compared', 'against the same node #115 digest. Reference checkout 8ddf82bc5c.', 'Use the reproduction commands above. The checker now also compiles fall.rs', 'under the same profile and checks both new FDE programs and LSDAs.', '', '| ELF VA range | Direct call | Jump table | Element drop | LSDA | Raw equal | Outside relocations |', '| --- | --- | --- | --- | --- | ---: | ---: |', '| 0x30186b0–0x30187c4 | 0x2f73605 | 0x657ec8 | 0x3d83020 | 0x298d3c | 248/276 | 244/244 |', '| 0x3019210–0x301930d | 0x30db2b0 | 0x657f70 | 0x3d838a0 | 0x298e20 | 225/253 | 221/221 |', '', 'The incoming calls are in the registered rmp-serde deserializer functions', 'at 0x2f72ba0 and 0x30dab80. Both callees handle tag 9 by walking a vector.', 'Normal and landing-pad paths call the same element drop, with advances of', '288 and 104 bytes respectively. Both release nonempty allocations through', "the sized-free slot. Each probe's two element relocations name one exact", 'drop symbol. The seven error-table offsets, io::Error tail branch and', 'sized-free slot are checked as above. The remaining fields select', '_Unwind_Resume at 0x63f0a50 (PLT jump through JUMP_SLOT 0x64ee178) and', 'panic_in_cleanup (GOT 0x64df4c0, relative addend 0x1680cab).', 'All 16 compiler relocation fields are four bytes wide with addend -4.', '', 'For each object the two PC32 relocations in .rela.eh_frame identify the', 'function and its exception table. Both 32-byte tables match in full.', 'The 128-byte FDEs agree on length, range, augmentation length and every', 'CFI byte. comparison.json retains both FDEs. The CIE pointer, function PC', 'and LSDA pointer differ with placement. CIE and personality closure remain', 'open. No unwind bytes count as code.', '', 'Small models two hybrid maps at +8 and +40, each with a 96-byte row,', 'consistent with RE-008-alt-vote-trackers. Its 159-byte drop has the same', "unlinked body hash as that packet's 0x3d838a0 candidate. The checker", 'independently compares the helper and all seven destinations including', 'two tree calls to 0x3932fd0 and landing-pad cleanup at 0x3d845d0. Large models two', '136-byte-row maps at +168 and +200, a 112-byte-row map at +232 and a', "vector of 272-byte entries at +128. The target's two index-map cleanups", "are outside the model. Large's drop measures 1,785 bytes against 776 at", '0x3d83020. The caller match establishes stride, cleanup protocol and', 'branch destinations. It leaves original field types and helper identity', 'open. Neither element drop gets registry credit here.', '', 'The packet now covers 24/24 relocation-qualified FDEs with 3,187/3,594', 'raw bytes equal, 3,138/3,138 outside relocation fields and zero whole', 'raw matches. No acceptance gate changes. Next check the exact index-map', 'layout at +56 against 0x3d90bd0 and the paired map drops in 0x3d83020.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def digest(data):
    return sha256(data).hexdigest()


def frame_record(data, offset):
    size, = struct.unpack_from('<I', data, offset)
    return data[offset:offset+4+size]


def object_unwind(elf, symbol):
    # Relocations at FDE+8 and FDE+17 associate code and LSDA respectively.
    rel = elf.get_section_by_name('.rela.eh_frame')
    symbols = elf.get_section(rel['sh_link'])
    links = {r['r_offset']: r for r in rel.iter_relocations()}
    pos, = [i for i, r in links.items()
            if symbols.get_symbol(r['r_info_sym'])['st_shndx'] == symbol['st_shndx']]
    for offset in (pos, pos+9):
        assert (links[offset]['r_info_type'], links[offset]['r_addend']) == (2, 0)
    unwind = elf.get_section_by_name('.eh_frame').data()
    fde = frame_record(unwind, pos-8)
    assert struct.unpack_from('<IB', fde, 12) == (symbol['st_size'], 4)
    table = elf.get_section(symbols.get_symbol(links[pos+9]['r_info_sym'])['st_shndx'])
    assert table.name == '.gcc_except_table.' + symbol.name
    assert elf.get_section_by_name('.rela' + table.name) is None
    return dict(fde_hex=fde.hex(), lsda_hex=table.data().hex())


def check_unwind(data, elf, frame, compiled):
    target = frame_record(data, frame['fde'])
    obj = bytes.fromhex(compiled['fde_hex'])
    assert target[:4] == obj[:4] and target[12:17] == obj[12:17]
    assert target[21:] == obj[21:]  # all CFI bytes, including padding
    table = bytes.fromhex(compiled['lsda_hex'])
    offset, = elf.address_offsets(frame['lsda'], len(table))
    assert data[offset:offset+len(table)] == table
    return dict(**compiled, target_fde_hex=target.hex())


def check_unwind_slots(elf, data, relative):
    assert relative[0x64df4c0] == 0x1680cab
    offset, = elf.address_offsets(0x63f0a50, 6)
    assert data[offset:offset+2] == b'\xff\x25'
    slot = 0x63f0a56 + struct.unpack_from('<i', data, offset+2)[0]
    assert slot == 0x64ee178
    rel = elf.get_section_by_name('.rela.plt')
    r, = [r for r in rel.iter_relocations() if r['r_offset'] == slot]
    assert (r['r_info_type'], r['r_addend']) == (7, 0)
    assert elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name == '_Unwind_Resume'


def compile_probe(out):
    rust = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
            '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(rust + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    for src in ('layout.rs', 'result.rs', 'maps.rs', 'fall.rs'):
        subprocess.run(rust + ['--extern', f'jem_abi={out}/libjem_abi.rlib', '-Clto=thin',
                           '-Ccodegen-units=16', '--emit=obj', P / src], check=True)
    helpers = {}
    aux = out / 'aux'
    aux.mkdir()
    subprocess.run(rust[:-1] + [aux, '--extern', f'jem_abi={out}/libjem_abi.rlib',
                    '-Clto=thin', '-Ccodegen-units=2', '--emit=obj', P/'maps.rs'], check=True)
    for path in aux.glob('maps.maps*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or 'BTreeMap' not in sym.name or '4drop' not in sym.name:
                continue
            sec = elf.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
            rel = elf.get_section_by_name('.rela' + sec.name)
            refs = []
            for r in rel.iter_relocations():
                dest = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                kind = r['r_info_type']
                assert r['r_addend'] == -4
                if kind == 9:
                    expected = {'_rjem_je_sdallocx': 0x64df4a0,
                                '_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed': 0x64df830}[dest.name]
                else:
                    assert kind == 2
                    expected = 0x646ebc0
                    loc = elf.get_section(dest['st_shndx'])
                    assert struct.unpack('<QQII', loc.data()) == (0, 95, 600, 48)
                    links = elf.get_section_by_name('.rela' + loc.name)
                    link, = links.iter_relocations()
                    assert link['r_offset'] == 0 and link['r_info_type'] == 1
                    string = elf.get_section(links['sh_link']).get_symbol(link['r_info_sym'])
                    start = link['r_addend'] + string['st_value']
                    assert elf.get_section(string['st_shndx']).data()[start:start+95] == NAV
                refs.append(dict(offset=r['r_offset'], type=kind, addend=-4, expected=expected))
            helpers[sym.name] = (sec.data(), refs)
    functions, unwind, elements = {}, {}, {}
    for path in out.glob('*.rcgu.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            if symbol['st_info']['type'] != 'STT_FUNC' or not symbol['st_size']:
                continue
            if path.name.startswith('fall.') and 'core..result..Result' not in symbol.name:
                if 'drop_in_place$LT$fall..' in symbol.name and '.llvm.' in symbol.name:
                    section = elf.get_section(symbol['st_shndx'])
                    assert symbol['st_value'] == 0 and symbol['st_size'] == section.data_size
                    refs = []
                    if 'fall..Small' in symbol.name:
                        rel = elf.get_section_by_name('.rela' + section.name)
                        for r in rel.iter_relocations():
                            name = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name
                            if 'btree..map..BTreeMap' in name and '4drop' in name:
                                kind, expected = 4, 0x3932fd0
                            elif 'drop_in_place$LT$fall..Hybrid' in name:
                                kind, expected = 4, 0x3d845d0
                            else:
                                kind, expected = {
                                    '_rjem_je_sdallocx': (9, 0x64df4a0),
                                    '_Unwind_Resume': (4, 0x63f0a50),
                                    '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup':
                                        (9, 0x64df4c0),
                                }[name]
                            assert (r['r_info_type'], r['r_addend']) == (kind, -4)
                            refs.append(dict(offset=r['r_offset'], type=kind, addend=-4,
                                             symbol=name, expected=expected))
                    elements[symbol.name] = (section.data(), section.name, refs)
                continue
            if path.name.startswith(('result.', 'maps.')) and 'core..result..Result' not in symbol.name:
                continue
            section = elf.get_section(symbol['st_shndx'])
            if not any(tag in symbol.name and symbol['st_size'] == size
                       for _, size, _, tag, _, _ in CASES):
                continue
            assert symbol['st_value'] == 0 and symbol['st_size'] == section.data_size
            rel = elf.get_section_by_name('.rela' + section.name)
            refs = []
            for r in rel.iter_relocations():
                dest = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                name = dest.name or elf.get_section(dest['st_shndx']).name
                kind = r['r_info_type']
                assert r['r_addend'] == -4
                ref = dict(offset=r['r_offset'], type=kind, addend=-4, symbol=name)
                if kind == 9:
                    ref['expected'] = {
                        '_rjem_je_sdallocx': 0x64df4a0,
                        '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup': 0x64df4c0,
                    }[name]
                elif kind == 4 and name == '_Unwind_Resume':
                    ref['expected'] = 0x63f0a50
                elif kind == 4 and 'drop_in_place$LT$fall..' in name:
                    ref['element'] = True
                elif kind == 4 and name in helpers:
                    ref['tree'] = True
                elif kind == 4:
                    assert 'drop_in_place$LT$std..io..error..Error$GT$' in name
                    ref['expected'] = 0x3025e80
                else:
                    assert kind == 2 and name == '.rodata.' + symbol.name
                    table = elf.get_section(dest['st_shndx'])
                    assert table.data_size == 28
                    links = elf.get_section_by_name('.rela' + name)
                    offsets = []
                    for link in links.iter_relocations():
                        text = elf.get_section(links['sh_link']).get_symbol(link['r_info_sym'])
                        assert text['st_shndx'] == symbol['st_shndx'] and link['r_info_type'] == 2
                        assert link['r_offset'] == 4 * len(offsets)
                        offsets.append(link['r_addend'] - link['r_offset'])
                    assert len(offsets) == 7 and all(0 <= o < section.data_size for o in offsets)
                    ref['case_offsets'] = offsets
                refs.append(ref)
            if path.name.startswith('fall.'):
                unwind[symbol.name] = object_unwind(elf, symbol)
            assert symbol.name not in functions
            functions[symbol.name] = (section.data(), refs)
    return functions, helpers, unwind, elements


def qualified(va, body, target, refs):
    if len(target) != len(body) or not bp.compare(body, target, refs)['relocation_qualified']:
        return False
    return all(destination(va, target, r) == r['expected'] for r in refs)


def destination(va, body, ref):
    pos = ref['offset']
    return va + pos + 4 + struct.unpack_from('<i', body, pos)[0]


def table_matches(data, table, va, offsets):
    return [table + delta - va for delta in struct.unpack_from('<7i', data)] == offsets


NAV = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr'] - text['sh_offset'] == 4096
    got = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_offset'] == 0x64df4a0]
    assert len(got) == 1 and (got[0]['r_info_type'], got[0]['r_addend']) == (8, 0x635de30)
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}
    check_unwind_slots(elf, data, relative)
    assert relative[0x64df830] == 0x1680c10 and relative[0x646ebc0] == 0x43a956
    assert data[0x43a956:0x43a956+95] == NAV
    loc = elf.get_section_by_name('.data.rel.ro')
    assert struct.unpack_from('<QQII', loc.data(), 0x646ebc0-loc['sh_addr']) == (0, 95, 600, 48)
    fdes = eh_frame_records(data)[1]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        a, b = Path(tmp)/'a', Path(tmp)/'b'
        a.mkdir()
        b.mkdir()
        funcs, helpers, unwind, elements = compile_probe(a)
        assert (funcs, helpers, unwind, elements) == compile_probe(b)
    records, blob = [], b''
    for va, n, call, tag, owner, label in CASES:
        frame, = [f for f in fdes if f['start'] == va]
        assert frame['end'] == va+n and (frame['lsda'] is not None) == (va in ELEMENTS)
        caller, = [f for f in fdes if f['start'] <= call < f['end']]
        code = data[caller['start']-4096:caller['end']-4096]
        xref, = [i for i in md.disasm(code, caller['start']) if i.address == call]
        assert (xref.mnemonic, xref.op_str) == ('call', hex(va))
        captured = data[va-4096:va-4096+n]
        (symbol, (body, refs)), = [(k, v) for k, v in funcs.items()
                                    if tag in k and len(v[0]) == n]
        if va in {row[0] for row in RESULTS}:
            table_ref, = [r for r in refs if r['type'] == 2]
            expected_calls = 4 if va in ELEMENTS else 1 + int(va in TREE)
            assert sum(r['type'] == 4 for r in refs) == expected_calls
            if va in ELEMENTS:
                element_refs = [r for r in refs if r.get('element')]
                assert len(element_refs) == 2
                name, = {r['symbol'] for r in element_refs}
                assert tag in name
                addr = ELEMENTS[va]
                helper, = [f for f in fdes if f['start'] == addr]
                hbody, section, hrefs = elements[name]
                target = data[addr-4096:helper['end']-4096]
                if addr == 0x3d838a0:
                    assert len(hrefs) == 7 and qualified(addr, hbody, target, hrefs)
                    element_refs[0].update(helper_relocations=hrefs,
                                           helper_comparison=bp.compare(hbody, target, hrefs))
                else:
                    assert (len(hbody), len(target)) == (1785, 776)
                for r in element_refs:
                    r.update(expected=addr)
                element_refs[0].update(helper_fde=helper, helper_section=section,
                                       probe_length=len(hbody), probe_sha256=digest(hbody))
            if va in TREE:
                tree_ref, = [r for r in refs if r.get('tree')]
                dest = TREE[va]
                hbody, hrefs = helpers[tree_ref['symbol']]
                helper, = [f for f in fdes if f['start'] == dest]
                target = data[dest-4096:helper['end']-4096]
                assert qualified(dest, hbody, target, hrefs)
                # A different specialization is not interchangeable, even at equal stride.
                assert sum(qualified(dest, other, target, rels)
                           for other, rels in helpers.values()) == 1
                tree_ref.update(expected=dest, helper_sha256=digest(hbody), helper_fde=helper,
                                helper_relocations=hrefs, helper_comparison=bp.compare(hbody, target, hrefs))
            table = destination(va, captured, table_ref)
            ro = elf.get_section_by_name('.rodata')
            assert ro['sh_addr'] <= table <= ro['sh_addr'] + ro.data_size - 28
            offset = table - ro['sh_addr'] + ro['sh_offset']
            raw = data[offset:offset+28]
            offsets = table_ref['case_offsets']
            assert table_matches(raw, table, va, offsets)
            for index in range(7):
                bad = bytearray(raw)
                bad[4*index] ^= 1
                assert not table_matches(bad, table, va, offsets)
            table_ref.update(expected=table, table_hex=raw.hex())
        assert refs and qualified(va, body, captured, refs)
        assert not qualified(va, body, captured[:-1], refs)
        for pos in [0] + [r['offset'] for r in refs]:
            corrupt = bytearray(captured)
            corrupt[pos] ^= 1
            assert not qualified(va, body, corrupt, refs)
        records.append(dict(start=va, end=va+n, fde=frame, caller=caller, site=hex(call),
                            call_hex=xref.bytes.hex(), dependency=owner, label=label,
                            symbol=symbol, source_offset=len(blob), source_body_sha256=digest(body),
                            target_body_sha256=digest(captured), relocations=refs,
                            comparison=bp.compare(body, captured, refs)))
        if va in ELEMENTS:
            records[-1]['unwind'] = check_unwind(data, elf, frame, unwind[symbol])
        blob += body
    return dict(target_sha256=SHA, got='0x64df4a0', relative='0x635de30',
                fall_sha256=digest((P/'fall.rs').read_bytes()),
                maps_sha256=digest((P/'maps.rs').read_bytes()),
                result_sha256=digest((P/'result.rs').read_bytes()),
                abi_sha256=digest(ABI.read_bytes()), layout_sha256=digest((P/'layout.rs').read_bytes()),
                records=records, totals=bp.summarize([r['comparison'] for r in records])), blob


def register(doc, files):
    evidence = str(P / 'comparison.json')
    windows = []
    for i, r in enumerate(doc['records']):
        va = r['start']
        if va in (0x2e4ba50, 0x3d00480):  # Credited by the exact-copies shard.
            continue
        windows.append(dict(
            id=f'node115-residual-collection-{va:x}', label=f"{r['label']} ({va:#x})",
            component='foundation', dependency=r['dependency'], target='node115',
            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot with layout stand-ins',
            boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    for old in bp.load_registry(Path.cwd())['windows']:
        for w in windows:
            if old['target'] == 'node115' and old['start'] < w['end'] and w['start'] < old['end']:
                assert old['id'] == w['id']
    for dep in ('rust-alloc', 'rust-core'):
        group = [w for w in windows if w['dependency'] == dep]
        if not group:
            continue
        upsert_windows(group, shard=f"research/byte-windows/dep-{dep}-02.json",
                       evidence={str(path): digest(data) for path, data in files.items()})


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        for path, data in files.items():
            path.write_bytes(data)
        register(doc, files)
    else:
        for path, data in files.items():
            assert path.read_bytes() == data
    print(doc['totals'], 'two builds equal, corruption and short extent rejected')
