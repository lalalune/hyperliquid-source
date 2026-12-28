"""RE-001 #3929. Verify complete pretty JSON trigger and order writers on Linux node 115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = P.parent
ORDER = BASE/'RE-001-node115-residual-untriggered'
common = runpy.run_path(str(ORDER/'check.py'))
bp, lib, digest, SHA = (common[k] for k in ('bp', 'lib', 'digest', 'SHA'))
TWAP = BASE/'RE-006-node115-orderbook-twap-writers'
objects = runpy.run_path(str(TWAP/'objects.py'))['objects']
CASES = [('Perp', 0x38c8840, 0x38c9dd0, 0x38c9efa, 0x38ca540, 0x462cd90, 0x462d14d),
         ('Spot', 0x38c8aa0, 0x38c8d00, 0x38c8e2a, 0x38ca280, 0x4612890, 0x4612c4d)]
STATES = [('Perp', 0x38c6a20, 821, 0x38ca540, 0x4605ea0, 0x460625d),
          ('Spot', 0x38c6fc0, 840, 0x38ca280, 0x4604d40, 0x46050fd)]
SLICES = [('Perp', 0x2d29d10, 0x2d2b240, 0x2d2b36a, 0x2d2ba60, 0x2520f40, 0x252133d),
          ('Spot', 0x2d29f70, 0x2d2a970, 0x2d2aa9a, 0x2d2b7f0, 0x2557910, 0x2557d0d)]
# Corresponding destinations in the two groups. Keep independent RELAs
# and confirm every destination against the instructions of each body.
EARLY = {
    0x7a045e: 0x6168d1, 0x7a0641: 0x6169c9, 0x4649840: 0x25a2440,
    0x464a3c0: 0x258e760, 0x43bd910: 0x231e050, 0x646ed90: 0x6452d78,
    0x646ed78: 0x6452d60, 0x7a03fe: 0x6168cc, 0x7a0400: 0x6168cd,
    0x7a03ff: 0x616834, 0x7a151b: 0x616c4a, 0x4713ba0: 0x26077c0,
    0x3ee7590: 0x2630fd0, 0x4648c20: 0x2590810, 0x3918430: 0x2e46cf0,
    0x7db8e6: 0x5f2167, 0x6493ad0: 0x6433bb0, 0x6493ab8: 0x6433b98,
    0x46708b0: 0x25bf330, 0x7c1933: 0x5f3cbb,
}
SLOTS = {0x64df508: (6, 0, 'memcpy'), 0x64e0b08: (8, 0x5c54800, ''),
         0x64df520: (8, 0x1681da0, ''), 0x64df848: (8, 0x1681e40, ''),
         0x64e4d08: (8, 0x2eabb50, ''), 0x64df730: (8, 0x1680e60, '')}
LOCATIONS = {0x646ed90: (2022, 9), 0x646ed78: (2032, 9), 0x6493ad0: (664, 42), 0x6493ab8: (641, 42)}
LOCATIONS.update({EARLY[a]: coord for a, coord in LOCATIONS.items()})
RESERVE = (4, 'do_reserve_and_handle', 0x43bd910)
EDGES = [(2, 'a', 0x7a045e), (4, 'serialize_entry', 0x4649840),
         (2, 'p', 0x7a0641), (4, 'serialize_entry', 0x464a3c0),
         (9, 'memcpy', 0x64df508), RESERVE, (9, 'Error6syntax', 0x64e0b08),
         RESERVE, RESERVE, RESERVE, (2, 'location', 0x646ed90),
         (9, 'panic_const_add_overflow', 0x64df520), (2, 'location', 0x646ed78),
         (9, 'panic_const_sub_overflow', 0x64df848)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 • TWAP triggers and orders in pretty JSON', '', 'Orderbook, Linux x86-64 node #115, ELF SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 2de79fe31a. Do the four unassigned 595-byte writers and their', '656-byte callers match the MessagePack trigger layout in the MIT', '[RE-006 harness](../RE-006-node115-orderbook-twap-writers/README.md)?', '', '## Reproduce', '', 'From the repository root with an unused two-level work directory, Linux', 'x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33,', 'Capstone 5.0.7. Static only. Neither target nor probe executable runs.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-twap-json', 'bash "$p/build.sh" work/json12', 'bash "$p/orders.sh" work/json12', 'bash "$p/slices.sh" work/json12', 'bash "$p/states.sh" work/json12', 'python3 "$p/check.py" work/json12', '(cd "$p" && sha256sum -c MANIFEST.sha256)', '```', '', 'Append `--register` to the Python command to replay the fp-orderbook', 'shard update, then run `make catalogue`. The original Cargo.lock and', 'release profile are used offline (optimization 3, overflow checks, ThinLTO,', '16 CGUs). The copied harness instantiates serde_json::to_vec_pretty,', 'retains just one order market at a time and also instantiates Vec<u64>', 'reserve to retain alignment and size arguments. The trigger build script records', 'the metadata and inline threshold (125). These are probe choices.', 'With the reserve root and default inlining, the inner writer was 667 bytes.', 'Without the reserve root, threshold 125 gave 535 bytes and omitted size and', 'alignment arguments at four calls. No dependency sources were edited.', '', 'The order builds start from those same copied harnesses. orders.sh', 'replaces only the TwapOrder definition and derives with order.rs, adds', 'an EventTime root and uses default inlining. Deriving all four fields', 'gave a 759-byte writer with T inlined. The independent implementation', 'uses SerializeStruct and a non-inlined timestamp field. EventTime', 'supplies a variable key to preserve the pointer and length ABI.', 'The two probe families vary inlining independently.', '', 'The borrowed slice build repeats both paths with an independent Cargo', 'target per pass. Its root serializes a borrowed slice of pairs instead', 'of an owned Vec. The choice is a probe for distinct caller contexts.', 'It does not identify which collection the original caller used. All eight', 'symbols must be distinct, including across groups. The two sets each', 'contain two machine-code shapes before linking. We count only distinct', 'target FDEs, once each.', '', '## Evidence', '', 'All coordinates are ELF VAs. Each interval is a complete .eh_frame FDE,', 'with no LSDA and an empty attribution in the S3 ledger. The .text file', 'offset is VA minus 0x1000. The table gives two successive direct calls.', '', '| Sequence call | Order writer | Trigger call | Trigger interval | Spec call destination |', '| --- | --- | --- | --- | --- |', '| 0x462d14d | 0x38c9dd0 | 0x38c9efa | [0x38c8840,0x38c8a93) | 0x38ca540 |', '| 0x4612c4d | 0x38c8d00 | 0x38c8e2a | [0x38c8aa0,0x38c8cf3) | 0x38ca280 |', '| 0x252133d | 0x2d2b240 | 0x2d2b36a | [0x2d29d10,0x2d29f63) | 0x2d2ba60 |', '| 0x2557d0d | 0x2d2a970 | 0x2d2aa9a | [0x2d29f70,0x2d2a1c3) | 0x2d2b7f0 |', '', 'The first two 656-byte callers use u, t, s, T in order. They pass the address', 'at +0x40 to 0x3ee7590 with a 42-byte output buffer and length 20,', 'the base pointer to the trigger, +0x10 to the spec and +0x38 for T.', 'The trigger tests the byte at +8 before calling 0x4649840 on key a', '(0x7a045e). The false branch skips a. Both paths reach the p field at', '0x7a0641 via 0x464a3c0 with the base address, barring errors. This helper', 'loads the first word for decimal conversion at 0x3d169d0. The formatter', 'uses serde_json/src/ser.rs Locations 2022:9 and 2032:9 on checked', 'indentation changes. Source and target path prefixes differ.', '', 'The other two callers have the same four keys at 0x6168cc, 0x6168cd,', '0x616834 and 0x616c4a. They call the 20-byte hex writer at 0x2630fd0.', 'The trigger uses a at 0x6168d1 with 0x25a2440 and p at 0x6169c9 with', '0x258e760. The spec calls at +0xd4 lead through 0x2590000 and 0x25b0f10', 'to decimal writers 0x243c060 and 0x2e06970 backed by decimal pairs at', '0x5ee1da and 0x616eed. The 613-byte specs differ from the 696-byte', 'specs in the first group. No cross-group helper identity is assumed.', '', '## Comparison and limits', '', 'The evidence supports TwapInner<M> with a default-skipped boolean and a', 'u64 price newtype. Names and market assignment are inferred. Either market', 'can generate either body. Each of two clean builds per market produced', 'the same unlinked section and RELAs. Separate market roots give different', 'symbols and equal source bodies. Within a group the two trigger writers', 'have identical resolved destinations. Each', 'disjoint target counts once. comparison.json retains the original hashes,', 'call bytes, CFI, symbol bindings, mismatches and controls. bodies.bin', 'holds all eight compiler sections.', '', 'In the first group each trigger writer has 545/595 raw-equal bytes and 539/539 equal outside 14', 'four-byte PC32, PLT32 or GOTPCREL fields (addend −4). Both qualify, zero', 'raw bodies. The checker verifies all destinations, dynamic slots, field', 'names and Location coordinates. It rejects truncation, swapping placed', 'bodies and a flipped bit at each byte. CFI matches except for the CIE', 'pointer and start displacement. The boolean entry helper also matches', '263/263 outside RELAs. It receives no additional credit.', '', 'The p entry helper is 142 bytes versus 252, and the trigger probes yield', '334-byte order writers versus 656. Each independent order build matches', '584/656 raw bytes and 572/572 outside 21 four-byte relocations of the same', 'kinds. The 0x38c8d00 source FDE has four extra trailing DW_CFA_nop bytes', 'and a corresponding length difference. Its CFI instructions otherwise', 'agree after the two placement fields. Both FDEs are retained in full.', 'Across these four windows 2,258/2,502 bytes agree raw, 2,222/2,222 outside', '70 RELAs. No helper windows or padding are credited.', '', 'The two order sections agree in bytes and differ in destination only for', 'the trigger and spec calls. At spec offset +0x114 the asset writers', '0x4504e20 and 0x37be790 use distinct 200-byte tables at 0x7d3cd3 and', '0x7a1643, both containing decimal pairs 00 through 99. Neither table', 'distinguishes the market. We associate the order probes with the same', 'market hypotheses as the trigger probes. The out-of-line T writer calls', '0x4648c20 in the target. The adapter itself has 273 bytes versus 258.', 'The spec has 872 versus 696, and the trigger in these builds has 667', 'versus 595. The key, hex and end helpers qualify respectively at 480/480,', '232/232 and 306/306 outside their own relocations.', '', 'In the second group the trigger and order raw counts are 539/595 and', '575/656 respectively per market. The same unmasked counts, CFI checks', 'and helper controls pass. The price entry for the Perp probe has an ELF', 'alias recorded against its complete compiler section. The order probes', 'produce 872-byte specs against 613 and 273-byte T helpers against 258 at', '0x2590810. The smaller-trigger builds still produce 334-byte orders.', 'Across the eight FDEs 4,486/5,004 bytes agree raw, 4,444/4,444 outside', '140 RELAs. All eight qualify, zero raw bodies. Each market and group', 'uses its own recorded STT_FUNC, helper bindings and negative controls.', '', 'Exact types, transitive helpers, data and unwind placement and whole-ELF', 'identity remain open. No gate change. Next reproduce the 258-byte T entry', 'with the decimal writer at 0x46ef580.', '', '## State writers sharing the same specification callees', '', 'The same packet also measures two separate state writers on the first', 'group of spec calls. The preceding counts exclude these two. states.sh', 'reuses the copied MIT harness and changes the state root to the generic', 'JSON writer in state.rs. Field names are observed, Rust names inferred.', '', '| Direct call | State FDE | Spec | E path | Raw equal | Outside RELA |', '| --- | --- | --- | --- | --- | --- |', '| 0x460625d | [0x38c6a20,0x38c6d55) | 0x38ca540 | 0x39182f0 | 729/821 | 713/713 |', '| 0x46050fd | [0x38c6fc0,0x38c7308) | 0x38ca280 | 0x4649110 | 744/840 | 728/728 |', '', 'Each writes u from +0x54, s at the base, t from +0x28, n from +0x48,', 'e from +0x30, E from +0x38 and S from +0x40. In the shorter body', '0x39182f0 loads E at 0x7a0456 and jumps to 0x4649110. In the longer', 'body the caller passes E directly. The compiler probe retains field', 'function pointers to keep borrowed arguments, distinguishes Map and', 'RawValue in the S adapter and uses the same dispatch for the variable', 'E case. Its u64 at +0x28 does not distinguish usize on this ABI.', 'With the functions internalized the compiler passed values instead', 'of references (818 and 837 bytes). Writing the two variable field', 'dispatches directly in the state writer gave 840 bytes but two unmasked', 'differences in the comparison and branch on the Compound discriminant.', '', 'Both state writers have equal CFI outside placement fields, no LSDA and', 'the same mutation and short-input checks. The key, hex and finish controls', 'qualify outside relocations. The spec, t/S, n, e and fixed E helpers', 'measure 872/696, 273/258, 306/323, 264/251 and 193/55 source/target', 'bytes. In the longer build LLVM aliases the e and E adapters at one', '264-byte section. The target calls distinct 251- and 252-byte helpers.', 'This is a helper gap. No such alias receives byte credit.', '', 'All ten measured FDEs total 6,665 bytes, 5,959 raw-equal and 5,885/5,885', 'equal outside 195 relocation fields. Zero raw bodies. No component gate', 'changes. Next resolve the distinct e and E numeric helper bindings.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['115ec412a6897fea50b0b910da2cd36c94a727078a3b2dd763d5e1533177e208  README.md', '153595d2ecce863b008983b187517027be1757a969bb22b3ecacb4f76d598084  build.sh', 'b2915da3b00fc043dcbd662549dfe799b203b2edd5f30e029c117469e88d6c92  orders.sh', '268be1f418706d7163058e2263a76186b728794c3cb38efb7505c5bbf4ea3dc9  order.rs', '40ff9aeefa9ea6d148ae4b8c8e4f5fbbeaa7824648eb570d95d3b1a3b10be726  slices.sh', '5c022c8f9fcc24c65f2a04a5c771c61804f11a27a9d047628fd6ad13b465f70f  states.sh', '5e8e80c20bc30af30dc3f03a94ebe18e5a55b8c91fa8620814a1df9a8a19f474  roots.rs', '9db4827c779ef4c7c8f948f2fb033024ec5dd58e8e4ee2393f33193a2790df0c  state.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'cae39309f04bd8f132a2977eea6d6563d418710b05bcebf12fbe24c0c49b2c84  bodies.bin', '12331c51d2f0465b8638b0055862f940c491dd94d543407ad6b477e77dc504f9  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def cfi(pair, data, frame):
    e, s = pair
    rel = e.get_section_by_name('.rela.eh_frame')
    r, = [r for r in rel.iter_relocations() if
          e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])['st_shndx'] == s['st_shndx']]
    assert (r['r_info_type'], r['r_addend']) == (2, 0)
    obj = lib['frame_record'](e.get_section_by_name('.eh_frame').data(), r['r_offset']-8)
    node = lib['frame_record'](data, frame['fde'])
    # Account only for final DW_CFA_nop padding after the last nonzero opcode.
    padding = len(obj)-len(node)
    assert padding in (-4, 0, 4) and not frame.get('lsda')
    assert obj[12:] + bytes(max(0, -padding)) == node[12:] + bytes(max(0, padding))
    return dict(source=obj.hex(), target=node.hex(), source_extra_nops=padding)


def location(elf, symbol, coord):
    syms = elf.get_section_by_name('.symtab')
    s, = syms.get_symbol_by_name(symbol)
    sec = elf.get_section(s['st_shndx'])
    assert s['st_value'] == 0 and s['st_size'] == 24
    ptr, size, line, col = struct.unpack('<QQII', sec.data())
    assert ptr == 0 and (line, col) == coord
    r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
    assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0)
    path = syms.get_symbol(r['r_info_sym'])
    start = path['st_value']
    name = elf.get_section(path['st_shndx']).data()[start:start+size]
    assert name.endswith(b'serde_json-1.0.154/src/ser.rs')


def measure(folder, case, data, frames, offset, outer):
    state = case in STATES
    if state:
        market, va, length, spec, seq, seq_site = case
        caller, site = va, None
    else:
        market, va, caller, site, spec, seq, seq_site = case
    early = case in SLICES

    def dest_for(a):
        return EARLY.get(a, a) if early else a

    files = sorted((folder/'target/release/deps').glob('named-*.rcgu.o'))
    objs = objects(files)
    pairs, constants, aliases = {}, {}, {}
    for path in files:
        if '.named.' not in path.name:
            continue
        e = ELFFile(io.BytesIO(path.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_size'] and s['st_info']['type'] == 'STT_FUNC' and s.name not in objs:
                section = e.get_section(s['st_shndx'])
                if section.name.startswith('.text.') and s['st_size'] == section.data_size:
                    assert s['st_value'] == 0
                    aliases[s.name] = section.name[6:]
            if s.name.startswith('anon.') and s['st_size']:
                constants[s.name] = e, s
            if s['st_size'] and ('9serialize17' in s.name or '11write_state' in s.name) and 'orderbook_twap_writers' in s.name:
                for tag in ('TwapInner', 'TwapOrder', '11write_state'):
                    if tag in s.name and s['st_info']['type'] == 'STT_FUNC':
                        assert tag not in pairs
                        pairs[tag] = e, s

    def code(addr):
        return data[addr-4096:frames[addr]['end']-4096]

    def decode(addr):
        ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code(addr), addr))
        assert ins[-1].address+ins[-1].size == frames[addr]['end']
        return ins

    def direct(addr, where, dest):
        i, = [i for i in decode(addr) if i.address == where]
        assert (i.mnemonic, i.op_str) == ('call', hex(dest))
        return i.bytes.hex()

    if early:
        asset = 0x2590000 if spec == 0x2d2ba60 else 0x25b0f10
        asset_site = direct(spec, spec+0xd4, asset)
        decimal = 0x243c060 if asset == 0x2590000 else 0x2e06970
        direct(asset, asset+0x4f, decimal)
        table = 0x5ee1da if asset == 0x2590000 else 0x616eed
        load_at = decimal+0x22
    else:
        asset = 0x4504e20 if spec == 0x38ca540 else 0x37be790
        asset_site = direct(spec, spec+0x114, asset)
        table = 0x7d3cd3 if asset == 0x4504e20 else 0x7a1643
        decimal = asset
        load_at = asset+0x30
    load, = [i for i in decode(decimal) if i.address == load_at]
    assert load.mnemonic == 'lea' and 'rip' in load.op_str
    assert load.address+load.size+int.from_bytes(load.bytes[-4:], 'little', signed=True) == table
    assert data[table:table+200] == b''.join(f'{n:02}'.encode() for n in range(100))
    chain = [direct(seq, seq_site, caller)]
    if not state:
        chain.append(direct(caller, site, va))
    calls = [int(i.op_str, 16) for i in decode(caller)
             if i.mnemonic == 'call' and i.op_str.startswith('0x')]
    keys = [i.address+i.size+int.from_bytes(i.bytes[-4:], 'little', signed=True)
            for i in decode(caller) if i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip')]
    if not state:
        assert calls == list(map(dest_for, [0x4713ba0, 0x3ee7590, 0x4713ba0, va, 0x4713ba0,
                                            spec, 0x4648c20, 0x3918430]+[0x43bd910]*4))
        assert keys == list(map(dest_for, [0x7a03fe, 0x7a0400, 0x7a03ff, 0x7a151b]))
        assert bytes(data[k] for k in keys) == b'utsT'
    if state:
        pair = pairs['11write_state']
        key = (4, 'serialize_key', 0x4713ba0)
        number = (4, '6number', 0x4648c20)
        edges = [(2, 'u', 0x7a03fe), key, (4, 'serialize_raw', 0x3ee7590),
                 (2, 's', 0x7a03ff), key, (4, 'TwapSpec', spec),
                 (2, 't', 0x7a0400), number,
                 (2, 'n', 0x7a0454), key, (4, 'collect_str', 0x4592eb0),
                 (2, 'e', 0x7a0455), (4, 'execution', 0x4646890)]
        if length == 821:
            edges.append((4, 'notional', 0x39182f0))
            load, = [i for i in decode(0x39182f0) if i.address == 0x39182f8]
            assert load.mnemonic == 'lea' and 'rip' in load.op_str
            assert load.address+load.size+int.from_bytes(load.bytes[-4:], 'little', signed=True) == 0x7a0456
            assert ('jmp', '0x4649110') in [(i.mnemonic, i.op_str) for i in decode(0x39182f0)]
        else:
            edges.extend([(2, 'E', 0x7a0456), (4, 'notional', 0x4649110)])
        edges += [(2, 'S', 0x7a0457), number, (4, 'finish', 0x3918430),
                  (9, 'Error6syntax', 0x64e0b08), (2, 'unreachable', 0x7db8e6),
                  (2, 'location', 0x6493ad0), (9, 'panicking5panic', 0x64df730)]
        edges += [RESERVE]*4 + EDGES[10:12]
        assert keys == [d for kind, tag, d in edges if kind == 2 and len(tag) == 1]
        assert data[0x7a0454:0x7a0458] == b'neES'
    elif outer:
        key = (4, 'serialize_key', 0x4713ba0)
        edges = [(2, 'u', keys[0]), key, (4, 'serialize_raw', 0x3ee7590),
                 (2, 't', keys[1]), key, (4, 'TwapInner', va),
                 (2, 's', keys[2]), key, (4, 'TwapSpec', spec),
                 (2, 'T', keys[3]), (4, 'write_timestamp', 0x4648c20),
                 (4, 'SerializeStruct$GT$3end', 0x3918430),
                 (2, 'unreachable', 0x7db8e6), (2, 'location', 0x6493ad0),
                 (9, 'panicking5panic', 0x64df730)] + [RESERVE]*4 + EDGES[10:12]
        va, pair, length = caller, pairs['TwapOrder'], 656
    else:
        edges, pair, length = EDGES, pairs['TwapInner'], 595
    body, refs = common['extract'](pair)
    name = pair[1].name
    (raw, rows), = objs[name]
    target = code(va)
    assert body == raw and len(body) == len(target) == length
    ins = decode(va)
    for ref, row, (kind, tag, addr) in zip(refs, rows, edges, strict=True):
        addr = dest_for(addr)
        pos = ref['offset']
        assert (ref['type'], ref['addend']) == (kind, -4)
        assert (row['kind'], row['addend'], row['offset']) == (kind, -4, pos)
        assert body[pos:pos+4] == bytes(4)
        i, = [i for i in ins if i.address+i.size == va+pos+4]
        ref['expected'] = addr
        if kind == 2:
            assert i.mnemonic == 'lea'
            if addr in LOCATIONS:
                location(constants[ref['symbol']][0], ref['symbol'], LOCATIONS[addr])
                ref['serde_json_line_column'] = LOCATIONS[addr]
            elif tag == 'unreachable':
                obj, symbol = constants[ref['symbol']]
                assert obj.get_section(symbol['st_shndx']).data() == data[addr:addr+40]
            else:
                assert bytes.fromhex(row['literal']) == tag.encode() == data[addr:addr+1]
                ref['literal'] = tag
        else:
            if not ref['symbol']:
                # STT_SECTION with addend -4 addresses the start of this function.
                assert kind == 4 and row['symbol'] in objs
                ref['symbol'] = row['symbol']
            if tag == 'execution' and 'notional' in ref['symbol']:
                alias, = [k for k, v in aliases.items() if tag in k and v == ref['symbol']]
                ref['alias'] = alias
                tag = 'notional'
            assert tag in row['symbol'] == ref['symbol'], (tag, row, ref)
            if kind == 4:
                assert (i.mnemonic, i.op_str) == ('call', hex(addr)) and addr in frames
            else:
                assert addr in SLOTS and 'rip' in i.op_str and i.mnemonic in ('mov', 'call')
    good = lib['qualified']
    assert good(va, body, target, refs)
    assert not good(va, body, target[:-1], refs)
    cases = STATES if state else SLICES if early else CASES
    other = cases[1-cases.index(case)][2 if outer else 1]
    assert not good(va, body, code(other), refs)
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        assert not good(va, body, bad, refs)

    controls = {}
    helpers = {r['expected']: r['symbol'] for r in refs
               if r['type'] == 4 and r['expected'] != dest_for(0x43bd910)}
    if not outer and not state:
        helpers[caller] = pairs['TwapOrder'][1].name
    expected_edges = {
        0x4649840: [0x4713ba0, 0x7db8e6, 0x6493ad0, 0x64df730]+[0x43bd910]*3,
        0x4713ba0: [0x64df508, 0x43bd910, 0x46708b0, 0x7db8e6, 0x6493ab8,
                    0x64df730]+[0x43bd910]*4,
        0x3ee7590: [0x64e4d08, 0x46708b0, 0x7c1933, 0x46708b0]+[0x43bd910]*3,
        0x3918430: [0x64df508, 0x43bd910, 0x43bd910, 0x43bd910, 0x646ed78, 0x64df848],
    }
    expected_edges = {dest_for(k): list(map(dest_for, v)) for k, v in expected_edges.items()}
    for addr, symbol in helpers.items():
        # LLVM can give the same complete helper section two ELF symbols.
        section = aliases.get(symbol, symbol)
        (src, rel), = objs[section]
        dst = code(addr)
        control = dict(symbol=symbol, section=section, source_length=len(src), target_length=len(dst),
                       source_sha256=digest(src), target_sha256=digest(dst))
        if addr in expected_edges:
            expected = expected_edges[addr]
            mask = [dict(type=r['kind'], offset=r['offset'], symbol=r['symbol'],
                         addend=r['addend'], expected=d) for r, d in zip(rel, expected, strict=True)]
            for r in mask:
                dest = r['expected']
                assert r['type'] == (9 if dest in SLOTS else 4 if dest in frames else 2)
            assert all(r['addend'] == -4 for r in mask)
            assert good(addr, src, dst, mask)
            control.update(relocations=mask, comparison=bp.compare(src, dst, mask))
        else:
            assert len(src) != len(dst)
        controls[hex(addr)] = control
    return dict(start=va, end=va+length, probe=market, root='state' if state else 'slice' if early else 'vec', symbol=name, fde=frames[va],
                cfi=cfi(pair, data, frames[va]), order=None if state else caller, trigger_site=site,
                sequence=seq, sequence_site=seq_site, chain_hex=chain, keys=keys,
                direct_calls=calls, spec_asset_call=asset_site, asset_writer=asset,
                decimal_writer=decimal, decimal_table=table, source_offset=offset, source_body_sha256=digest(body),
                target_body_sha256=digest(target), relocations=refs, controls=controls,
                comparison=bp.compare(body, target, refs)), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    rela = elf.get_section_by_name('.rela.dyn')
    slots = {}
    for r in rela.iter_relocations():
        addr = r['r_offset']
        if addr in SLOTS or addr in LOCATIONS:
            assert addr not in slots
            slots[addr] = (r['r_info_type'], r['r_addend'],
                           elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym']).name)
    assert slots == {**SLOTS, **{a: (8, 0x449ad3, '') for a in LOCATIONS}}
    for addr, coord in LOCATIONS.items():
        pos, = elf.address_offsets(addr, 24)
        _, n, line, col = struct.unpack_from('<QQII', data, pos)
        assert (n, line, col) == (59, *coord)
        assert data[0x449ad3:0x449ad3+n].endswith(b'/serde_json/src/ser.rs')
    for addr in (0x7a045e, 0x7a0641, 0x7a03fe, 0x7a0400, 0x7a03ff, 0x7a151b, 0x449ad3):
        for a in {addr, EARLY.get(addr, addr)}:
            assert list(elf.address_offsets(a)) == [a]
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    rows = {r[0]: r for r in (line.split('\t') for line in path.read_text().splitlines())}
    records, blob = [], b''
    assert data[0x7c1933:0x7c1935] == b'0x'
    assert data[0x7db8e6:0x7db8e6+40] == b'internal error: entered unreachable code'
    assert data[0x5f3cbb:0x5f3cbd] == b'0x'
    assert data[0x5f2167:0x5f2167+40] == data[0x7db8e6:0x7db8e6+40]
    for cases, outer, label, size in [(CASES, False, '', 595), (CASES, True, 'order-', 656),
                                      (SLICES, False, 'slice-', 595),
                                      (SLICES, True, 'slice-order-', 656)]:
        group = []
        for case in cases:
            market = case[0]
            va = case[2 if outer else 1]
            row = rows[hex(va)]
            assert not row[-1] and int(row[1], 16) == va+size == frames[va]['end']
            first, repeat = [measure(root/(label+prefix+'-'+market), case, data,
                                     frames, len(blob), outer) for prefix in ('first', 'repeat')]
            assert first == repeat
            record, body = first
            records.append(record)
            blob += body
            group.append((record, body))
        (left, a), (right, b) = group
        assert a == b and left['symbol'] != right['symbol']
        diffs = [i for i, (r, s) in enumerate(zip(left['relocations'], right['relocations'],
                                                 strict=True)) if r['expected'] != s['expected']]
        assert diffs == ([5, 8] if outer else [])
        if outer:
            # The two specification callees have distinct placements.
            for _, _, _, _, spec, _, _ in cases:
                assert frames[spec]['end']-spec == (613 if cases is SLICES else 696)
    for case in STATES:
        market, va, size = case[:3]
        row = rows[hex(va)]
        assert not row[-1] and int(row[1], 16) == va+size == frames[va]['end']
        first, repeat = [measure(root/('state-'+prefix+'-'+market), case, data,
                                 frames, len(blob), False) for prefix in ('first', 'repeat')]
        assert first == repeat
        record, body = first
        records.append(record)
        blob += body
    assert len({r['symbol'] for r in records}) == len(records)
    assert len({r['start'] for r in records}) == len(records)
    harness = TWAP/'harness'
    sources = {str(f): digest(f.read_bytes()) for f in
               (P/'build.sh', P/'orders.sh', P/'order.rs', P/'slices.sh',
                P/'states.sh', P/'roots.rs', P/'state.rs', ORDER/'check.py', TWAP/'objects.py', harness/'Cargo.lock',
                harness/'Cargo.toml', *sorted((harness/'src').glob('*.rs')))}
    return dict(target_sha256=SHA, sources=sources, slots=slots, records=records), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-twap-json-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        label = ('TwapInner<M> pretty JSON Serialize, optional a and required p' if i % 4 < 2
                 else 'TwapOrder<M> pretty JSON Serialize, out-of-line T field')
        if r['root'] == 'state':
            label = 'TwapState<M> pretty JSON writer, u s t n e E S'
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'{label} ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, TWAP trigger, order and state writers',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-orderbook.json',
                          evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__
    ap = argparse.ArgumentParser()
    ap.add_argument('root', type=Path)
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.register:
        register(doc, files)
    else:
        for f, b in files.items():
            assert f.read_bytes() == b
    print(bp.summarize([r['comparison'] for r in doc['records']]))
