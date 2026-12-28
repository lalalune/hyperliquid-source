"""Rebuild the harness of this packet and compare with node #115, with the checker of RE-001-node115-unit-sweep.

Usage: check.py --out DIR [--write] [--register]
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("unit_sweep_check", HERE.parent / "RE-001-node115-unit-sweep/check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
check.HERE, check.REL = HERE, HERE.relative_to(check.ROOT).as_posix()

EXPECTED_README_MD_EXACT = ['# RE-001 #3929: BTreeMap clones for five record layouts, six functions', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF', 'virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.', '', '## Result', '', '`<BTreeMap<K, V> as Clone>::clone::clone_subtree` for five layouts. One [harness](harness) with 4 codegen units gives', 'all six functions, 8,794 bytes, equal outside their relocation fields:', '', '| FDE | Bytes | Key | Value |', '| --- | --- | --- | --- |', '| 0x246b5e0, 0x52363f0 | 1,708 each | 16 bytes, copied whole | 56: small map of 20-byte keys to 24 bytes, three words |', '| 0x520e000 | 1,519 | zero-sized | 40: small set of pairs of maps, a flag |', '| 0x5212d90 | 1,613 | u64 | 32: optional; vector of 24-byte items, one word |', '| 0x5235f60 | 1,166 | u64 | 72: 48 bytes copied whole, two words, one floating-point number |', '| 0x52180c0 | 1,080 | 20 bytes | 2: enum of at least three variants, each with a two-valued byte |', '', '"Small map" is an enum of a ring of pairs and a B-tree map, tagged in the ring capacity, as in the earlier packets.', '', '## What the bodies decide', '', 'rustc clones fields in declaration order and places them by alignment, size and spare values (niches). Both orders are', 'visible, so these bodies say more than the size of a record:', '', '- 0x246b5e0: the word at 0x30 is cloned before the two words at 0x20. With three equal words the function has the', '  same length and differs in two store positions. It matches when the two words have a spare value (`NonZeroU64` here), which', '  moves them in front of a word declared earlier.', '- 0x520e000: the flag at 0x20 is cloned before the set at 0, so it is declared first. The other order gives 1,507 bytes.', '- 0x5212d90: the word at 0x18 is read before the vector is cloned, and the items are cloned in a loop, not with one', '  `memcpy`: they are `Clone` but not `Copy`.', '- 0x5235f60 and 0x52180c0: rustc reduces the derived clone of a type without parameters to one copy. These bodies copy', '  field by field, which the harness gets from a type with parameters. The node may have another reason for it.', '- 0x52180c0: the second byte is masked with 1 after a load without a value range; a plain `(u8, bool)` value has no', '  mask. A match on three variants gives it, two variants do not.', '', 'Names are stand-ins, and so is every split of plain bytes that the bodies do not show.', '', '## Not matched', '', '0x521ff50 (1,288 bytes, 88-byte value: 20-byte key-like field, word and flag, three words, word with three flags, word)', 'is 1,290 bytes in the best variant, with other registers and stack slots. 0x5233ae0, 0x5234050, 0x5211940 and 0x520fa90 are', 'the same generic function for larger records and remain open.', '', '## Reproduce', '', '```', 'cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-btree-clone-layouts/harness/Cargo.toml', 'python3 -B research/work-items/RE-001-node115-btree-clone-layouts/check.py --out work/clone-layouts', 'python3 -B -m unittest tests.test_residual_unit_sweep_115', '```', '', 'rustc 1.95.0, opt-level 3, overflow checks, thin LTO. The checker, its controls and its limits are those of', '[RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/); [offline.log](offline.log) is a second build in a new', 'directory. Callee fields are bound from #115 and checked for one-to-one consistency; link placement is not predicted.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['8a6b4006f197d3d1856509b4fcd1208aa9616d7efac1572c1f2b37cc517113fd  README.md', '602ea87ea7f22bf25f55abf89d0823fcfad51a145407c522e5dcfff71428c02e  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '1b356ddce0a40fc90d87f74f7aa71626638182bbc85ea70200a94abffa96ca37  harness/Cargo.lock', '0bbe9f07f635ca276a6cb1202c0a45f023ddd4b6d1247b46598228a6e3ac1c70  harness/Cargo.toml', 'aefecfa0c95d7bbc8f385df81fbb954f022758730c9a68d50edf6ea33fb58062  harness/src/lib.rs', 'b1755640facaad7d3ab4d817a2fd934125a497098b343e13f198499351059418  harness/src/main.rs', '571d0713cfbb45ed9ca5dca3101ff8ebc4dc968cd78af18a18b865186b5bff99  offline.log', 'd3a96dee5d18fbb689508cf449af2a5fcfc63d1fe318b3e503299413c072fc03  recipes.tsv', '57cfe39982abe364dc92e961c423e140fa2bd9cf2d9f7f426c33e6eae3453676  records.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    check.main()
