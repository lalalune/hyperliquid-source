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

EXPECTED_README_MD_EXACT = ['# RE-001 #3929: BTreeMap bulk construction for the 88-byte address record, four copies', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF', 'virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.', '', '## Result', '', '`NodeRef<Owned, K, V, LeafOrInternal>::bulk_push` over `DedupSortedIter<K, V, vec::IntoIter<(K, V)>>`, the loop', 'behind `BTreeMap::from_iter`, for a 20-byte key and an 88-byte value. One compiled body of the', '[harness](harness) equals four complete functions of 3,278 bytes (13,112 bytes) outside 41 relocation fields each:', '', '| FDE | Callers (`from_iter`, ring and vector input) | Record drop | Equal-key and cleanup drops |', '| --- | --- | --- | --- |', '| 0x1d07d00 | 0x23b0fb0, 0x23b9d30 | 0x1c5faf0 | 0x1c59bf0, 0x26ab5f0, 0x2829ea0 |', '| 0x1d41540 | 0x23a4670, 0x23a5e70 | 0x1c5fbc0 | 0x1c59c50, 0x26ab660, 0x28258e0 |', '| 0x4cb8a60 | 0x5158520, 0x5157680 | 0x4c34f20 | 0x4c2f330, 0x4dec870, 0x59ceb70 |', '| 0x4d140c0 | 0x5163e20, 0x5154b00 | 0x4c34e50 | 0x4c2f2d0, 0x4dec800, 0x59d0f40 |', '', '## What the bodies decide', '', '- Record, 88 bytes: a vector of 8-byte items at 0 with one more word, a small map at 0x20 whose ring capacity is the', '  tag (ring of 224-byte pairs or B-tree with 8-byte keys and 216-byte values), and a B-tree set of 8-byte items at', '  0x40. The set is dropped first, then the vector, then the small map: that is the declaration order.', '- Row, 216 bytes: two variants. The drop reads the 32-bit word at 0; for the value 2 both owned vectors (8-byte items', '  at 0x30, optional 32-byte items at 0x58) lie eight bytes higher. So the second variant keeps its body behind a', '  niche tag of the first one, and the first variant is eight bytes larger. With two equal variants rustc uses a', '  separate tag word, both offsets coincide, and the function differs (same 3,278 bytes, 94 % of the instructions).', '- `bulk_steal_left` (0x1cbcc30, 0x4c94a40) is called, not inlined. In the harness this needs a second caller that', '  survives linking; `BTreeMap::remove` supplies it, and the node has `remove_leaf_kv` bodies for the same layout.', '  Without it the body is 4,167 bytes.', '', 'Names, plain fields and the word-sized item types are stand-ins. The unit count (4) is a fitted build parameter.', '', '## Reproduce', '', '```', 'cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-address-record-bulk-push/harness/Cargo.toml', 'python3 -B research/work-items/RE-001-node115-address-record-bulk-push/check.py --out work/address-record', 'python3 -B -m unittest tests.test_residual_unit_sweep_115', '```', '', 'rustc 1.95.0, opt-level 3, overflow checks, thin LTO. The checker, its controls and its limits are those of', '[RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/); [offline.log](offline.log) is a second build in a new', 'directory. The three panic locations (alloc `btree/node.rs`) agree. Callee fields are bound from #115 and checked for', 'one-to-one consistency; link placement is not predicted.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['a5c46d64b31799d6b30449ff5f2a2d9f7959168eaee08871a026ef06b05d5f58  README.md', 'e97478d96115b954ebc7ebc5739c23ef8553e6e1715c390de08ca661af79c2df  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'f9c728a570f8196b21276062d83de53ee97ea5ff3dc14134ff600fecd865a356  harness/Cargo.lock', 'ec466c3983bb7383a2f320c73daa0f748af8f4e6d73d8a0d4d099960389265c3  harness/Cargo.toml', '228d0ff2e1a3dfe9e43e205f0d9403e3555263249d3a883193f72bf1bb5224b6  harness/src/lib.rs', '5aa815af0ea921cb7550612de9272b3cebf2233207d8424e5f1a74e64730e9c9  harness/src/main.rs', '525dc0fbebc57d4b9e32937a6bf26455ca250c3fb8379e435b4fe3ac2a70281d  offline.log', '1252130cc15f14eb17d2d8e8b40f4dd869ed970f325c8e770739c210c88a7f5c  recipes.tsv', '37f7bca03fc513fe63a2b6aad818671399295cc5f088e530e024edde04a80581  records.json']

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
