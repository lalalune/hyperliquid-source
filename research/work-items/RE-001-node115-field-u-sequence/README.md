# RE-001 #3929 · Does field u use a map header or a sequence of pairs?

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8601f56194. Static comparison. No gate requested.

## Evidence

Both empty-attribution residuals appear among copies_not_registered in
RE-001-node115-l1map-serialize-s208. Its map probe matches the caller
bytes but leaves the collector unverified. These two calls reach
rmp-serde collect_seq. The wire distinction matters because a map and
an array of pairs have different MessagePack tags.

| Parent | Field call | FDE | Collector | Pair serializer |
|---|---|---|---|---|
| 0x23f9df0 | 0x23fa0c0 | 0x2d57710..0x2d577f4 | 0x2267cb0 | 0x2291e00 |
| 0x23fa660 | 0x23fa930 | 0x2d57e20..0x2d57f04 | 0x21faaa0 | 0x228ff80 |

ELF virtual addresses with exclusive ends. Each parent references
0x5ed2d8 (u), length one, and calls write_str at 0x25e8750 before
passing the map at rsp+0x90. Both 228-byte writers construct the ring
or tree iterator and call their collector at +0xd6. Both 1,451-byte
collectors call write_array_len (0x25e7940) at +0xa9, advance the
ring pointer by 0xd0 at +0x1ce, take the second field at +8, call
BTreeMap iterator next (0x2386e50) at +0x203 on the tree path and
call a tuple serializer at +0x24e. Names follow the existing
node115-w20-rmp-serde-a and node115-w20-sysroot-mono registrations.
comparison.json retains the checked edge bytes and both full bodies.
The L1Map attribution follows the two representations, matching
iterator layout and the rebuilt Serialize implementation.

## Implementation and controls

build.sh reuses the MIT workspace of RE-001-node115-l1map-serialize-s208
in scratch and changes the Serialize call to collect_seq. Its u64 key
and 200-byte value are layout probes. Two fresh builds produce a single
228-byte STT_FUNC with one R_X86_64_PLT32 at +215, addend -4. Both
placements match 224/228 raw and 224/224 outside the field. CIE, CFA
program and range agree and there is no LSDA. Placing the respective
observed collector VA minus four minus field VA reproduces each body.
Bit-zero mutations of every byte, a one-byte shorter frame, moving each
destination one byte and substituting the prior 0x22487c0 all fail.

As a control the original collect_map probe yields identical unlinked
bytes, with a different relocation symbol. The checker requires the
collect_seq symbol and follows the target edges. The registry shares
the original unlinked.bin only after both fresh builds match it. These
are two placements of an existing body. No additional unique body or
helper credit. Tests cover empty and wrapped rings, tree order, the
array-of-pairs prefix and the 127/128 transition using small values.
Concrete application types, other callers, collector internals,
independent link placement, global data, vtables and full identity
remain open. Next trace the non-shared value serializers under the
two tuple calls.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0, ThinLTO,
16 CGUs, overflow checks, serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14.
From repository root. Only independent tests execute.

    set -eo pipefail
    p=research/work-items/RE-001-node115-field-u-sequence
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    CARGO_BUILD_JOBS=2 python3 research/work-items/RE-001-node115-l1map-serialize-s208/compare.py work/i69map1 --build
    bash "$p/build.sh" i69seq1
    bash "$p/build.sh" i69seq2
    python3 "$p/check.py" work/i69seq1 work/i69seq2 | diff -u "$p/offline.log" -
    python3 -m unittest tests.test_l1map_serialize_s208_115
    make verify catalogue-check

For initial registration append --register to the checker command and
run make catalogue. Registration uses vaults_registry_i3925 with the
fp-foundation shard.
