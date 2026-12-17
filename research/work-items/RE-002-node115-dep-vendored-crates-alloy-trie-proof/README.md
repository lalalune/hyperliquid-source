# RE-002 #3929 · alloy-trie storage input boundary on Linux x86-64 #115

Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Tested against base `03277004f0a6849323ff9bb44abe6c78e3a66f72`.

## Candidate for coordinator review

`[0x1449600,0x1449d54)`, FDE 0x103ecd8, is the monomorphized
`alloc::vec::SpecFromIter::from_iter` collector in the storage root path.
Classify as a mixed sysroot generic with inlined storage adapter and hashing.
The catalogue had no window starting here on the tested base. Attribute once
under the coordinator's generic ownership rules. No registry or gate changes.

The public-source probe reproduces 313 instructions over 1,876 bytes, 1,815
raw-equal. All 1,788 bytes outside 22 four-byte address fields agree, including
all 16 local branch encodings. The verifier decodes whole bodies, checks
branch destinations against instruction boundaries and reads actual .eh_frame
entries via indexed FDE offsets. Each +offset/4 log row gives the field offset,
target and build destinations and role. Only direct call rel32 and RIP-relative
call or literal disp32 fields vary. Four literal loads resolve to equal 16-byte
zeros. The 18 calls pair by helper role via linked symbols, existing target
catalogue labels, R_X86_64_RELATIVE addends and the unwind PLT label.
Helper implementations, LSDA, unwind equivalence and whole ELF remain open.
In particular the built dying_next is 938 bytes versus 958 in the target.

## Observed native path

The indirect call at 0x5bcfbd9 resolves through slot 0x64dfb60 to 0x144a970.
Its call at 0x144aa02 enters 0x144b500, which copies 72 bytes of iterator
state and calls the collector at +0x60. The collector calls the registered
B-tree consuming iterator helper at 0x144b140. The first and subsequent
item loops load four words at node + 32*index + 0x160 through +0x178.
Packed byte equality against zeros, AND, movemask and comparison to 0xffff
branch back at 0x14496ba and 0x14499d2 when all bytes are zero.
The fallthrough reads 32 bytes at node + 32*index. The first path writes
padding 01 and 80 at stack offsets 0x1b0 and 0x217, then calls absorb
and squeeze with rate 136 and output size 32. In the later loop 0x1449b08
through 0x1449b34 byte-swaps the four value words and stores in reverse order.

The caller advances by 64 at 0x144bb07 after calling 0x1447070, which
references hash_builder/mod.rs line 146 column 9 via slot 0x63f5a20.
It finishes through 0x1441a60. Both lead to the unresolved 0x1441bc0
update from RE-002-i3929-alloy-trie-census. This supplies a concrete
caller for that copy. The other update copy is outside this comparison.

## Inference and provenance

A consuming BTreeMap of 32-byte pairs, dropping zero values and converting
big-endian values to U256 before alloy_trie::root::storage_root_unhashed,
explains the collector. The storage API hashes keys before sorting and
feeding HashBuilder. The filter and conversion are caller choices in this
reconstruction. Private type names, source spelling, crate owner and an
unmodified vendor tree cannot be established. An owned B256/U256 map with
a zero filter alone gave 1,828 bytes. A Vec probe of storage_root_unsorted
gave 1,823 bytes versus 1,848 at 0x144b500. Even the successful collector
probe gives 1,839 for its parent and 20,472 for update versus 21,668.
Neither parent nor update qualifies here.

The six paths agree with RE-002-node115-vendor-inventory/inventory.json.
The first prefix at file offset 0x433bf3 and 30 occurrences agree with
RE-002-build-provenance/provenance-115.json. Both leave the version null.
The census harness's registry alloy-trie 0.9.5 (MIT OR Apache-2.0), archive
SHA-256 3f14b5d9b2c2173980202c6ff470d96e7c5e202c65a9f67884ad565226df7fbb,
is a compatible build input. No local patch is required for this result.
The checked Cargo.toml and lock pin alloy-primitives 1.6.1 with asm-keccak,
nybbles 0.4.8, keccak-asm and sha3-asm 0.1.8, tracing 0.1.41 with log,
tracing-core 0.1.34, log 0.4.35 max_level_off and tikv-jemallocator 0.6.0.
Target catalogue labels for absorb and squeeze use sha3-asm 0.1.9.
Shared call roles do not distinguish those versions or exclude local forks.

## Offline replay

From repository root with the authenticated FDE index, cached locked inputs,
rustc 1.95.0, binutils, pyelftools 0.32 and Capstone 5.0.7. Initial offline
build lacked alloy-trie. A locked public Cargo build populated the cache.
The script stages the existing census harness plus the MIT probe statement
in work/, verifies input hashes and uses thin LTO, opt-level 3, overflow
checks, save-temps and two jobs. It never runs either ELF.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-alloy-trie-proof
make doctor
make verify
bash "$p/build.sh"
python3 "$p/verify.py" >work/alloy-replay.log
diff -u "$p/offline.log" work/alloy-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The controls invert the target's first zero-skip JE and flip a bit of the
resolved zero data in memory after digest verification. Each must fail for
its own reason. The raw build hash and linked addresses in offline.log
describe this link and can vary with linker inputs.
