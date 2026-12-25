# <&core::cell::OnceCell<FixedBytes<32>> as Debug>::fmt (0x29afef0, 0x4350e00) in node #115

## Result
Two node #115 functions, 891 bytes each (1782 bytes), are equal to a rebuild outside relocation fields
(offline.log, verify.py). Both are the rustc 1.95.0 core impl of Debug for &OnceCell<T> with T = alloy-primitives
FixedBytes<32> (B256), with OnceCell::fmt and the FixedBytes Debug impl (0x-prefixed lowercase hex) inlined.
This is upstream code (core monomorphised over an alloy-primitives type). It is registered as dependency rust-core,
component foundation, and is not first-party node code.

Observed in #115 (static):
- strings "OnceCell" (debug_tuple name) and "<uninit>" (empty cell), the DebugTuple pretty-print strings,
  the 0123456789abcdef table, a 0x7830 ("0x") store, writes of length 0x42 (66), and calls to
  const_hex::arch::x86::encode_ssse3 with length 0x20 (32) in esi.
- the function dereferences its first argument once before the Option tag test, so it is the &OnceCell impl
  (what derive(Debug) passes for a field), not OnceCell::fmt itself.
- the two copies differ only in the encode_ssse3 callee: 0x2a31790 and 0x47358a0, both registered const-hex bodies.
Not known: which node type holds the OnceCell<B256> field.

## Build
Cargo.toml / Cargo.lock / src/main.rs: alloy-primitives 1.5.2 and const-hex 1.14.0 (versions that fit #115 per
RE-002-node115-data-objects/versions.tsv), tikv-jemallocator 0.6.0, opt-level 3, thin LTO, overflow checks.
Build device: #115 calls encode_ssse3 with a length argument. A crate with only the B256 user produces an
881-byte fmt (negative control in offline.log). A second local user with another length (FixedBytes<256> Debug)
gives the 891-byte form. That user is a build device, not a claim about node source.

## Reproduce
From the repository root, with P=research/work-items/RE-002-node115-oncecell-b256-debug:

    sh $P/build.sh NEW_DIRECTORY
    PYTHONPATH=$P python3 $P/extract.py "NEW_DIRECTORY/target/release/deps/oncecell_b256_debug-*.rcgu.o" OUT $(cat $P/addresses.txt)
    python3 $P/verify.py

Two fresh builds give identical objects.bin and objects.json (digests in offline.log).

## Relocations and what is not matched
44 relocation fields: 36 resolve to equal compiled objects, 4 are GOT loads of std_detect CACHE (open), and 4
are the encode_ssse3 calls (differs): the local encode_ssse3 instance in this harness is not byte-equal to the
319-byte const-hex body that #115 calls. The windows claim only the two fmt bodies.
