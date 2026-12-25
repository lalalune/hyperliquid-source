# RE-002 #3929 · rand_chacha 0.3.1 initialization on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`. Scope is the successful
seed-copy paths of two existing rand bodies into the rand_chacha initializer.

## New caller result

The verifier follows decoded branches with distinct byte tokens for all 32
seed positions. Each row passes four paths, crossing cache hit/miss with
feature bit 0x4000 clear/set. Addresses are PIE VAs, ends exclusive.

| Caller FDE start | Trace | Input | AVX call | Joined 48-byte output |
|---|---|---|---|---|
| 0x5bb9340 | 0x5bb93b2..0x5bb9445 | rsp+0x70 | 0x5bb9423 | rsp+0x40 |
| 0x5bb9850 | 0x5bb98e7..0x5bb9990 | rsp | 0x5bb9964 | r14 |

Each output is the ordered input followed by 16 zero bytes. The second
trace also copies the word at r14+48 to r14+56 (tested with a distinct
eight-byte pattern). The two direct calls enter 0x5bb99e0 with rcx=8
and rdx pointing at eight zeros at 0x459348. The inline alternatives
zero the final vector directly. Mutating the second inline seed load to
repeat the first half and changing the first nonce byte independently
break the output relation even with the digest check already satisfied.

The cache and feature helper use RELATIVE slots 0x64dfa60 and 0x64dfa68.
The model supplies representative flags 1 and 0x4000, assumes normal ABI
return from 0x5cadd50 and disjoint valid buffers, and ignores dead scratch,
upper vector and helper stack effects. The helper body at 0x5bb99e0 is
followed through its normal return. The trace log lists taken jump
destinations and call sites in order. The same VA can occur consecutively.
No entropy source, runtime feature selection, error path, global caller
census or private policy is established.

## Source and comparison

The vendor inventory records src/guts.rs and two in-line coordinates.
Build provenance records the directory version and rustc stamp. The ELF
has the versioned path at 0x43f6e0 and two RELATIVE locations at 0x64bd758
and 0x64bd770 for line 243 columns 31 and 30. These agree with the
[prior comparison](../RE-002-node115-revm-crypto-link/README.md) which
also found identical initializer code for 0.9.0 with different locations.
The archive checksum in Cargo.lock agrees with the inventory. The focused
probe uses published MIT/Apache-2.0 rand_chacha 0.3.1, rand_core 0.6.4,
ppv-lite86 0.2.21 and zerocopy 0.8.66 with release overflow checks.
These are reproducible candidate pins. Neither the original lock nor
absence of local edits follows. The broader rand-link offline probe
was blocked by uncached getrandom 0.2.17.

The verifier checks raw FDE start deltas and ranges against the index,
complete decoding, two [prior caller images](../RE-002-node115-rand-link/README.md)
and six registered linked images against the ELF. All six fresh object
sections match prior unlinked SHA-256 values. Across 8,087 bytes, 142
differ before link, all inside 39 four-byte PC32, PLT32 or GOTPCREL
fields (types 2, 4 or 9). No other masking. Prior linked images match
exactly. This replay leaves those 39 fixups to the existing link evidence.
No additional registration or gate credit.

## Evidence

From the repository root with the indexed target, cached Cargo.lock inputs,
Rust 1.95.0, Python 3.12, Capstone 5.0.7 and pyelftools 0.32, run

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-rand-chacha-0-3-1-proof
python3 "$p/verify.py" >work/rand-chacha-replay.log
cmp "$p/offline.log" work/rand-chacha-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Cargo runs offline with two jobs and saved temporary objects under work/.
Only static data is read from the captured node.
