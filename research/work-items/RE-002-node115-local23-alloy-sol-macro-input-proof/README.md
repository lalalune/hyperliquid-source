# RE-002 #3929 | Node #115 read callback 0x080c output ABI

Linux x86-64 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository and vendored source revision `50c407a783c398ab551bad9d46a5da42fc49af59`.
All binary coordinates below are ELF virtual addresses in hex.

## Evidence

Change types: non-ui

Proof of change: The earlier RE-002 alloy-sol-types proof identified the
word count at 37be710 but left the caller's fields open. The RE-011 precompile
inventory classified 080c as dynamic. This packet traces all six fixed words
of that callback's eight-word inner head, including a signed byte that shares
its presence tag with the second 20-byte field.

Test results: On macOS arm64 with Python 3.12.14, Capstone 5.0.7 (x86-64
Intel syntax, detail enabled), pyelftools 0.33 and rustc 1.95.0, both replays
agree. The native probe matched 2,336 modeled bytes. Only the independent
probe ran. The target was read as data.

Runtime logs: [offline.log](offline.log) gives the unmasked body hash,
selected instruction bytes, relocation resolutions, source hashes, vector
digest and rejected edit. From the repository root with work/ present:

```sh
p=research/work-items/RE-002-node115-local23-alloy-sol-macro-input-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
python3 -B "$p/verify.py" --rust >work/recheck-rust
diff -u "$p/offline.log" work/recheck-rust
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The first command checks the recorded native output digest. The second
rebuilds probe.rs with Cargo +1.95.0 offline, one job, in work/ using the
precompile project's path patches and compares the entire output in memory.
Vendored warnings go to stderr. The Rust probe is independently authored (MIT).

## Observations

The 20-byte key at 646e680 ends in 080c. Its RELATIVE slot 646e698 points
to 38e93e0. The indexed PC-relative FDE at 121fddc gives an extent of
4564 bytes through 38ea5b4 exclusive. The verifier decodes that span linearly
and follows selected success-path copies. The two calls at 38e9bb0 and
38e9cca use the same array count via the R12 to RBP save at 38e9bd4.

The encoder emits an outer offset of 32 and starts inner offsets at 256.
The second is 288 + round_up(n,32) for byte length n (38e9dbf..38e9e59).
The following words use record base RBP just after 38e9710. Tags are
compared with 1. Offsets in this table are hexadecimal.

| Inner word (zero based) | Source and representation |
|---|---|
| 2 | +118 eight bytes reversed after 24 zero bytes |
| 3 | +143 through +156 in order after 12 zeros if +142 equals 1, otherwise zero |
| 4 | +12d through +140 in order after 12 zeros if +12c equals 1, otherwise zero |
| 5, 6 | +48 and +49 respectively after 31 zeros each |
| 7 | +141 sign extended if +12c equals 1, otherwise zero |

The load at 38e978f feeds ESI, spilled at stack +a4. At 38e9b75..38e9b93
the byte is broadcast and compared against zero with PCMPGTB. Overlapping
stores form 31 sign bytes. The low byte is written at 38ea05e. The verifier
propagates byte labels across selected MOV chains for all four tag cases,
summarizing that SIMD sequence explicitly. Flipping bit zero of the load
displacement in memory changes +141 to +140. Re-decoding loses the required
source and fails even with the file digest check outside the control.

The first tail carries n, a memcpy of n bytes and conditional zero padding
(38ea07f..38ea114). The other carries count k and a 32*k copy at 38ea191.
The four-way loop at 38e99ac and remainder at 38e9a40 widen eight-byte
elements to zero-prefixed big-endian words. The two memcpy calls and the
memset resolve via distinct GLOB_DAT imports. Probe lengths 0,1,31,32,33
and counts 0,1,3,4,5 cover the padding and loop boundaries.

## Interpretation and limits

A compatible single-value sol! input is
`(bytes,uint64[],uint64,address,address,uint8,uint8,int8)`.
In `src/node115-l1-block-number-precompile/vendor/`, the MIT OR Apache-2.0
alloy-sol-macro-input-1.8.1/Cargo.toml identifies the local parser.
Its src/input.rs accepts a type via SolInputKind::Type. The 1.8.1 macro
parses SolInput and expands that type, and alloy-sol-types 1.7.3 supplies
SolType::abi_encode. The original local 0809 implementation calls SolValue
on a scalar. This packet uses the parser directly through sol! for 080c.
Neither version is established as a #115 dependency by this comparison.

The vector model assumes successful allocation, ordinary ABI offset handling
and valid lengths. Only fixed-field provenance is traced byte by byte.
The dynamic layout comes from selected instructions and library semantics.
Wire-compatible declarations such as string for valid text or wider integers
with restricted values remain possible. The record type, original declaration,
input decoding, other branches and exact target build graph remain open.
A next check would trace the upstream construction of the two presence tags.
No linked-byte match, catalogue credit or gate change is claimed.
