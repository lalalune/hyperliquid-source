# RE-011 #3918 · EVM BOLE user reply · part-evm-05

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6990db6907c5f0c2f17abdb2401d9f75268feab0 plus this change. All addresses are ELF virtual addresses.

## Question and change

Can the 0x0811 callback select its own four words from the user's sorted
ring, including the first element after wrapping? Previously the sole Rust
unit src/node115-bole-user-reply/lib.rs accepted entry_found and four
preselected values. The RE-004-bole-user-reply-115 harness supplied the
search answer. evaluate_ring now uses alloc::collections::VecDeque from
the Rust sysroot, sharing the original gas, refusal, pair and reply logic.
No external packages. The original evaluate API remains available.

## Replay from root

Python 3.12.3, Capstone 5.0.7 in x86-64 mode, rustc 1.95.0. The verifier
runs the locked offline release build and compiles probe.rs with -O.
Only the independently built probe runs natively.

```sh
p=research/work-items/RE-011-node115-part-evm-05-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-bole-user-reply/Cargo.toml --target-dir work/ev5build
python3 "$p/verify.py" >work/ev5-replay.txt
cmp "$p/offline.txt" work/ev5-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

offline.txt records the relative relocation, decoded .eh_frame extents,
whole-range instruction and local branch checks, selected disassembly,
input/output stream digests and boundary outputs. The callback at
0x38e5d00 calls 0x455b7b0 at 0x38e616d. The helper compares unsigned
64-bit keys at stride 40 across two spans. The caller rejects bit zero set
in AL or RDX >= [map+24]. It adds [map+16] to RDX and subtracts [map]
once on unsigned >=. It loads 32 bytes starting eight bytes into the
selected slot in [map+8]. Both miss branches converge on code 0xf1.

verify.py removes just the user ring search hook from the repository
BOLE interpreter and follows that direct call from callback entry. All
90 helper instructions were visited across the suite. The probe consumes
the same synthetic physical slots including decoys, reconstructs the
split deque and compares all 128 reply bytes plus gas or the refusal
category/code. 1,162 matches include 507 replies, 651 codes and four
gas refusals. Inputs cover every head and length for capacities 1, 3, 7,
8, high-bit keys, token equal to count and both gas boundaries. The first
verifier draft omitted the 0xfa range outcome for u64::MAX and stopped
on it. The final comparison includes that case.

For head 2, capacity 3, logical index 1, changing CMOVAE to CMOVA in
the interpreter reads a decoy beyond the ring and fails byte comparison.
Flipping the low bit of physical key 3 in the probe changes the result
to 0xf1. A target fixture with the changed key set independently confirms
the miss (unused payloads can differ).

## Interpretation and limits

Capacity, head, logical index and sorted unique user-token records are
inferred roles. The Rust interface assumes a valid deque. No assertion
about duplicate or malformed headers. The interpreter still models parse,
formatting, allocation, division, bytes construction and other external
calls as in RE-004. Fixtures supply successful parsing and an existing
token record. User tree search, parsing and token-store resolution remain
outside this Rust change. Next compare the alternate tree path at 0x38e60e3.
No native target execution, unwind behavior, compiler identity or gate
claim. No normalization. An exploratory standalone binary_search_by_key
build had equal length but different instructions. The helper already
has foundation credit (node115-foundation-map-search-455b7b0). No new
registerable window for the 1,964-byte caller.
