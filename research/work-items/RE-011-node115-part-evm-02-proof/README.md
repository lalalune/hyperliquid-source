# RE-011 #3918 • LtHashes binary map keys

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f9da05f51bbdb6ffc24375b003743eac78660f8a. Static ELF analysis only.

## Change and scope

The single original Rust unit has no external dependencies. Its twelve
record modules (eleven EVM and one validator) already have comparisons
in RE-011-alt-wire-fields. Their shared read API takes a decoded u32 and
does not advance a cursor. Cargo.toml now selects src/adapter.rs, which
re-exports the original public API and implements the LtHashes binary
key path after marker dispatch. This preserves the standalone lib.rs
input digest required by the earlier replay. Cargo internal symbol paths
now include fields. No new dependencies. This packet contains the proof,
replay, raw output and manifest. No registry or gate changes.

## Observations

RE-008-alt-state-type-decoders registers 5347/5670 raw bytes of the
0x3332c00 caller. Replay checks both body hashes, all 323 differing bytes
inside 83 relocation fields, four actual .eh_frame PC-relative ranges,
and instruction boundaries from the caller start. The new build's
355-byte LtHashes selector has no text relocations and occurs once in
.text at 0x2f8e520. Using that address as S predicts both E8 operands
(S + A - P, A = -4) at offsets 1463 and 1976 using the existing compiler
relocation records. Both match all four bytes. This independently checks
the destination, with field selection based on decoded target calls.
The old census lacks the symbolic relocation names. These are two
candidate operand validations for the coordinator, conditional on that
binding. 315 differing bytes remain outside this check. No new window.

The marker switch at 0x73e1f8 sends c4/c5/c6 to 0x3333373,
0x3333134 and 0x33330a1. The latter two rotate a word or byte-swap
a dword. A short multibyte prefix advances [rsi+16] by [rsi+24] and
zeros the latter at 0x3333fea/0x3334063. Empty bin8 jumps directly
to 0x333406b. Successful prefix reads commit their pointer and count
before 0x3333397 subtracts the declared payload length. Borrow branches
to 0x3333fb8 without a payload cursor store. This path and prefix failure
load different error values before joining 0x3334072. Success advances
both cursor fields and calls the selector at 0x33333b7. Tag 9 dispatches
via 0x73e57c. The first three arms call 0x326a460 (LtHash per RE-008),
the fourth calls 0x31d5e50 (rmp-serde per RE-002-node115-rmp-recursive-link).
The other selector xref at 0x33331b6 is outside the implemented path.

## Interpretation and limits

The cursor models borrowed input. Length and Payload are local failure
categories. Leaving the caller's output untouched on failure is an API
choice. The 270-byte reader is a semantic reconstruction of inlined
branches. No identity claim for it, full error ABI, string markers,
value decoding, duplicate handling, unwinding or the complete caller.
offline.log includes both compiled functions in hex, actual PC32 width
table and PLT32 selector relocations, and focused target disassembly.
No operand replacement or normalization.

## Replay from repository root

    p=research/work-items/RE-011-node115-part-evm-02-proof
    python3 "$p/replay.py" >work/ev02-replay.log
    cmp "$p/offline.log" work/ev02-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-011-alt-wire-fields/replay.py

Replay invokes rustc +1.95.0 and cargo +1.95.0 test --offline --locked
--release -j2 --manifest-path src/node115-alt-chain-fields/Cargo.toml
--target-dir work/ev02test --lib -- --test-threads=1. All 14 tests passed.
Two new tests check every incomplete prefix, declared length 13 with
12 bytes, maximum lengths, exact ends, trailing sentinel, zero length,
all three fields and a corrupted final byte (0xff). Pointer and length
are checked on failures. Legacy replay passed 25 EVM and 3 validator
windows including its mutation controls. make doctor passed. make verify
failed before edits in verify_packets on the unrelated digest mismatch
for src/node115-agent-erase-state/nonce.rs. Full suite and PR count
left to integration under the offline assignment.
