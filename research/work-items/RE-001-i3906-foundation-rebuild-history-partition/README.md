# RE-001 #3906: complete history-ring partition helpers

Component allocation: foundation collections; dependency ownership: Rust alloc
(MIT OR Apache-2.0). New probe, replay and documentation are independently
authored MIT. Linux x86-64 hl-node #115 SHA-256:
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit and exact prior FDE records are in focused-inputs.json.

## New result

Fresh rustc output equals the **complete two 234-byte functions**,
`0x57f2b50..0x57f2c3a` and `0x57f35c0..0x57f36aa`: **468/468 raw bytes**.
No masks, relocations, external calls, RIP-relative data, source byte edits,
truncation or copied target instructions. Two fresh object builds agree.
These are previously unregistered native windows at the reference commit;
this packet adds compiler evidence, not a new claim to the semantic discovery.
The earlier proposer-selection packet described inclusive history lookup and
the gossip-nv-execution packet recorded these FDEs. Their logical models did
not reconstruct these native functions. Focused records are copied exactly;
no prior packet, shared source crate, registry snapshot or historical git
object is a replay dependency. The seed catalogue has no inferred seeds.

## Observations and inference

Both target extents are complete .eh_frame FDEs. The replay checks their
shared CIE bytes (zR, pcrel/sdata4), complete disassembly, every local branch
landing and absence of calls/RIP-relative operands. observations.json preserves
original bytes, file offsets, FDE/CIE bytes, branch offsets, caller bounds,
caller hashes and raw call instructions. The two complete compiler FUNC
symbols occupy their entire sections and have no relocation entries.
A full .text rel32-call scan validates sites by decoding their caller FDEs.
Indirect callers are not enumerated.

The Rust probe instantiates VecDeque::partition_point over repr(C) rows of
32 and 64 bytes, with a u64 at offset zero and opaque u64 payloads. The predicate
is `row.key <= *key`. It returns the logical prefix length including equality,
first checking the wrapped segment's first key before choosing a slice.
The compiler symbols identify alloc collection dependency code; foundation is
an allocation, not a claim to private first-party implementation bytes.
The caller evidence connects these collection helpers to history lookup.
Original nominal row/payload types remain inferred, not recovered.

## Reproduce

At repository root, with Python 3, pyelftools, Capstone and rustc 1.95.0:

```sh
python3 research/work-items/RE-001-i3906-foundation-rebuild-history-partition/replay.py
```

No arguments, network, Cargo dependencies or captured execution. Only the
independently authored Rust test executables run. Compilation is sequential;
flags in replay.py select edition 2024, opt-level 3, overflow checks and
16 codegen units, emitting objects. Rustc is 1.95.0
(59807616e1fa2540724bfbac14d7976d7e4a3860), LLVM 22.1.2.
These are reproducible witness flags, not recovered whole-node build flags.
MANIFEST.sha256 pins all packet files except itself. Temporary outputs are
under ignored work/. The replay checks the full target digest before parsing.

Two row layouts undergo **2,953,372** boundary queries against a linear prefix
oracle, including capacity zero, empty/singleton/full rings, many wrapped
heads, duplicate runs, low values, the signed/unsigned boundary and u64::MAX.
Payloads and input order remain unchanged. Tests require wrapped cases to
occur. Each target byte is mutated independently (468 rejections); truncated
and extended bodies are rejected (four controls). Separately compiled strict
`<` and signed `i64` predicate mutations each differ from both target bodies
and fail the boundary test (exit 101). The earlier test harness initially
looked for panic text only on stdout; Rust emitted it on stderr. The final
checker requires a failing exit and assertion text across both streams; no
control is disabled. Replay also compares every result to observations.json.

## Validation and limits

Exact root/isolated-path checks and tool versions are in validation.log.
The isolated roots contain only this packet and a hard-linked authenticated
artifact, with independent absolute source/build paths. Python compares replay
JSON and packet file bytes across both roots, independently of crate hashes.
`make doctor verify` encounters the existing packet digest mismatch for
`../../../src/net-utils/src/channel.rs`; no unrelated file is changed.
Full-suite/catalogue validation is coordinator-owned. No gate changes.

This proves two complete dependency function bodies, not wrapper ABI identity,
whole foundation identity, caller reconstruction or linked-ELF equivalence.
Safe VecDeque construction supplies valid capacity/head/length invariants;
malformed native layouts, invalid pointers and unsorted sequences are outside
the source model. Target execution is not performed. CIE/FDE bounds are
checked, but complete unwind semantic identity is not claimed. Next work:
recover the history lookup wrappers and their nominal row ownership separately.
