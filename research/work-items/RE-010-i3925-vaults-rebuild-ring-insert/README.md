# RE-010 #3925: temporary vault ring insertion

Component: vaults. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `fe2e8e3e2ec265f093e0a3156f0128ee1a50e156`.
Fetched reference: `a3b36188d87ce1d2586de20425b261b58850664f`.
Authored Rust, checks and interpretation: MIT. Static inspection only.

## Question and overlap

The prior scalar-codegen packet left native collection helpers unresolved.
This increment recovers **spare-capacity physical insertion of the temporary
32-byte row** reached by redistribution's vacant selected entry. It does not
repeat the scalar arithmetic or logical BTreeMap reconstruction.

The single authorized fetch succeeded (remote reflog records a bounded
fast-forward). Neither owned redistribution/weight-update crate differs between
the starting HEAD and fetched main. Searches of both local and fetched-main
packet READMEs found no discussion of `0x4546c80` or `0x4571a10`.
Existing redistribution records name the insertion call but do not reconstruct
it. The component registry includes the modified crate under vaults; the seed
catalogue has no candidate ownership evidence for these helpers. These are
bounded search results, not an assertion of universal historical novelty.

## Original observations

All addresses are ELF virtual addresses. Actual decoded .eh_frame FDEs are:

| Role | Complete FDE | Bytes |
| --- | --- | ---: |
| Temporary scalar entry accessor | [0x3f170d0, 0x3f171d0) | 256 |
| 32-byte row insertion | [0x4546c80, 0x4546d7e) | 254 |
| Circular row-copy helper | [0x4571a10, 0x4571c83) | 627 |

`observations.json` retains all three small bodies as instruction rows, their
hashes, direct/indirect edges, actual relocation records, semantic checks and
copy-path counts. All local jump destinations are instruction boundaries.
No executable-section guess or next-start index is used as a function extent.

The existing pinned redistribution handoff is
`0x44ade3a -> 0x3f170d0`. In its flat vacant branch, the accessor copies the
20-byte key, writes positive-zero at row+24, then calls `0x4546c80` at
`0x3f17177`. Four padding bytes in this temporary stack row are not initialized
there; the new API treats all 32 bytes as opaque and never invents padding values.

At insertion entry, RDI points to the ring descriptor, RSI is the logical
insertion index, and RDX points to the complete input row. Descriptor offsets
are capacity +0, allocation pointer +8, head +16, and length +24. The function
rejects index > length, then calls growth if length == capacity; after normal
growth it reloads capacity and length. A valid allocation/layout is a premise.

At `0x4546cbd`, it compares length-index with index. The suffix moves only when
length-index < index; ties move the prefix. Prefix movement decrements head with
wrapping, including empty insertion. Suffix movement leaves head unchanged.
Both branches call `0x4571a10` with capacity, allocation, source physical slot,
destination physical slot, and row count in RDI, RSI, RDX, RCX and R8.
The helper multiplies row offsets/counts by 32 and segments wrapped copies.
The insertion then increments length and copies all 32 input bytes; RAX returns
the inserted row's physical address.

The copy helper's sole RIP-relative external slot is `0x64df568`, authenticated
as R_X86_64_GLOB_DAT for dynamic symbol **memmove**. Register-indirect calls and
tail jumps are fed from that same slot. Its normal overlap-preserving semantics
are a premise; the dynamically bound implementation is not identified here.
The insertion growth slot `0x64eabf8` is RELATIVE to
`0x455e070`; its out-of-range reporting slot `0x64df6b8`
is RELATIVE to `0x1680e80`. Their addresses are resolved;
their implementations and exceptional behavior remain open.

## Independent implementation and validation

`src/node115-vault-redistribution/ring.rs` adds a safe slice-based
`insert_spare` API under the existing crate, compiled by its integration tests. The existing
no_std, unsafe-forbidden scalar library remains unchanged. It moves
rows in an overlap-safe direction and preserves the native physical head choice,
complete row bytes, logical order and untouched slots. It returns the physical
slot rather than a native pointer. Invalid layouts are rejected as a safe API
extension. Out-of-range indices return an error instead of invoking the native
reporter. Full capacity returns NeedsGrowth without mutation; **this is a stop
boundary, not a reconstruction of growth**. This API is not yet exported by the scalar library or wired to the
logical weight-update map. The initial export edit failed make verify because
a prior evidence manifest pins lib.rs; the edit was removed without changing
prior evidence. Integration tests include the new module directly.

Two complementary checks each cover **145,112** cases: all capacities 1..32,
valid heads, lengths below capacity and insertion indices 0..length.
The Rust tests compare every physical slot to an independently constructed
snapshot oracle, including opaque padding. Separately, the replay evaluates
authored copy-segment equations derived from the native helper CFG, checking
segment bounds and overlap ordering against simultaneous circular-copy
semantics before validating insertion order. All seven nonempty copy paths
and the zero-copy path occur. These are finite boundary checks of authored
algorithms, not native execution, instruction emulation, or an unbounded proof.

Eight error/boundary cases verify no mutation, including zero capacity,
full capacity, invalid head/length, and invalid insertion index.
The 29 static semantic corruption controls bypass target/body hashes and each
invalidate a checked instruction fact. Three compiled Rust mutants are rejected:
suffix movement on ties, forward suffix copying, and omission of byte 31.
The mutation logs stay under work/; their exit codes and failed test are retained
in `compiler.json`.

Rust 1.95.0 / LLVM 22.1.2 produces two byte-identical objects with the recorded
flags. The compiler object is retained unmodified. The complete compiler
insert_spare symbol is **536 bytes**, versus the native insertion's **254**.
This is an **unequal-extent, ABI-different** comparison, with both body hashes
recorded. No normalization, truncation, patching or byte-identity credit.
The compiler uses inline row moves and retains five bounds-panic call
relocations plus five source-location PC32 relocations. All relocation offsets,
types, addends and symbol/section identities are retained; panic/data closure
and the native growth/copy-helper code-generation correspondence remain open.

## Replay and results

Run at repository root in the assigned Linux checkout. Tools: Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42, rustc/cargo 1.95.0.
ELF/FDE parsing reuses and hashes the existing registry-row-labels verifier.
No external packages or captured programs run; builds use at most two jobs.

```sh
p=research/work-items/RE-010-i3925-vaults-rebuild-ring-insert
python3 "$p/replay.py"
python3 "$p/check_rust.py"
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-vault-redistribution/Cargo.toml
CARGO_BUILD_JOBS=2 cargo test --offline --locked --release --manifest-path src/node115-vault-redistribution/Cargo.toml
CARGO_BUILD_JOBS=2 cargo fmt --manifest-path src/node115-vault-redistribution/Cargo.toml -- --check
make doctor verify
make reproduce
sha256sum -c "$p/MANIFEST.sha256"
```

`--write` regenerates only this new packet's retained outputs. Normal replay
requires exact equality. Debug/release each run nine tests, including the
existing 18,432 rational scalar cases and the new ring controls.
Compact validation output and input/manifest hashes are retained here;
verbose repository logs remain under work/worker30/followup.

The initial final-check run failed make verify on the lib.rs source digest;
validation-initial.json preserves that failure. The final checks run after
restoring the exact original lib.rs. Initial replay development hit a three-field relocation tuple unpack error;
it was corrected before any successful result was recorded. A local heredoc
also failed with "no space left on device"; subsequent writes used single-quoted
./run commands, with no local checkout work or cleanup. Neither failure was
bypassed in verification.

No gate or shared catalogue changes. Full suite/catalogue remain assigned to
the coordinator. Remaining gaps: growth, allocator behavior, tree entry
insertion, search/key ordering, native ABI integration, unwinding, dynamic
memmove identity, unbounded proof, and whole-function/whole-node identity.
Next bounded question: recover the growth helper at the resolved target and
its descriptor updates before removing the NeedsGrowth stop.
