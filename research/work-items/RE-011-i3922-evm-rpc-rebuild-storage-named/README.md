# RE-011 #3922: named storage-argument admission

Component: evm-rpc. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The exact snapshot and focused component/seed records are in `ownership.json`.

## Increment and scope

The snapshot rejected every object-form `eth_getStorageAt` request before
reaching its handler. This increment independently implements the named-field
projection in `src/evm-rpc/src/storage_named.rs` and connects it through
`handlers.rs`. It requires `address` and `index`, recognizes `blockId` and
`block_id` as one optional field, rejects repeated recognized fields, and
ignores other decoded fields. A null block is absent as a value but remains
present for duplicate detection. Missing address precedes missing index in the
projection's error ordering. Names are case-sensitive.

This is implementation of previously established observations, **not a new
observation or coverage claim**. Overlap review covered the storage-read packet,
prior storage-key/prefix/key-read/unwind/slot-text rebuilds, and fee-history
reward-source/emulation packets. The previously committed slot-value admission
increment is intentionally neither repeated nor restored on this snapshot.
The catalogue has no address seeds; the precise evm-rpc ownership assignment is
retained without pinning the changing full registry.

## Evidence

`observations.json` retains 19 focused byte windows with original ELF VAs,
file offsets and Capstone instruction output. The visitor's authentic FDE is
`0x1f4f020..0x1f4fd1e`, record at `0x10c66c8`; replay decodes its PC-relative
start/range independently. The callback's object test at `0x2d018ed` leads to
`0x2d01952 -> 0x1d75220`; `0x1d75269 -> 0x1f4f020` establishes the visitor edge.
The older storage-read packet supplies the method association; no new public
registration closure is claimed.

Field lengths/immediates occupy `0x1f4f442..0x1f4f528`. Address/index duplicate
checks are at `0x1f4f65f`/`0x1f4f60c`; both block aliases reach the tag-3 presence
check at `0x1f4f4af`. Missing fields/defaulting occupy
`0x1f4f773..0x1f4f79b`. The block decoder edge is
`0x1f4f5ba -> 0x22a8cf0`; the selected null path checks `n,u,l,l` and writes tag
2 at `0x22a8dc7`. Thus null differs from the tag-3 unseen sentinel. Remaining
callee bodies, allocation, cleanup, unwind and serializer behavior are not
closed here. The captured node is only read, never executed or emulated.

## Replay and results

From the repository root:

```
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-storage-named/replay.py
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/evm-rpc/Cargo.toml --test handlers_and_routing
```

Replay requires Python 3.12.3, Capstone 5.0.7, Rust/Cargo 1.95.0 and the
repository's local dependency sources. It authenticates the complete artifact,
checks the selected FDE/raw bytes/instructions, and rejects 57 corruptions
(opcode replacement, instruction truncation and shifted addresses). These are
instruction-record integrity controls, not a semantic interpreter. Initial
checker development exposed incomplete trailing instructions in some inherited
windows; truncation controls now remove the last *decoded instruction*, rather
than merely removing an already undecoded trailing byte. A manually mistyped
assertion address was also corrected against the retained disassembly.

The authored harness passes 3,906 exhaustive five-name sequences of lengths
0..5 and 32 complete JSON-RPC requests in both unoptimized and optimized harness
builds. It covers required fields, alias collisions, null presence, duplicate
and unknown names, wrong-case near names, malformed values, a positional
regression, and a nonzero stored value. Four source mutations (alias loss,
duplicate bypass, missing-index acceptance, address case change) must fail.
The dependency library uses Cargo's debug profile in both harness runs; these
are not two optimized-library builds or a determinism claim.

The same no-argument replay passes in two isolated absolute roots:
`work/w44/isolated-a` and `work/w44/different/depth/isolated-b`, containing only
this packet, necessary dependency sources and a read-only-used hardlink to the
authenticated target. Cargo metadata selected package directories; the existing
out-of-package `node115-sponge-permutation` source was also required. The first
isolated attempt failed for that missing source; adding it resolved the failure
without disabling controls. No historical Git objects or prior packet files
are runtime inputs. Raw check summaries are retained in `validation.txt`.

Baseline `make doctor verify`, `make reproduce`, the 10 existing handler/routing
tests, and `git diff --check` passed. Final `make verify` **fails**:
`verify_packets: Packet file digest mismatch: src/evm-rpc/src/handlers.rs`.
The pre-existing `RE-011-i3922-evm-rpc-rebuild-slot-text/MANIFEST.sha256` pins the
whole handler file. This task prohibits editing prior evidence, so that manifest
is untouched; the failure is not bypassed or claimed as passing. Coordinator
resolution of that prior source pin is required for repository verification.
Full-suite/catalogue validation belongs to the coordinator. No generated files
or gates are changed.

## Limits and next question

The projection consumes fully decoded JSON. Native value parsing interleaves
with field scanning; malformed-value versus duplicate error precedence and
native error payloads are not reproduced. The handler keeps the reconstruction's
existing address/slot/block decoders and storage backend. Other native slot
forms, block-object grammar and native snapshot resolution are not newly
established here. This does not claim complete request-language equivalence.

No compiler-to-target body comparison, relocation normalization, native ABI,
helper identity or whole-ELF equivalence is measured. The complete new Rust
functions implement the bounded logical field contract, not the entire native
visitor. Next question: recover native named-request value/error interleaving
and exact invalid-parameter data without changing this field-presence contract.
