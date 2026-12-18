# RE-001 / #11388 / #3929: Hyper HTTP/2 error event wrapper

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker 33; transport / EVM HTTP dependency boundary. New independent MIT Rust
and evidence only in this packet. No shared implementation, imported evidence,
registry or progress changes. No gate or numerical completion credit requested.
The snapshot and exact selected records are in `selection.json`.

## New bounded result

`wrapper.rs` reconstructs the complete wrapper at ELF VA
`[0x1734ac0,0x1734c56)`, including its error path and unwind cleanup. The new
candidate is **not byte-equivalent**: fresh rustc emits 398 bytes, target 406.
This is a tested reconstruction of the wrapper's observed control flow and
callback argument layout, with explicitly external helper bodies. It is not
closure of Hyper, tracing, the owned error type or the EVM caller.

The snapshot's root registry and all declared shards have no overlapping
window. Address searches found inventories, provenance, caller tables and a
census log, but no earlier independent implementation of this wrapper.
`selection.json` freezes only the selected FDE and Location records, not mutable
whole-catalogue hashes. Existing files were inspected and never modified.

## Raw observations and attribution

`target.json` retains the entire native body, Capstone instructions, exact
file offsets, FDE bytes, LSDA callsite table bytes, data records and RELATIVE
relocations, all checked directly against the authenticated ELF on every replay.
The FDE at `0x107d774` declares precisely 406 bytes. All instructions decode;
no cropped hot-path comparison is used. Addresses are ELF virtual addresses,
not guessed Ghidra rebases. LSDA is at `0x19b470`; the saved 64-byte slice
includes adjacent bytes, but only its declared callsite table is interpreted.

The panic Location at `0x640dee8` resolves to
`z_forks/hyper-fork/src/proto/h2/client.rs:161:33`. The branch passes the
34-byte `FieldSet corrupted (this is a bug)` diagnostic. The callsite's
metadata also records line 161. The formatting template at `0x446c0d`
encodes `connection error: ` plus one formatter argument. These are ownership
evidence beyond address proximity. A specific public Hyper revision or original
symbol name is not established by this packet.

Observed behavior:

- Copy all five input words into a stack-owned value. This is a transfer;
  caller must not also destroy that ownership.
- Read global level through slot `0x64df748`. Values at least 2 bypass the
  event machinery and proceed to cleanup.
- Read callsite interest byte at +16. Cached 1 and 2 go to the enable helper;
  zero bypasses it. Other byte values call registration. A zero registration
  result bypasses the event; a nonzero result is forwarded unchanged to enable.
  The original uncached byte is not passed onward. The bounded callee
  return sequence at `0x5d0015b` confirms that registration can return 2;
  an initial boolean-return candidate was rejected and corrected.
- Reload metadata after enabling. A zero word at metadata +56 panics. Copy
  the four-word field descriptor at +48 and append index zero.
- Construct one value with the field, format arguments and value vtable;
  construct a values descriptor with count one and the metadata field address.
  The event carries parent tag 1, an inactive uninitialized word, a values
  pointer and metadata pointer. All descriptors are stack-borrowed during emit.
- Invoke cleanup at `0x1732180` on normal paths and on unwind from the event
  preparation/calls. Resume unwinding afterward. Cleanup failure during an
  existing unwind reaches the target panic-in-cleanup helper.

The LSDA callsite rows `(start,length,landing,action)` relative to wrapper start
are `(83,221,379,0)`, `(304,25,0,0)`, `(329,48,379,0)`,
`(382,10,400,1)`, `(392,14,0,0)`. Replay checks each row, not merely an unwind
start index. The normal cleanup has no landing pad; the exceptional cleanup
has the separate panic-in-cleanup landing pad.

## Dependencies and ABI limits

| Candidate dependency | Target binding | Status |
| --- | --- | --- |
| maximum | slot `0x64df748` -> `0x64fee60` | read-only atomic level load |
| callsite | slot `0x64e1610` -> `0x64f3748` | metadata pointer, unused word, interest byte |
| enabled | slot `0x64df760` -> `0x5cffdc0` | callback body excluded |
| register | slot `0x64df768` -> `0x5d000d0` | callback body excluded |
| emit | direct `0x5d004c0` | callback body excluded |
| cleanup | direct `0x1732180` | owned five-word payload semantics excluded |
| formatter | slot `0x64e01a0` -> `0x179c1e0` | formatter body excluded |
| value vtable | `0x640de08`, method -> `0x5d00090` | callback body excluded |
| failed | slot `0x64df770` -> `0x1680bd0` | panic helper excluded |
| unwind / double panic | `0x63f0a50` / slot `0x64df4c0` -> `0x1680cab` | Rust-generated recovery, not helper equivalence |

Source-level names, owned error type and precise upstream Rust types are
inferences. C-layout structs deliberately expose the observed argument memory
shape. The input and metadata pointers must be valid; arbitrary pointers and
concurrent metadata mutation are outside this unsafe wrapper's contract.
Relaxed atomics are an explicit choice: x86 loads alone cannot distinguish
Relaxed from Acquire source ordering. The original memory-order contract remains
unknown. Tests mock helpers; none is substituted into or executed with target
machine code. No assembly, embedded executable target bytes, external crates
or copied inferred source is used. Source compiles directly with pinned rustc;
a fabricated Cargo dependency graph would add no evidence here.

## Independent replay and controls

From repository root, with Python, Capstone, pyelftools and installed rustc 1.95.0:

```sh
python3 research/work-items/RE-001-i11388-w15n33-h2-error-wrapper/replay.py
```

No required arguments, networking or captured executable execution. Replay
requires the authenticated target at `artifacts/node/115/hl-node` and verifies
all packet manifest entries first. It compiles only new Rust in temporary
packet-local directories, removes them on exit, and executes only the Rust
test binary. Exact compiler flags are recorded in `replay.py`:
`--edition=2021 -C opt-level=3 -C overflow-checks=yes -C panic=unwind`.

The positive tests cover every interest byte across level 0, 1, 2 and MAX,
registration results 0/1/2/255 and both enable outcomes, the full descriptor chain and five-word
payload, zero/nonzero/MAX field counts, metadata replacement by enable, and
unwind from registration, enable, emit, field corruption and normal cleanup.
The test oracle is the documented instruction CFG; it is not a captured runtime
oracle. Double panic abort behavior is present in Rust-generated code but is
not executed by the tests.

Eight independently built source mutants must fail: level boundary, zero
interest, cached interest, registration-result forwarding, fieldset check,
field index, parent tag and suppressed cleanup. Every single-byte XOR mutation
of the entire target body is rejected by the body-integrity check, including
cold blocks. These integrity checks are distinct from the semantic source
mutations; hashing alone is not a behavior comparison.

Two builds in different absolute source paths compare extracted complete
function bytes and relocation lists, independently of crate/source hashes.
Two additional isolated repository-shaped copies contain only this packet and
a hardlink to the authenticated target data. Both run the identical default
replay; their complete deterministic outputs must agree. See `two-paths.log`.

## Comparison, validation and remaining work

`initial-boolean-comparison.log` preserves the superseded 399-byte candidate
result, which failed the later register-return ABI review. Its passing initial
tests were insufficient; the final regression checks return values 2 and 255,
and rejects the boolean-forwarding source mutant. It is not positive proof.

`replay.log` retains raw full candidate hex, all relocation offsets/symbols,
tool versions and the unequal full-extent result. No normalization masks,
truncation, padding or raw-equivalence claim. Differences include register and
stack allocation, cold-branch placement, external data addressing and direct
versus indirect helper calls. Identical independent object builds do not imply
equivalence to the node. Vtable/callback/payload closure and whole-ELF identity
remain open.

`make doctor` reports analysis ready, exact rebuild not ready. `make verify`
authenticates target/signatures/imports but fails on the pre-existing packet
hash mismatch for `../../../src/node115-base/src/l1_map.rs`; the packet does not
change that file. `make reproduce` passes. `make catalogue-check` fails on the existing byte
evidence digest for `RE-004-i3908-a-perp-amounts/records.json`; no catalogue
inputs are changed here. Focused replay and compiler tests,
manifest checks, two absolute-path replays and `git diff --check` pass. The
unsharded full test suite was not run, per coordinator instructions. Repository
catalogue/source files were not changed.

Next bounded question: recover the payload cleanup at `0x1732180` and the
precise dependency ABI/build context, then attempt complete compiler parity
without masking the current layout differences. This packet resolves the
wrapper control flow, not those dependency bodies or the original task's
full private-fork acceptance criteria.
