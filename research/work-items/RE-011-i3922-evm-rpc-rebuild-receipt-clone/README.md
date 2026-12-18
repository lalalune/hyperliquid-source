# RE-011 #3922: complete receipt-clone compiler comparison

Component: evm-rpc, fee-history reward inputs. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference snapshot: `d5b5674f36e497e62eba497860bcba06577a1536`.

**New result:** independently authored Rust compiles the complete receipt-array
clone candidate into 357 bytes, compared with the complete 354-byte native
unwind body. This is an **unmatched candidate**, not byte identity. The initial
334-byte derived-Clone trial is also preserved and rebuilt. No normalization,
byte transplantation, padding, truncation, matched-byte percentage or gate change.

## Scope and prior evidence

The reward-construction packet already establishes the semantics of receipt
cloning and its fee-history caller. Those observations are credited, not new
findings. Its precise receipt record, the evm-rpc component record and empty
seed record are frozen in `inputs.json`. A start/end intersection check of the
snapshot's root byte registry and every declared shard found no registered
comparison for this body. Visible references occur in reward construction,
reward emulation and whole-future packets. The saved reward-collector increment
`15e534cdd9c464fc76f8b6eab90a6160543a337d` is excluded even though absent here.

This increment closes the previously unmeasured complete compiler-body comparison
for the receipt clone immediately before reward collection. It changes only this
new packet. No registered source is modified; no prior packet, shared crate or
mutable registry is a replay dependency. The source uses Rust std alone and does
not introduce a Cargo graph. New code is MIT, authored from static instructions.

## Original observations and boundaries

Coordinates are original ELF VAs; ends are exclusive. The body is
`0x234ae90..0x234aff2`, file offset `0x2349e90`, with 90 decoded instructions.
The FDE at `0x10fa7c4`, its CIE and LSDA pointer are pinned as original bytes
in `target.json`; the replay checks their encodings and extent independently.
The caller at `0x2a20d44` directly targets the start. The single normal return
is `0x234afc3`; the exception landing region starts at `0x234afd2` and ends in
external resume/panic calls. Every local branch targets a decoded instruction.
This establishes the complete bounded unwind body, not all transitive helpers.

The source expresses the observed pointer-range iterator over 40-byte rows,
24-byte owned payload descriptor, cumulative qword at 24 and raw bytes at 32/33.
It snapshots the scalar fields before cloning the payload, retains order, and
collects into an owned vector. Original Rust type names and byte discriminants
remain unknown. Six tail bytes are padding, not a defined output value.
The model payload is a byte vector; the target's nested receipt-log clone at
`0x23217f0` is **not reconstructed by this model**.

## Compiler and call-target comparison

`comparison.json` retains both full compiler bodies as hex, their hashes,
complete ELF relocation records, target calls and CFG; `target.asm` and
`source.asm` retain the final bounded disassemblies. Builds use pinned rustc
1.95.0, edition 2021, opt-level 3, one codegen unit, default unwind panic and
PIC relocation behavior, emitting an unlinked library object. No linker or LTO
claim is made. Full compiler version is in the comparison record.

| Candidate dependency | Native site / destination | Remaining gap |
| --- | --- | --- |
| `alloc::raw_vec::handle_error` | `0x234aecb`, `0x234afcc` / GOT `0x64df498` → `0x141e264` | Native two failure sites versus one candidate site; panic closure unproved |
| Rust allocation shim and allocator | `0x234aeee` / `0x6355830`; `0x234af10` / `0x63577f0` | Native malloc/aligned-allocation branch differs; shim call is candidate-only |
| `Payload::clone` | `0x234af56` → `0x23217f0` | Byte-vector model versus nested log clone; candidate GOT versus direct call |
| `Vec<Receipt>` drop glue | `0x234afdf` → `0x2315060` | Different payload destructor and allocation dependencies |
| `_Unwind_Resume` | `0x234afe7` → PLT `0x63f0a50` | Unplaced source PLT relocation; native LSDA/runtime closure unproved |
| No candidate counterpart | `0x234afec` / GOT `0x64df4c0` → `0x1680cab` | Native panic-during-cleanup path absent from this simpler model |

The final candidate has four GOTPCREL and two PLT32 relocations, all with addend
-4. They remain unplaced; none is masked. Stack/register allocation, empty-path
placement and row stores also differ. The three-byte extent difference must not
be mistaken for three differing bytes or near identity. Original build options,
allocator behavior, helper bodies, exception tables and whole-ELF identity remain
open. There is no integrated RPC replacement or target execution claim.

## Replay and controls

From repository root on Linux x86-64 with installed rustc 1.95.0, Python,
Capstone and pyelftools:

```sh
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-receipt-clone/replay.py
```

No arguments, network, historical Git objects or captured-code execution are
required. The script authenticates the packet and entire #115 artifact, checks
original spans and actual RELA records, compiles both source trials, compares
stored output and runs only authored tests. `--record` explicitly regenerates
comparison/disassembly/test-log output during development; normal replay is
read-only for the packet. Temporary build products go under ignored `work/`.

Two authored Rust tests cover 33,411 iterator subranges including empty and
exhausted ranges, all byte values, u64 cumulative boundaries, nonuniform payload
lengths, output order, input preservation and independent cloned ownership.
Another 561 injected payload failures check that precisely the already cloned
prefix is dropped and the source survives. Test-only clone/drop counters model
helper failure; they do not establish native panic/destructor behavior. Impossible
invalid pointers, impossible allocation lengths and allocator exhaustion are
not exercised.

Four source mutations (cumulative change, byte change, reversed order and empty
payload) must fail the tests. Four static controls independently reject a changed
cumulative-field displacement, changed loop successor, changed nested-call target
and truncated body, without relying on the outer image hash. The compact raw
Rust outcomes are in `checks.log`; comparison fields record all eight controls.

During checker development, the initial cumulative-field mutation mistakenly
changed the following instruction and was accepted; replay failed rather than
bypassing the control. It now mutates the actual displacement at body offset
0xbd. Two CIE guard revisions failed due to an incorrect copied constant and
slice end; the final guard checks the authenticated 12-byte augmentation span.
Both compiler trials remain unmatched. No negative result was converted to credit.

`make doctor verify` and `make reproduce` passed (verbose logs under `work/w44`).
Final verification and two isolated absolute-path replays are recorded in
`validation.log`. Each isolated copy needs only this packet and the authenticated
artifact. Full suite and catalogue checks remain coordinator-owned.

Next question: recover the nested receipt-log payload and its destructor before
attempting native allocator/LTO closure for this complete wrapper.
