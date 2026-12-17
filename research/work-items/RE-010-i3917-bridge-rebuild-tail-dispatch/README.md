# RE-010 #3917: complete normalized head/tail dispatch recovery

- Component allocation: bridge request ABI / word encoding; underlying helper
  attributed to the ethabi dependency, not newly discovered first-party code.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `28db14324bba70fec04fd2692ad2adbec7958044` (coordinator snapshot).
- New source: independently authored MIT Rust. Static target inspection only;
  only authored fixture executables run. No signing, target execution or network.
- Claim: complete dispatch-function recovery with explicit helper boundaries;
  fresh compiler comparison is an extent mismatch. No gate/coverage changes.

## New gap and overlap

Earlier bridge token-path/preimage packets observe selected static request
paths. The recursive-size packet recovers size projections, and the raw/head
writer packets recover separate writer functions. The vendor overflow census
already registers this dependency body. None supplies this independently
compiled complete five-class dispatch loop and its observable overflow ordering
controls. The prior native-head-writer worker result is deliberately not redone,
although absent from this snapshot. Reviewed the relevant packets, owned bridge
crates, focused vendor window, component allocation and empty seed catalogue.
`focused-inputs.json` preserves just those focused records; replay needs no
historical Git objects, prior packets or changing shared catalogue files.

## Original observations

`target.json` authenticates the complete target digest, actual FDE/CIE offsets,
full function/helper body hashes, decoded CFG edges, all RIP-relative operands,
ELF RELATIVE relocations, switch table and a caller xref. `observations.asm`
contains only the complete 370-byte function. Addresses are ELF VAs:
`0x169e1d0..0x169e342`, file offset `0x169d1d0`. Every byte decodes.
Caller `0x169e445` in FDE `0x169e350..0x169e59b` calls this function.

Observed input is output-vector pointer RDI, normalized-node pointer RSI and
node count RDX. Nodes have stride 32. Three passes operate on the sequence:

1. Call head size for each node and check the unsigned u32 sum. Empty input
   returns without touching the output. Head-sum failure precedes any write.
2. Write each head using the current offset, then call tail size and check its
   addition. **The last addition is checked too.** Failure preserves already
   written heads, but no sequence tails have yet been emitted.
3. Dispatch classes 0/1 to no tail, class 2 to raw-token writing using pointer
   +8, class 3 to recursion using child pointer +16/count +24, and class 4 to a
   count word followed by the same recursion. The table at `0x47b770` selects
   `0x169e290, 0x169e290, 0x169e2ab, 0x169e31c, 0x169e2ba` respectively.

Array count writes 28 zero bytes followed by the low 32 bits of child count in
big-endian order. The count is read as usize for traversal, but narrowed through
EDX/R15D for the word. Recursive offsets start from the child head sum, not the
parent offset or the preceding count word. Native output Vec fields are
capacity/pointer/length at +0/+8/+16. Growth precedes the count write when full.
The implementation's checked sums and five arms preserve these observations.
The semantic variant names are inferred, not original source identifiers.

## Implementation, calls and comparison

`dispatch.rs` independently implements the complete orchestration as
`append_sequence`. Its `#[repr(u32)]` enum has tag +0, scalar count +4 and raw
payload pointer +8; composites carry Vec capacity +8, pointer +16 and length
+24. The authored executable checks these layouts, the 32-byte stride/alignment
and the output Vec layout against this compiler. Invalid enum discriminants and
invalid pointers are not accepted inputs and are never constructed.

Four extern Rust boundaries remain explicit: they are **not helper recovery**.
`driver.rs` links authored size implementations and recognizable writer spies.
The spies deliberately emit framing markers rather than real ABI token words;
this tests call order, arguments, output preservation and dispatch in isolation.

| Authored boundary | Target call / destination |
| --- | --- |
| `head_size` | `0x169e205 -> 0x169e650` |
| `write_head` | `0x169e22a -> 0x169e5a0` |
| `tail_size` | `0x169e232 -> 0x169e6d0` |
| `write_raw` | `0x169e2b3 -> 0x169df80` |
| recursive `append_sequence` | `0x169e30d`, `0x169e329 -> 0x169e1d0` |
| Vec growth | slot `0x64e2160 -> 0x169c890` |
| checked-add failure | slot `0x64df520 -> 0x1681da0` |

Two sequential fresh builds produce identical objects. The complete authored
body is **394 bytes**, versus **370 target bytes**. `comparison.json` preserves
raw compiler bytes, hashes and all 14 actual RELA records. No aligned percentage,
truncation, padding, normalization masks or relocation placement is applied.
The source uses GOTPCREL helper/recursive calls instead of the target's direct
calls, its own switch table and `Option::expect_failed` panic messages/Locations.
Target Location pointers `0x6408e48` and `0x6408e30`, native arithmetic panic,
allocator/growth implementation, unwind behavior and transitive helper identity
remain unresolved. These dependency differences are not masked into equivalence.

## Replay and controls

From repository root, no arguments, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (`59807616e`, LLVM 22.1.2), Linux x86-64:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-tail-dispatch/replay.py
make doctor verify > work/w32-final-doctor-verify.log 2>&1
make reproduce > work/w32-reproduce.log 2>&1
git diff --check
```

Rust flags: edition 2021, opt-level 3, overflow-checks yes, codegen-units 1;
packet/work prefixes remapped to fixed virtual paths. No Cargo dependencies or
new crate graph. Replay builds sequentially, writes only ignored `work/`, and
validates the packet manifest before inspecting the authenticated ELF.

There are **2,259 fixtures**, including **75 overflow cases**, all five classes,
empty/nested groups and arrays, count/offset boundaries, nonempty output prefixes
and capacities 0/1/64. Huge virtual sizes use helper spies rather than giant
allocations. A fixed seed generates bounded trees. The Python oracle computes
prefix-sum offsets with unbounded integers and explicit u32 limits; it checks
complete event traces and output including partial output on panic. Counts over
u32 for actual array allocations are inspected statically, not allocated/tested.

Five independently compiled mutants fail: little-endian array count (675 cases),
missing array count word (840), omitted raw tail (1,122), traversing static-group
tails (840), and wrapping tail-offset addition (27). In addition, 391 integrity
controls change every target-body byte individually, truncate the body, and
change each switch-table byte. These are commitment controls, not execution of
modified target instructions or a behavior differential against captured code.

An initial inspector run failed its caller-xref assertion because it used the
Capstone register operand tag instead of the immediate tag. Correcting the
operand classification restored the required xref check; no check was removed.
Original failure output is in `inspection-error.txt`; successful output is in
`validation.txt`. Repository doctor/verify and
inventory reproduction passed; full suite/catalogue remain coordinator-owned.

## Remaining scope

This completes one orchestration recovery with explicit callee boundaries. It
is not an integrated request encoder, native helper ABI link, allocation-failure
proof, first-party byte recovery or whole-ELF identity. Next bounded question:
join the normalized dispatch function to separately validated native writers and
size helpers while reproducing the direct-call compiler/linkage context.

Final validation: the no-argument replay passed both at `/home/user/jobs/6` and
at `/home/user/jobs/6/work/w32-tail-isolated-root`. The latter contains only a
copy of this packet and the authenticated ELF, with no other repository inputs.
The isolated command was `cd work/w32-tail-isolated-root` followed by the same
no-argument replay above. Complete object hashes and all checks agreed. Final
`make doctor verify`, `make reproduce`, manifest validation and whitespace
checks passed. No full-suite or catalogue result is claimed here.
