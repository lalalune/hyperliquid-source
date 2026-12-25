# RE-007 #3916 · Spot fee pools and allocation failure prefix

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The question is
whether independent Rust can reproduce the two previously short bodies
and account for every external operand. All addresses are ELF VAs except
the explicit file offsets below. Both intervals are half-open.

| Complete FDE and Rust STT_FUNC | Prior bytes | Object raw equal | Outside RELA | Placed raw equal |
| --- | ---: | ---: | ---: | ---: |
| 0x3d4e560..0x3d4e8ff, fee pools | [921](before/pools.bin) | 781/927 | 771/771 | 927/927 |
| 0x3d5e540..0x3d5e817, allocation | [718](before/prefix.bin) | 663/727 | 663/663 | 727/727 |

The original rejected objects come from the reference revision above.
Their hashes are fixed in the replay. The independent
[fee-pool rebuild](../RE-007-risk-spot-pools/) subsequently reached the
same 927-byte object. Replay checks this agreement before exporting the
two placed comparisons.

## Evidence

Change types: non-ui

Proof of change: [spot.rs](spot.rs) snapshots the borrowed token index
and separates the fallible conversion from its unwrap. This recovers the
index spill across unsigned division. The allocation model keeps an owner
guard for unwind cleanup and explicitly unwraps the ratio estimate.
[place.py](place.py) erases both target bodies in memory before resolving
55 compiler relocations. [check.py](check.py) then checks the complete
result, every referent, callers, drop and formatting paths and unwind data.

Test results: Two fresh rustc builds agree on both objects, the Wei
library and the linked witness. All 11 [fixtures](tests.rs) pass with
ordered reads and again with ordinary reads. They cover layout, both
sides, all five carry exits, signed minimum, invalid scale and index,
high product and quotient words, binary64 ties and saturation, empty
and filtered input, stopping before a bad tail and error replacement.

Runtime logs: [offline.log](offline.log) records commands, versions,
hashes, raw bodies, disassembly, caller excerpts, relocation choices,
tests and controls. Only the new Rust test programs executed. No
captured node or visor execution.

## Reproduce

Run from the repository root on Linux x86-64 with a fresh output path.
The recorded run used Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
rustc and Cargo 1.95.0 and LLVM 22.1.2.

```sh
p=research/work-items/RE-007-risk-pools-115
sha256sum -c "$p/MANIFEST.sha256"
bash "$p/run.sh" work/risk-pools/placed-proof
```

[run.sh](run.sh) builds tikv-jemallocator 0.6.0 offline from the
node115-risk-question-template Cargo.lock, shared by both builds.
The vendored allocator emits two cfg warnings. The MIT [Wei implementation](../RE-004-node115-wei-ref-debug/harness/wei.rs)
is compiled separately. Each rustc invocation uses edition 2021, opt-level
3, checked overflow and one codegen unit. The witness retains linker
relocations. The default run verifies committed extracts. Append
`--write` to regenerate the three files named at the end of the log.

## Implementation and comparison

### Ordered pool updates

The 210-instruction body begins at file offset 0x3d4d560. Caller
0x3c0d3c8 checks the first result flag before subtracting the amount.
Caller 0x3c0ed32 sets CL to one. RDI addresses two optional u64 outputs,
RSI the four pool words, RDX the token index by reference, R8 the price,
R9 the fee record and the stack supplies metadata. The name ask for
side one follows [spot settlement](../RE-010-node115-exchange-spot-settlement/).

For side s, nonzero input +96 adds to pool +8s and nonzero +104 adds
to +24−8s. Only offsets 0 and 16 convert. Metadata +32/+40 locates a
344-byte token, whose asset starts at +48. The scale helper checks
10 raised to the difference of bytes +25 and +24. Unsigned division
uses the entire u128 product and truncates. The model requires nonzero
price. A high quotient word reaches cl_trait.rs:940:73. A zero quotient
still yields Some(0) for a nonzero input.

Three more additions use +16+8s. Referral +8 depends on the low bit
at +0. Builder payment +64 depends on the signed overflow flag after
subtracting +40 from zero, excluding exactly i64::MIN. Trial +112
requires a nonzero amount. Carry precedes each store and leaves earlier
writes intact. The five failure sites correspond to lines 995, 1003,
1015, 1023 and 1031. The names are inferred from the callers.

### In-place distribution

The 166-instruction body begins at file offset 0x3d5d540. At 0x3bfd4d6
the caller passes base, cursor, capacity, end and five pointers at
+32/+40/+48/+56/+64 for target, denominator, minimum, running total
and error. Two volatile reads of initialized fields constrain capacity
before cursor, matching +0x17 and +0x1b. Ordinary reads swap them and
leave six differing bytes at offsets 23, 25–27, 29–30. This is a
code-generation choice. The machine code establishes neither volatile
source semantics nor concurrent access.

Each 32-byte row transfers a 24-byte prefix. The 20-byte ID is inferred
from the [holder pipeline](../RE-007-node115-spot-clearinghouse-accounting/).
The final u64 divided by the denominator in binary64 must be in [0, 1.01].
NaN and a positive infinity fail at spot_clearinghouse.rs:959:98.
The caller checks the denominator before calling. The accepted ratio
times target converts by saturated truncation. Strictly smaller amounts
than the minimum are skipped. Carry leaves the old sum, replaces the
error, stops iteration and returns the previous prefix in its original
allocation. The caller tests absent tag 0x1a2 first and frees a failed
prefix at 0x3bfd760..0x3bfd781. The wrapper models this handoff only.

### Error representation and placement

The table at 0x6479d10 gives size 112, alignment 16, drop 0x3d57b80
and Debug 0x46ef6d0. The latter reaches 0x46ef710 through 0x46dd810.
Signed table entries at 0x7d8c1c dispatch 0xc3 to “Add result error”
and 0x109 to “Could not evenly distribute token balances”. The drop
tables at 0x7bca70 and 0x7bcce0 select return and string disposal,
respectively. The detailed 0x109 string at +8 uses the 0x444ed0
template and formats both numbers as Wei(n). The 0x64e78e8 slot also
appears at 0x3bfd877 and 0x3bfd992. The producer writes the amount at
+32. Its later use is unresolved. Other error variants are stand-ins.

[bodies.bin](bodies.bin) holds both unmodified compiler bodies.
[records.json](records.json) lists the 39 and 16 four-byte fields,
addends, referents and unwind tables. [placed.bin](placed.bin) applies
only PC32, PLT32 and GOTPCREL using destination − 4 − field VA.
The placed comparison has zero masked bytes.

* Seven other FDEs provide 20 references, including all numerical
  constants in 0x3d4e900, both drop paths and the PLT resume stub.
  The latter has an independent _Unwind_Resume JUMP_SLOT.
* The allocation format is unique. Of 96 copies of the Result unwrap
  string, 95 have a decoded LEA into RDI in another FDE. This leaves
  0x7bd58a. The destructor and dimensions select one error table.
* One contiguous run of six cl_trait.rs Locations matches conversion
  followed by five additions in source line order. One Location names
  spot_clearinghouse.rs. The log maps each model statement to the
  target path, line and column. The linked witness uses its own path.

FDEs 0x125b858 and 0x125d6bc have 13 and four call-site rows. Both
84-byte FDEs and the shared 32-byte CIE match after resolving the
personality slot, CIE, entry and LSDA pointers. LSDA records at
0x305378 and 0x30601c match all 85 and 27 bytes. The verifier rejects
a one-bit edit at every byte of each object and its target (3,308 cases), eight extent
changes, a shifted destination for every operand and missing, duplicated,
shifted, mistyped or wrong-addend relocations. It also checks unwind
mutations, all internal branch targets and both historical mismatches.

## Results and limitations

The two placed functions match 1,654/1,654 bytes. Auxiliary comparisons
for scale, Debug, Wei and its name adapter match outside compiler RELA.
The linked division and fmt::write helpers match 190 and 448 raw bytes.
The linked destructor (106/842), format_inner (422/408) and sdallocx
(152/165) differ in size. Other linked helper differences remain in
the log. No helper registration, whole-ELF equality or gate change is
requested. The next question is which additional active error layouts
explain the full 0x3d57b80 drop dispatch and the consumer of error +32.
