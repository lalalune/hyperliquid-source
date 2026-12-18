# RE-008 #3926 · Constructing vote data at 0x59608b0

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference tree c4898211e5a91753f8175161261137a5c96d13eb. Static analysis only.

## Evidence

Can a Rust constructor reproduce the selection of **two distinct rounds**
and the payload passed to the digest routine? The earlier
[certificate analysis](../RE-008-node115-hotstuff-vote-and-qc/vote-certificate-rounds/)
established field provenance. This packet compares the whole compiled function.

All addresses are ELF VAs. At 0x2e083ed in [0x2e07a00,0x2e08745) the
caller uses RELATIVE slot 0x64e86e0 with output rsp+0x440, address
rsp+0x80 and block rsp+0x280. The next load reads output+0x40 and
passes it in RDX through 0x64e64b0 to 0x595e5c0. The constructor
occupies the complete .text FDE [0x59608b0,0x5960987).
[Raw instructions and comparisons](offline.log) show these choices.

* The sentinel 0x8000000000000001 at block+0x18 selects the QC at
  +0x20 and base round at +0x50. Otherwise the base comes from +0xa0,
  even when the extra QC at +0xa8 is present. A sentinel there selects
  the high QC at +0x18 instead.
* Output+0x30 is the saturating successor of that base. Output+0x38
  copies selected QC+0x30. Output+0x40 takes QC+0x38 if its saturating
  successor equals QC+0x30, or QC+0x40 otherwise. At two maximum words
  this chooses +0x38. Wrapping would choose +0x40.
* At 0x596094c the digest receives the output pointer and a stack
  descriptor containing tag zero and the original block pointer.
  The constructor copies 16 bytes from QC+0x20 to output+0x20 and
  20 address bytes to output+0x48. The names in [vote.rs](vote.rs)
  are model interpretations.

## Implementation and comparison

[build.sh](build.sh) adds the independent constructor to the MIT
[batch 23 harness](../RE-008-node115-consensus-identity-batch-23/source/).
Moving the address declaration first retains its physical offset and
changes copy order. The cold annotation and disabling LLVM CodeGenPrepare
are code generation choices. The default pass produces 209 bytes with
an indexed load. Wrapping the lookup increment produces 210 bytes.

Both fresh builds give the same [object bytes](bodies.bin) and
[report](census.json). Of 215 bytes, 211 match raw and 211/211 match
outside one PLT32 displacement at +0x9d. With S=0x57e8d40, A=-4 and
P=0x596094d, S+A-P reproduces all four remaining bytes. The inspection
link calls the same compiled symbol. All 215 low-bit mutations fail
the comparison or the destination check. Truncation and extension fail.
Object and linked constructor unwind records match without trimming.
There is no constructor LSDA or vtable.

The same build also reproduces the registered digest helper, 741/831
raw and 719/719 outside 28 fields. Batch 23's operand checks include
the domain string and nine jump table entries. The helper's object and
linked FDE tails have four extra DW_CFA_nop bytes. The checker retains
both tails and uses unwind_compare_115 to verify the padding difference.
Only the constructor receives new credit.

## Reproduce

Use the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Use fresh output directories.
The initial capture added --record to the checker.

```sh
set -eu
p=research/work-items/RE-008-i3926-vote-59608b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/vote-59608b0-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
```

## Limits

The two-crate rustc harness permits unresolved allocator symbols at
inspection link time. No program was run. Batch 23 uses stand-ins for
encoding and sponge operations. Their behavior, the original type names,
compiler options, integrated link and whole-component identity remain
open. No gate change. Next trace the same round fields through vote
validation and compare that caller's generated code.
