# RE-010 #3928 · Can the vote's delegated total reach both concrete Rust map helpers?

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial paired main `7e3a3e2f96ee21726add273531791fe1555c8eb8`.
The shared checkout advanced to `e66749bc19166b3e5412517ffb857d91c98f686a`.
A path-limited git diff found no changes to the ELF, the two registry shards
or the three source packets below. Offline local history only. No PR or gate request.

## Before and after

[Batch 5](../RE-008-node115-staking-identity-batch-5/) designated the ring
search and B-tree step as contracts. The wave-2 placement in
[specs.json](../RE-009-i3928-staking-relocations-wave2-115/specs.json)
binds the sum's operand at +212 to `node115-rsc-37c3960`, a separately built
sysroot representative. The four starts already have windows in
`research/byte-windows/{fp-staking,dep-rust-alloc-01}.json`.

This build resolves the three direct calls to the actual definitions from
one compilation using the same concrete delegation type throughout. The
tree helper contains the complete traversal. The ring path calls the
compiler's binary search directly. There is no intervening wrapper jump.
The new evidence concerns those typed call relationships. Zero new
registered bytes. Original type names and exclusive type identity remain open.

## Evidence

All addresses are original ELF VAs. At `0x3c341ef` in the vote FDE
`[0x3c33f10,0x3c348ae)`, `ff 15 8b 37 8b 02` uses GOT slot `0x64e7980`
with R_X86_64_RELATIVE addend `0x4221a90`. The caller is context only.

| Complete .text range | Role | Raw equal | Placed | Fields |
|---|---|---:|---:|---:|
| 0x4221a90..0x4221c9b | delegated total | 513/523 | 523 | 3 |
| 0x434f410..0x434f57b | checked sum | 359/363 | 363 | 1 |
| 0x37c3960..0x37c3b7a | tree step | 522/538 | 538 | 4 |
| 0x4551930..0x4551af7 | ring search | 435/455 | 455 | 5 |

The total calls search at `0x4221b71` and sum at `0x4221c7c`. The sum calls
tree_step at `0x434f4e3` (`e8 78 44 47 ff`). The value pointer in RDX
supplies the first word at `0x434f54a`. Unsigned carry at `0x434f550`
leads to zero EAX. The caller selects the result with CMOVNE at
`0x4221c85`. The ring advances 48 bytes and uses value offset 24.
The total loads memcmp into RBP at `0x4221ac9`, then calls RBP at
`0x4221b11`. This and the search's five memcmp references use GLOB_DAT
slot `0x64dfb50`. Both tree panic calls use `0x64df830` → `0x1680c10`.
Both compiler Location objects match the target fields and filename
through their respective relocations (navigate.rs 534:47 and 161:36).

**Inference.** A sorted ring or B-tree indexed by 20-byte addresses,
with 24-byte delegation values, accounts for these instructions. The
first word is interpreted as delegated wei. Missing users and overflowing
sums contribute zero. The lock timestamp and outer tail remain unobserved here.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.14.10,
Capstone 5.0.7 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
p=research/work-items/RE-010-node115-i3928-pair-a
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier uses only temporary directories under `work/i3928-pair-a`.
Use --write to regenerate records.json and target.txt. The former retains
the exact compiler invocation, input and object hashes, FDEs, full raw
bodies and every symbol, offset, addend and destination. The latter has
the complete target disassembly. The MIT probe adapts batch 5, [batch
18](../RE-008-node115-staking-identity-batch-18/) and the
[vote lock layout](../RE-008-staking-vote-locks-4221ca0/). Rust sysroot
only, no Cargo graph. Sequential builds use four codegen units and one
LLVM thread, object output only. Only the independent Rust test executes.

## Implementation and comparison

The verifier checks the CIE encoding and PC-relative FDE extents, full
decoding and internal branch targets, and complete STT_FUNC sizes.
For each zero compiler operand it calculates S + A − P with A = −4,
using the destination VA for PC32/PLT32 and slot VA for GOTPCREL.
No other adjustments. Two builds yield identical object hashes and records.
Of four bodies, zero raw-equal, four relocation-only, zero unmatched.
Raw equality is 1,829/1,879 bytes, with 1,827/1,827 outside the 13 fields.
All 1,827 single-byte mutations outside the fields, 13 destinations shifted
by one and four truncated bodies fail. A next_back mutation yields 699
bytes versus 538 and is rejected without aligned credit. The test uses
a u128 oracle for all four ring/tree combinations, including empty, missing,
zero, exact maximum, overflow and 128 rows. See [validation.log](validation.log).

## Results and limitations

No claim for the linked image, CFI/LSDA identity, downstream panic or
libc code, target execution or a component gate. Exploratory lock iteration
variants retained a size mismatch (values_mut 667 vs 668). The withdrawal
collector experiments also produced no match. Neither is counted here.
Next isolate why the lock update at `0x4221ca0` reads the deadline before
its first mutable iterator step.
