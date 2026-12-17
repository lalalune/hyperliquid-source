# RE-012 #3921 · Timed reads of category and annotation maps

Component `info-api`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `21d8f475121c0112db234857c34d73cedbb31ecd`. Static analysis only.
The question is when these readers take the shared lock, record writer
overlap and release the map on failure. Coordinates are linked ELF VAs.
Names follow the [query map](../RE-015-node115-info-api-query-map/query-map.json).
The comparator imports the digest, ELF/FDE reader and cleanup anchors
from [query cleanup](../RE-012-info-query-cleanup-115/census.py).

## Observations

| Request | Calls from wrapper | Complete timed read FDE | Reader |
|---|---|---|---|
| perpCategories | 0x29d0479, 0x29d0c82 | 0x2a3f080..0x2a3f6e7 | 0x2cf9fd0 |
| perpConciseAnnotations | 0x29c91d9, 0x29c99e2 | 0x2a46780..0x2a46de7 | 0x2cfa1e0 |
| tokenConciseAnnotations | 0x29bf929, 0x29c0132 | 0x2a5b250..0x2a5b8b7 | 0x2cfa3f0 |

Offsets below are relative to each timed read. Each has the same sequence
with distinct reader and destructor references. The [record](comparison.json)
retains both complete code streams, original call bytes, frame records,
compiler relocations, target references, constants, dynamic slots and call
site tables. Each query has two reader calls at +0x102 and +0x220. Both
pass the qword at +0xb00 of the context, selected by a nanosecond sentinel
of 1,000,000,000 at context +0x128. The lock at context +0x6a8 increments
by 16 with cmpxchg or takes the slow path through 0x64e0fd8. It decrements
by 16 at +0x356 with xadd. The slow release uses 0x64e0fe8.

With a time origin, both subtractions use 0x5c84210 after 0x5c842e0.
The first multiply at +0x1ed and second at +0x2ab form nanoseconds.
The add with carry, negation, sbb and OR saturate values above u64::MAX.
The stamp at context +0x118 is loaded **after** the reader while the
guard is still held. A zero stamp skips the second subtraction and yields
no sample. Otherwise the unsigned maximum of start and stamp is subtracted
from end, clamping a borrow to zero. A missing start selects the stamp.
A missing end gives zero seconds. Conversion uses 0x451210, 0x450170 and
1e9 at 0x458d50. The sample call at +0x4b9 uses context +40, a 24-byte
label and the double. Slot 0x64e7058 resolves to 0x4771f70.

A separate call at +0x458 through 0x64e1028 receives 50 if the two flags
permit. The sum of acquisition and held seconds must exceed 3.0 at
0x459608 to load the configuration through 0x64e0918. Only values
14, 15, 19, 20, 21, 22 and 32 pass the range check and 0x10078c000 mask.
This path can initialize the second cell at 0x64f01c0. Its result is
unused here. Both slow paths call through 0x64df9f0. Their tables at
0x6411220 and 0x63fe250 point to separate shim and closure pairs.
The two source locations for each table identify std sync/once.rs
at line 219 columns 20 and 49.

## Inferences and implementation

The profile interpretation follows the [lock evidence](../RE-012-node115-lock-profiles/README.md).
The 0x4771f70 call records overlap with a pending writer after the lock
has been released. The independent sampler's return is ignored.
Names for the two globals, exact atomic ordering, concrete label and
context types, and the Result model for deque/tree ownership are
hypotheses. The Rust probe uses three typed arms, parking_lot 0.12.5,
tikv-jemallocator 0.6.0, local forwarding functions for the direct reader
edges and external Rust declarations for opaque operations. It implements
the timed reads only. It does not implement the readers, decide the
contents of the static configuration or establish the effects of its
initializers. No captured code or probe runs.

## Comparison and controls

All three producers are **extent mismatches**. The initial category
probe with explicit guard drop and local result tuple produced 1,557 B.
Consuming the guard in run_locked and passing the tuple to finish gives
1,569 B and 317 instructions each versus 1,639 B and 325 instructions.
The target copies 32 bytes after both reader calls. Stack allocation is
0xd8 there and 0xe8 in Rust. Rust emits an additional panic-in-cleanup
call where the target shares a landing pad. The FDE programs and the 16 LSDA
ranges differ. No truncation, aligned-byte metric or credit for these bodies.

The verifier walks all decoded instructions from entry, following taken
and fallthrough edges, normal calls and their LSDA cleanup destinations.
It compares ordered hashes of branch mnemonics, calls, actions, RIP
references, atomic operations, selected context offsets and arithmetic.
It follows unconditional jumps and collapses unselected instructions,
including most register, stack and copy operations. Shared terminal paths
can therefore match separate copies. The 50 compiler fields and 49 target
references per producer are recorded separately. Bindings are target-informed,
including the two uses of a shared source Location object. This check
cannot prove register dataflow, argument equivalence or byte identity.
Separate checks verify operands of the saturation and overlap sequences,
405 algebraic boundary cases and all 256 configuration bytes. Changing
the reader by one, removing the post-reader cleanup or changing jbe to
jb at the three-second boundary must fail.

The same builds emit these complete auxiliary FDEs.

| Group | Targets | Raw | After placement |
|---|---|---:|---:|
| Three drops per query | 0x29e7f70, 0x29f0ef0, 0x29e3b90, 0x29e87b0, 0x29f2330, 0x29e4f10, 0x29e8b80, 0x29f2510, 0x29e51a0 | 825/1005 | 1005/1005 |
| Shared Once shim and closure pairs | 0x1774c80, 0x1774bf0, 0x1568980, 0x155fd80 | 312/360 | 360/360 |

Each field uses S + A − P with A = −4 (PC32, PLT32 or GOTPCREL).
There are 45 drop and 12 method fields. The plain drop's outgoing
destinations supply the collection anchors. All placed bytes agree
without masks, and a change to each placement is rejected. The helper
CFI agrees allowing a four-byte nop suffix. Drop call-site tables match
and the four methods have no LSDA. The table words and location records
are compared before relocation, then their pointer fields checked against
RELATIVE records. Initializer bodies, CIE/personality identity, helper
closure and final ELF layout remain open. All auxiliary windows already
have owners. No registry additions or gate requested. Next investigate
the ownership transfer immediately after the two reader calls and the
shared terminate pad at +0x628.

## Reproduce

From the root on x86_64-unknown-linux-gnu with rustc 1.95.0
(59807616e, LLVM 22.1.2), Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. Use fresh build directories and a populated locked
cache. See [offline.log](offline.log). The release profile uses ThinLTO,
16 codegen units and overflow checks.

```sh
p=research/work-items/RE-012-info-timed-reads-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --check --manifest-path "$p/Cargo.toml"
for d in work/i14a work/i14b; do
  cargo +1.95.0 rustc --release --manifest-path "$p/Cargo.toml" --target-dir "$d" --offline --locked -j 5 -- -C save-temps
  python3 -B "$p/compare.py" "$d"
done
```
