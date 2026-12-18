# RE-009 #3923 | When do the three ABCI LtHash stores discard a batch?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 3c416e953e. The three incoming direct calls are in registered
ABCI replacement functions. This is the basis for allocating these store
instances to abci. It does not identify the owning Rust crate of generic DB code.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, rustc 1.95.0 (59807616e, LLVM 22.1.2):

```sh
p=research/work-items/RE-009-i3923-abci-lthash-stores
mkdir -p work
python3 -B "$p/check.py" >work/abci-stores.log
cmp "$p/offline.log" work/abci-stores.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The original registration used `python3 -B "$p/check.py" --register`
then `make catalogue`. Replay is read-only outside ignored work/. The checker
uses the digest-checked allocator prefix from RE-009-node115-abci-root-node-drop
and FLAGS from RE-009-i3923-abci-lthash-erase. It compiles probe.rs twice in
separate directories with the command in offline.log. No external crates,
link, node execution, database operations or network. The only arithmetic
fixtures are const assertions. records.json preserves full ELF VA ranges,
native hex, direct and RIP-relative references with relative relocation
readback, and each compiler object's relocation list. stores.bin contains
the three complete Rust function sections in record order.

## Evidence

| Row | Caller VA and call | Target FDE [start, end) | Native bytes | Rust bytes | Lookup | Optional record | Serializer |
| --- | --- | --- | ---: | ---: | --- | --- | --- |
| Account | 0x3c28d80 at 0x3c29062 | 0x3d49a60..0x3d4a1e5 | 1925 | 1815 | 0x3704e80 | 0x452a200 | 0x38c3e70 |
| Bytecode | 0x3c28a90 at 0x3c28d10 | 0x3d48af0..0x3d4926c | 1916 | 1812 | 0x3704880 | 0x452a3e0 | 0x3916360 |
| Slot | 0x3c287d0 at 0x3c28a6b | 0x3d49270..0x3d49a55 | 2021 | 2165 | 0x3704210 | 0x452a5c0 | 0x43c43a0 |

All six bodies decode completely. The native rows use indexed .eh_frame
extents. The Rust rows use ELF STT_FUNC sizes. In the log and records,
each native VA or object offset list gives the saved increment, first mode
load, plain block, named block, put, second mode load, destroy call, add
block and write call in that order.

### Observed control flow

The null pointer at row +24, +32 or +56 goes directly to the write path
after creating a batch. The three upstream callers supply references.
For a present value, a guard at table +0 selects tracking. The account and
bytecode loops compare 20 or 32 bytes via the function loaded from
0x64dfb50 and descend by child pointers at +0x198 or +0x220. Slot dispatches
to 0x35bfa90. The helper results or null feed the early increment test.
At 0x3d49c36, 0x3d48cb7 and 0x3d49447 it compares a **dword** to 2.
The saved qword is zero on equality and one otherwise, including null.

Each path calls 0x3d9e820 twice. The probe models prefix plus key then an
empty suffix, as in the earlier [reader comparisons](../RE-009-i3923-abci-lthash-arc-link/README.md).
At 0x3d4950b..0x3d49544 the slot path puts the address before the four
byte-swapped limbs in reverse order, producing 52 bytes. An optional call
on table +72 precedes serialization. The first mode byte at table +64
selects the serializer argument. Its dword at +8 is 0x1000400 for residues
23, 26, 27 and 28 modulo 32, and 0x400 otherwise. The initial lower bound
of 23 cannot exclude a set bit. Register BT uses the low five index bits.
The difference at +11 selects named fields in the
[account serializer](../RE-001-node115-residual-evm-account/README.md).
That interpretation remains inferred for the other two serializers.

After put and buffer cleanup, a fresh load from +64 chooses the outcome
below. Names in probe.rs are descriptive. The comparison domain for the
pointer is null or a qword tag 0, 1 or 2. Write means a call to 0x3d5eba0
using the handle at *[table+56] +64. It says nothing about durable success.

| State at second load | Mode byte modulo 32 | Effect before return |
| --- | --- | --- |
| Null or 1 | all | Write without state update |
| 2 | all | Saturating add of saved increment at +8 then write |
| 0 | 0, 2, 5 through 20 | Store 2 and increment at +8 then write |
| 0 | 21 through 28 | Destroy batch without writing or changing state |
| 0 | 1, 3, 4, 29 through 31 | Store 1 and increment at +8 then write |

Thus with a stable tag 2 the increment is zero. ADD followed by two
CMOVAE instructions still exists, but overflow requires a different input
to the add. Const controls include exactly reaching u64::MAX and crossing it.
The valid mode domain is unknown. High values test the machine predicates
only. Malformed state qwords are excluded because the width changes matter.
For example 0x100000002 compares equal to 2 early and unequal on the
defer group's later qword comparison.

### Batch call binding

The create, put and destroy slots resolve through R_X86_64_RELATIVE at
0x64e7390, 0x64e7398 and 0x64e6f80. Create at 0x5d34a00 requests 96
bytes and calls 0x5fb9f90. The constructor computes 0x64cd488 + 16 and
stores that pointer at object offset zero. Put at 0x5d34a50 builds two
pointer/length pairs and dispatches at 0x5d34a93 through vptr +16.
The relocation at 0x64cd4a8 selects 0x5fbf5d0 assuming the constructed
vptr survives. Destroy at 0x5d3a910 calls 0x5fb7ee0, also the first
vtable entry, then supplies size 96 to deallocation. These are dependency
bindings only. The names are inferred from ABI and the prior batch packet.

## Implementation and comparison

The checker validates the branch destinations, join points and store
operands for each observed graph separately. For example the object tests
the masked index against 28 and tests tag zero on the defer branch.
The target uses no such upper guard after put and tests tag 2 first on
that branch. The checker partitions the byte domain by the actual BT
immediates and compares the effects after checking those distinct shapes.
Each graph gives the same 1,024 pairs under stable state and mode, including
64 destroy cases. This is a static comparison of selected decisions.
The argument sources across opaque calls, key search, allocator effects,
serializer errors and unwinding are outside that comparison. The negative
controls change each mask in every body, invert each native SETNE and
redirect each native write. All 24 changes are detected.

The two ET_REL files are identical. **Three extent mismatches, zero
raw-equal, zero relocation-qualified** over 5,862 native bytes and 5,792
Rust bytes. No aligned comparison, padding, masks, twin or helper credit.
The object uses external contracts and contains allocation shim calls.
The slot probe has a derived order and inline search where the target has
an outlined search. The probe models tracking with a BTreeMap and borrows
opaque values. Its record list, error type and helper ABIs are stand-ins.
It models failed serialization with empty data based on the zero length
joins at 0x3d49f96, 0x3d49012 and 0x3d4982f.
The native slot cleanup uses separate calls at 0x3d499c6 and 0x3d499d5
to 0x3d54580 where the others share one site each. LSDA, CFI, data and
final relocation equivalence are open. No gate requested.

Next compare with actual codec and batch types in ThinLTO, beginning with
the account error return and the shape of the +72 record callback.
