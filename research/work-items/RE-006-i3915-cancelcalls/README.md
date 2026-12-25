# RE-006 #3915 · Recursive cancellation, user cleanup and midpoint orders

Component `orderbook`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Registration
reviewed at `6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`. Static ELF VAs,
end exclusive. No node or visor execution, external actions or gate change.

Which parts of the registered cancellation and order constructors are
shared by the five lower book callers? Where do the helper choices diverge?

## Results

| Complete target .text FDE | Rust function | Peer | Raw equal | RELAs | Placed equal |
| --- | --- | --- | ---: | ---: | ---: |
| 0x23cdb30..0x23cdf69 | cancel_ref | 0x58e0280 | 1,030 | 14 | 1,081/1,081 |
| 0x23cdf70..0x23ce3d6 | cancel_val | 0x58e06e0 | 1,075 | 14 | 1,126/1,126 |
| 0x23e3680..0x23e3b31 | cancel | 0x58f40f0 | 1,160 | 12 | 1,201/1,201 |
| 0x23e3b40..0x23e3f33 | build_order | 0x58f4c70 | 931 | 21 | 1,011/1,011 |
| 0x23e3f40..0x23e4333 | build_order with wide | 0x58f5450 | 931 | 21 | 1,011/1,011 |

Two fresh builds reproduced each entire Rust STT_FUNC, including exception
paths. Before placement, 0/5 whole bodies, 5,127/5,430 total bytes and
5,102/5,102 bytes outside RELA fields agree. The 82 disjoint four-byte
fields account for 328 bytes, including 25 bytes already equal. Applying
the designated symbols and target addresses gives **5/5 complete bodies
and 5,430/5,430 bytes**, no masks. The new shard
[ob-cancelcalls.json](../../byte-windows/ob-cancelcalls.json) contributes
**three new FDEs and 3,223 bytes**. Their raw comparison is 3,022/3,223
with all 3,007 ordinary bytes equal and 54 verified RELAs.

Two recursive ranges gained an [independent registration](../RE-006-node115-book-links-exchange-copy/README.md)
during review. The original compiler bodies are byte-identical to the
2,207 unplaced bytes here. The earlier records resolve the same 28 fields,
including the GOT slots and dynamic targets, and agree on CFI and LSDA.
On a tree containing the earlier registrations, the verifier checks those
facts before the overlap check. The [optional placement records](replacement-candidates.json)
retain both original IDs and would improve the registry’s raw count from
2,105 to 2,207 bytes after placement, with zero added coverage. They are
excluded from the new shard. Keep a single owner for each address.

[records.json](records.json) records the raw mismatches, symbols, field
positions, bindings, actual operand bytes, helper hashes, unwind bytes,
24 incoming E8 calls including two recursive calls, 14 additional E8
witnesses and eight argument observations. The incoming edges are checked
from the starts of their own FDEs. Indirect entry coverage remains open.
[unplaced.bin](unplaced.bin) and [bodies.bin](bodies.bin) contain the
compiler sections before and after placement, concatenated in table order.

## Cancellation observations

[The upper lifecycle work](../RE-006-node115-orderbook-p03-lifecycle/README.md)
supplies layout hypotheses for [cancel.rs](cancel.rs). Both lower callers
read the index length at +0x10. They handle zero and one inline. Above one,
the key is multiplied modulo 2^64 by 0xf1357aea2e62a9c5 and rotated left
20 bits before the call to 0x26f5c10. The entry value at +16, stride 24,
indexes the slab at book +0x80. A stale slot index, slot tag 2 or mismatch
of the 20 user bytes at slot +0xf8 returns AL=0. Only an absent index key
takes the user lookup path.

At book +0xe8 the signed minimum selects a tree. It compares 20-byte
keys at node +0x3d0 through memcmp, advancing values by 88 bytes. The
compact arm calls 0x24c6ea0 and wraps the index into a ring of 112-byte
pairs with values at +24. The waiting map at value +32 uses 216-byte tree
values or the 0x24c68e0 search over 224-byte ring pairs. Its tag 2 selects
the terms eight bytes further in. An occupied slab slot uses terms at +32.
Both paths copy the children from terms +0x38/+0x40 before descending.
Each child result is ignored. After iteration and release of the copy,
the root unlink call precedes AL=2.

* At 0x23defd4 a reason-2 caller forwards the user pointer. Its counterpart
  at 0x23df0ed passes a copy on the stack. The recursive calls at
  0x23cdee2 and 0x23ce34d reproduce the same distinction. Other paired
  callers at 0x23e47a9 and 0x23e4c49 pass reason 11.
* 0x23ebea0 calls 0x23ce3e0 at +0x1dee and the borrowed recursion at
  +0x1edc. The pair for 0x23f0a80 is 0x23d0600 at +0x22aa and the
  copied recursion at +0x2396. The two unlink FDEs span 8,730 and 8,586
  bytes respectively. Both independently call the same index and ring
  searches as these wrappers.
* The registered 1,120 and 1,112-byte peers call 0x4ef4010 for the index,
  0x57f7bd0 and 0x57fbf50 for the two searches, and 0x58e2a80 or
  0x58e1f40 for unlink. They also branch to allocation failure on excessive
  child counts. The lower builds use the valid Vec<u64> byte-length bound
  explicitly. It would be invalid to apply that invariant to arbitrary
  corrupt memory. The 308-byte waiting search pair is raw identical.

The locked dependencies come from this tree. The 244-byte index probe
and all eight field positions match the independent
[original-size probe](../RE-006-i3915-orderbook-orig-size/README.md).
The default-hasher consumer keeps the common probe out of line.
This does not identify a unique original indexmap version. Using
`get_key_value` to obtain the user value reproduces the branch layout.
A `get` trial yielded 1,097 and 1,161 bytes. A cloned Vec in place of
a Vec built from a slice gave 1,086 bytes for the borrowed case.
The Rust tests exercise valid tree and wrapped-ring combinations, nested
postorder, repeated and missing children, mutations of the original child
list, short index paths, stale indices and a mismatch in the last user
byte. The unlink recorders deliberately leave IDs visible. Cycles, helper
side effects and a live event journal are outside this experiment.

## User cleanup observations

[sweep.rs](sweep.rs) combines the MIT
[per-user wrapper](../RE-006-i3915-book-user-cancel/README.md) and
[selector](../RE-006-i3915-cancel-selector/README.md) projections. The
740-byte callers at 0x58f40f0 and 0x58f46b0 both call 0x5913270.
Their unlink edges differ, to 0x58e1f40 and 0x58e1400. The lower caller
inlines selection. The caller at 0x23e66cc sets EDX=1 and R9D=14.
After a user hit, mode zero calls 0x22bb2f0 at +0x23a. Nonzero mode calls
0x22bf3b0 at +0x338. Both branches finish collecting before unlink at
+0x403, which uses the copied-user destination 0x23d0600.

The [first collector](../RE-004-node115-spot-slot-collection/README.md)
skips out-of-range indices, tag 2 and byte +0xc0 equal to one. The
[combined collector](../RE-001-node115-slab-oid-sets/README.md) also
takes secondary keys and retains live primary rows regardless of that
byte. The projected index tree is at user value +64. The combined
iterator starts its secondary map at +32. Three 0x2444c50 calls cover
iteration and cleanup. Only combined mode removes the user at +0x448,
even for an empty selection. A present result reaches 0x243a2c0.
See the [removal packet](../RE-006-user-remove-4ddf270/README.md).

Mapping both streams to key/unit pairs before collection recovered the
caller. A BTreeSet trial differed at 72 ordinary bytes. This does not fix
the original collection type. Fixtures cover both backing stores, misses,
duplicates, empty hits, mutation during iteration and conditional removal.
The projected removed value owns its contents through one destructor
call. Exact destructor internals and opaque padding remain open.

## Midpoint observations

[mid.rs](mid.rs) adapts the MIT [upper builders](../RE-006-i3915-mid-builders/README.md).
Incoming calls are at 0x2c40f74 and 0x2bf92e2. Asset at book +0x110
selects the exchange metadata row at +0x7c0 by division by 10,000.
The row must exist before the pair read from book +0xa8. A zero price
rejects. Otherwise the floor midpoint is scaled by 1.03/0.97 or 1.2/0.8
for sides 0/1, rounded and clamped before tick selection. Side 1 adds
one tick even on an exact multiple. Increment and product saturate, with
a minimum price of one. The 0xe0-byte order carries tag and marker at
+0x48/+0xdc as 6/1 or 1/4, the limit at +0x90, nonnegative milliseconds
at +0x98 and the user at +0xc8.

The five extra bytes over each 1,006-byte peer reflect a different
overflow sequence. The lower code captures OF with SETO at +0x1f8,
applies CMP/ADC to implement the lower bound, then tests the saved flag.
The upper code branches on OF before clamping. A checked product followed
by minimum-one on success and u64::MAX on failure reproduces the lower
sequence. The lower pair, tick and insertion calls use 0x22f6370,
0x2891f50 and 0x23ebea0 in place of 0x50eaf10, 0x5a01110 and 0x5901dd0.
Both lower callers zero ECX. The 19,413-byte insertion routine spills
R8D/ECX to +0x74/+0xa8 and copies the pair into adjacent dwords at
+0xddc, +0x232f and +0x2e8e. The absent Option<u32> projection leaves
the actual type, liveness and economic meaning unresolved.

Per configuration the tests check 1,121 insert prices and six no-price
results from [RE-014](../RE-014-mid-market-order-builder-115/builder_cases.tsv)
variants 4 and 5 with a pinned fixture digest, a fixed clock and the
valid-row tick rule. They skip the fixture's panic rows and separately
test missing metadata, clock clamping and offsets. The bool projection
models canonical side values. The target can copy a raw low byte.

## Comparison and limits

For every PC32, PLT32 and GOTPCREL operand, [verify.py](verify.py)
checks the compiler offset, kind, symbol, zero field and addend -4.
It evaluates S+A-P using the declared function, PLT, GOT or pool VA
and verifies the decoded target operand separately. The user search
hoists the memcmp address into R15 or R13. Both register calls are
checked. The verifier also checks .rela.dyn, the unwind PLT entry,
the midpoint constants, the target Location records and the vtable
size and alignment. The target indexmap path has a different build
prefix, with the same line 762 and column 26. The local midpoint
Location differs from the clearinghouses.rs target at line 11 column 29.
The error envelope and Debug implementation are projections.

Each 32-byte CIE and 84-byte FDE matches after placement of personality,
CIE distance, function start and LSDA reference. The emitted LSDA bytes
match directly, 24/24/40/36/36 bytes respectively. Negative checks
reject 5,430 separate target byte flips, 82 wrong bindings, 82 prefilled
fields and 55 metadata, truncation, sibling, incoming-edge and unwind
mutations. Eight more negative controls test metadata portability. Existing entries
for six peers and 19 helpers are verified against their target extents
and digests. Some earlier helper claims cover only ordinary bytes.
Source types, local helper identity, runtime behavior, vtable contents,
linked layout and whole-ELF identity remain open.

## Checkout portability

The original [offline.log](offline.log), raw [records.json](records.json)
and both binary files are preserved. [portability.log](portability.log)
records two further replays with rust-src installed. The first used the
same checkout path on a different host. Only the LLVM module suffix of
the B-tree iterator symbol changed. The second used a relocated checkout
with the two earlier registrations. It also changed compiler IDs in the
names of the index probe, user search, two unlink boundaries and the
indexmap panic Location. The report comparison accepts these suffixes
and anonymous identifiers only at the specified field offsets, with
consistent names across uses. Every other report field is compared
exactly. Each fresh build pair must still agree on the full raw names.

The verifier follows the defining section for each variable label and
checks the local compiler bytes, nested relocation sites, call names
or the Location path, line and column. The 850-byte local iterator
helper differs in size from the 834-byte target helper at 0x2444c50.
Only the caller is in scope. No instruction bytes, destinations or
relocation metadata are excluded from the body comparison.

## Reproduce

Run from the repository root on Linux x86-64. The recorded environment
uses Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and Rust/Cargo 1.95.0
with LLVM 22.1.2. Only the Rust test harnesses and host tools execute.
The build options and test results appear in [offline.log](offline.log).
Cargo uses the locked paths and two jobs. Every release build uses a
fresh temporary directory and overflow checks, opt-level 3 and PIE.
The recursive static library uses 256 codegen units and ThinLTO.
The standalone rlibs use eight or 256 units and inline threshold 250.

```sh
d=research/work-items/RE-006-i3915-cancelcalls
rustfmt +1.95.0 --edition 2021 --check "$d/sweep.rs" "$d/cancel.rs"
rustfmt +1.95.0 --edition 2024 --check "$d/mid.rs"
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The original generation used `python3 -B "$d/verify.py" --write` and
`python3 -B "$d/verify.py" | tee "$d/offline.log"`. Reissuing the shard
kept those original raw build records. A new `--write` captures the
current compiler spellings, so use the default replay to verify them.
The next question is which changes the unlink pair at 0x23ce3e0 and
0x23d0600 makes to the user and waiting maps after child cancellation.
