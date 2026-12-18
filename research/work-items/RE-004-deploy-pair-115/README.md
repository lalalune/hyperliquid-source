# RE-004 #3908 · Which spot deployment token fails first?

Assets on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 7a1d9375ec418e2cfde4dd2897d8204ac055002b.
One relocation-qualified assets helper and two unequal-length callers.
No raw-equal function and no gate change.

## Reproduce

From the repository root on Linux x86-64, with rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3 and pyelftools 0.33

```sh
p=research/work-items/RE-004-deploy-pair-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b71b80 --stop-address=0x5b71d42 "$elf"
objdump -d -Mintel --start-address=0x55cd180 --stop-address=0x55cd891 "$elf"
```

Initial records used `bash "$p/replay.sh" --generate`. The driver checks
two ThinLTO builds and runs four independent Rust tests. It reuses the
[spot projection](../RE-004-spot-pair-115/projection.rs), locked IndexMap
and jemallocator builds and a temporary specialization of the existing
L1 error layout. [offline.log](offline.log) omits Cargo warning details.
The captured node is read as an ELF only.

## Evidence

Code coordinates are link-time VAs, file offset VA minus 4096.
The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
lists 0x55cd180 and 0x55cd510 as bracketed residuals. Their 897-byte FDEs
are called at 0x5439358 and 0x5439e88. Nine-way switches at tables
0x927990 and 0x9279d0 have the same relative destinations. Case four
selects the input range +8 through +24 exclusive. Calls at 0x55cd34a
and 0x55cd6da pass the range, state pointer and address of an error
slot initialized to tag 418. Only successful collection proceeds to
classification via 0x64e4ec8 (0x3c07600). Nonzero classification selects
tag 401 and the 37 bytes at 0x92a2ef.

The shared FDE [0x5b71b80,0x5b71d42) compares each unsigned token against
the length at state+184. The first miss writes tag 250 and the offending
index at error+8 and yields an empty vector. A later miss writes the same
fields while returning the collected prefix. Both paths first drop the
prior residual if its tag differs from 418. The caller frees the prefix
on failure. First success allocates 32 bytes for four 8-byte entries.
The loop preserves order and duplicates. A full buffer requests one
additional entry from 0x5963a10. Two input entries cannot reach that
growth branch. Unwind cleanup at 0x5b71cf0 and 0x5b71cff also installs
the error. Fourteen INT3 bytes follow the function.

## Interpretation and comparison

Case four fits RegisterSpot in the repository's SpotDeployAction order.
The Rust asset-specific validation closure is inlined into Vec collection.
Only this specialized body is registered. A trial at 16 codegen units
outlined iterator logic and produced 340 bytes. Four units yield 450
bytes, 420 raw-equal and all 414 bytes outside nine operands equal.
[census.json](census.json) records complete bodies, FDEs, CFI and LSDA,
callers, the emitted relocation offsets, widths, kinds, addends and
destination VAs. [bodies.bin](bodies.bin) is the unplaced Rust section.
S + A - P placement reproduces every byte using target destinations.
Sixteen corruptions must fail, including one for every operand.
CFI instructions agree apart from trailing NOP padding. The LSDA matches.
One other equal-length FDE matches under the same mask, 0x2358cb0.
It calls 0x231e050 and 0x29ec3c0 for reserve and drop and is excluded.

Both outer targets remain 897 bytes against 905 compiled. The compiler
orders the liquidity guard and match arms differently. Both complete
targets and the source section are retained without aligned credit.
Unknown action fields are opaque. The singleton error payload, full
variant layout, actual drop dispatch at 0x5630000, allocation and reserve
internals, vtables and whole-node linkage remain open. Next compare
the order of the liquidity range checks before the two-element copy.

## Follow-up on the two deployment guards

Baseline dbd8dee10b. Both guards have a second reconstruction in
[guard.rs](guard.rs). Repeat from the root with the same toolchain and
Capstone 5.0.7. The original comparison and its 905-byte negative result
remain above. The new check reuses the pair bytes and the original
digest-bound target records.

```sh
p=research/work-items/RE-004-deploy-pair-115
bash "$p/guard.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial recording used `bash "$p/guard.sh" --generate`.
[guard.log](guard.log) retains the two comparisons and four Rust tests
with compiler warning details omitted.

### Observations

In each switch, cases 0 and 1 succeed immediately. Cases 2, 3, 6, 7 and
8 allocate one word and check a token from action offset 80, 32, 8, 32
or 96 against state+184. On a miss, the block at function offset 0x144
stores only tag 250 before freeing the allocation. Case 4 collects two
validated indices. Case 5 reads action+72. Unsigned values at or above
0xccccccccccccccc produce tag 340. Smaller values at or above 10,000
or the length at state+160 yield tag 102 with the index at +8. Success
copies only the first 16 bytes of the selected 32-byte spot via 0x5aca420.
The common loop rejects either classified token with tag 401.

The [Display table](../action-wire-error-display-115/README.md) at
0x7d8c1c sends tag 250 to 0x46f05d1 and tag 340 to 0x46f08fd. These
arms write fixed strings from 0x7dd2b3 and 0x7ddd36. Tag 102 at
0x46f2c8e takes a reference to error+8. Tag 401 at 0x46f0f17 loads
a 16-byte slice there. The script checks these instructions and all
four message literals or templates.

### Inference and remaining differences

The +8 store in the pair helper does **not** establish a tag 250 payload.
With a unit error, rustc still emits the very same 450 bytes before
placement. The singleton and Display evidence favor a unit variant.
The older index-carrying implementation models the physical write only.
Tag 340 still models the observed +8 write without assuming Display uses
that word. The first bound equals usize::MAX / 20 on this platform.
The reason for the divisor remains unresolved.

[guard.json](guard.json) records the 896-byte object against each
897-byte target. Both the 450-byte pair collector and the 337-byte
copy helper agree after actual relocation placement. Neither receives
new credit. For the callers, [guard.py](guard.py) maps all nine object
switch relocations to linked cases, checks 15 references per body and
pairs LSDA handlers for the classifier, pair collection and error drop
by call site. It rejects five branch inversions and 15 destination
changes per target. The LSDA rows for classification and collection
exchange order. The first two cases enter directly at the success store,
skipping the pointer reload at +0x172 on the normal loop exit.

The diagnostic diff groups decoded instructions by corresponding labels,
substituting labels for direct branches and symbol roles for references.
It leaves register assignments, spills, NOPs and instruction differences
visible. The two paths into the success store share a group. Ten groups
differ per caller. The object spills capacity at rsp+8 and the target
spills the output pointer there. The pair block starts at +0xb1 versus
+0x191. There is no aligned byte claim, caller registration, full unwind
equivalence or new gate credit. Next isolate the effect of the classifier
call boundary on the live registers and recover the residual drop at
0x50f0280.
