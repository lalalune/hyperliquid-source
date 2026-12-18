# RE-009 #3923 · Which cleanup copies do ABCI updates and DB reads reach?

ABCI, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4557896f20 plus the [bytecode update](../RE-009-i3923-abci-lthash-bytecode/).
This uses the [licensed REVM comparison](../RE-002-node115-tokio-revm-bytecode-arc/)
as an input to the ABCI link. No new window or gate.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and Rust
1.95.0. From repository root, populate missing locked dependencies
once. Builds run offline. No linked probe or captured binary runs.

```sh
w=research/work-items
p=$w/RE-009-i3923-abci-lthash-arc-link
for d in RE-002-node115-thinlto-wave2-census/w2b RE-002-node115-thinlto-wave3-census/w3_alloy25; do
    cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$w/$d/Cargo.toml"
done
python3 -B "$p/revm.py" >work/arc-linked.log
diff -u "$p/linked.log" work/arc-linked.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [slot and account probe](../RE-009-i3923-abci-lthash-entry-link/)
also needs its eight cached Cargo.lock archives. [revm.py](revm.py)
checks the two corpus lock hashes, checks the REVM 43.0.0 archives
against Wave 3, and builds primitives and bytecode against Wave 2b
alloy-primitives 1.5.2, bytes 1.11.1, bitvec and serde inputs following
RE-002. The bytecode crate uses opt-level 2. The caller uses ThinLTO,
overflow checks and the existing probe allocator. [revm.json](revm.json)
records exact argv arrays and both linked and unlinked comparisons.
Initial capture added `--record`. The build graph is a comparison
configuration. It does not identify the node's exact dependency lock.

## Evidence and limits

* The earlier simplified Arc model emitted a 30-byte slow destructor.
  The current link replaces the model with revm_bytecode::Bytecode and
  uses original_byte_slice for comparison and concatenation. Two clean
  builds agree on all records. The update remains identical to the
  registered 745-byte compiler section at 0x3c28a90, 691 raw and
  685/685 outside fifteen four-byte relocation fields. The encoder at
  0x3c29210 also qualifies. The two target Location records 0x6478270
  and 0x646ec98 and the compiled Location share the suffix
  src/bytecode/mod.rs and coordinates 342:25. Source path bytes differ.
* On the changed, equal and unwind paths, 0x3c28bfe, 0x3c28d30 and
  0x3c28d65 use GOT slot 0x64e4fa8 resolving to 0x5bde820. All three
  linked probe calls resolve via RELATIVE addends to the same linked
  STT_FUNC. Its object body equals the prior RE-002 body and compares
  235/273 raw and 225/225 outside twelve displacement fields.
* [linked.log](linked.log) gives all 27 FDE comparisons and 60 linked
  calls as pairs of target and probe VAs. Each linked body matches its
  object outside compiler relocations. Flipping any of the 60 call
  displacements fails its destination check. No caller, encoder,
  dependency or twin credit is repeated.

## Reads in this link

[readers.rs](readers.rs) replaces the three read forwarders from
the earlier links. It models the [existing EVM table reader
evidence](../RE-015-node115-evm-db-table-reads/) with the observed
pointer at +24 and handle at +64. The result of the pinned read tests
a 32-bit field against one before using the pointer. The ABI probe
assumes the pointer is initialized for that tag. The layout is
inferred and the probe is never executed. Keeping the full-key
concatenation inside its own inlined function drops the temporary
pair before the pinned call. The first version held the pair across
the read, giving 339, 359 and 409 bytes. A repr(u32) enum model
then produced the correct lengths with three differing bytes per
reader, comparing a byte against zero instead of a dword against one.

| Read VA | Callers in this link | Raw | Outside 11 fields |
| --- | --- | ---: | ---: |
| 0x3d48700 | 0x3c287d0 and 0x3c27a20 | 261/301 | 257/257 |
| 0x3d48830 | 0x3c28a90 | 273/313 | 269/269 |
| 0x3d48970 | 0x3c28d80 and 0x3c27ba0 | 330/370 | 326/326 |

Each read also reaches the same 0x3d9e820 concatenation as the three
encoders. The five incoming and three outgoing edges extend the
earlier 32. The reader windows retain their EVM ownership.

## Key builders and duplicate cleanup symbols

Twelve more edges are three reader-to-key calls, three key
calls to concat, and six cleanup calls. ELF virtual addresses below are
for node #115. [RE-015](../RE-015-node115-evm-db-table-helpers/)
compared the keys separately. Here the same link includes all five
incoming ABCI read calls, and the slot, code and account keys. The
modeled prefix is a Vec at the start of the read context. Slot payload
is a 20-byte address followed by four reversed u64 limbs in big-endian
order. The other keys append 32 or 20 bytes unchanged. These are
layout inferences. No live prefix contents are assumed.

| Key VA | End exclusive | Reader call | Raw | Outside fields | Cleanup call |
| --- | --- | --- | ---: | ---: | --- |
| 0x3d47d20 | 0x3d47ebb | 0x3d48716 | 358/411 | 355/355 | 0x3d47e82 |
| 0x3d47ec0 | 0x3d48019 | 0x3d48846 | 288/345 | 285/285 | 0x3d47fe6 |
| 0x3d48020 | 0x3d4817b | 0x3d4898b | 291/347 | 287/287 | 0x3d48148 |

Two local 48-byte STT_FUNC definitions have the same drop symbol.
Selecting by name alone loses the distinction. The checker selects
each by a direct call (account entry and slot key), requires distinct
addresses, and checks all eleven calls. The three entry encoders call
0x3d102b0 (probe 0x1e880). All reads, deletes and key builders call 0x3d54580
(probe 0x1fe60). Both compare 40/48 raw, 40/40 outside the two GOT
fields. Both node bodies conditionally free the two buffers via slot
0x64df4a0 resolving to 0x635de30. The probe imports sdallocx.

In a preliminary build before linking deletes, with only the key builders in their own module,
all three readers called 0x1e700, sharing cleanup with the encoders.
The keys called 0x205b0. The linked call check failed despite matching
body comparisons. Compiling the reads and keys together in builders
and taking their addresses preserves both the caller copies and the
target cleanup grouping. Exchanging the two cleanup destinations in
the final comparator fails. This constrains the comparison build,
without establishing the original crate layout.

## Deletes from both removal paths

Eight additional edges join ABCI removals to the existing storage
[account](../RE-009-i3910-account-batch/) and
[slot](../RE-009-node115-db-table-delete/) delete paths. Those MIT
probes inform the Rust model in readers.rs. It uses the previously
observed count test, DB offsets and error String cleanup. The account
path copies the 20-byte key with array::from_fn before borrowing it.
Keeping the temporary Vec pair alive across batch deletion and moving
the count test inside flush produced lengths 321 and 302. Giving the
pair its own full_key scope and testing count before calling flush
restored both extents. Each calls the corresponding builder, concat
and 0x3d54580 in the same link as the reads.

| ABCI call | Storage delete VA range | Raw | Outside 15 fields |
| --- | --- | ---: | ---: |
| 0x3c27ce8 | [0x3d4c310, 0x3d4c43d) | 245/301 | 241/241 |
| 0x3c27b78 | [0x3d4c6a0, 0x3d4c7ba) | 226/282 | 222/222 |

The two calls to 0x3d5eba0 still use a forwarder here. Across readers,
deletes and both cleanup copies the checker separately follows 34 GOT
references to named probe GLOB_DAT imports and node RELATIVE addends.
It checks pinnable slice value and destruction, batch creation, deletion,
count and destruction, and sdallocx. Shifting each probe slot by one
byte fails name resolution. The destination names are inferred from
the model and prior storage comparisons. This establishes no C or C++
body equivalence.

## Linked unwind and limits

[revm.json](revm.json) records object versus node comparisons, each
compiler relocation and the two linked FDEs per comparison. Across
27 extents, 11,708 of 12,850 bytes agree raw and 11,626 of 11,626
agree outside compiler fields. All 27 require relocation qualification.
These totals describe this probe only. No new registry credit.

The linked probe and target both have an indexed FDE at each start
with the full symbol extent. The checker resolves CIE distance, initial
PC and LSDA pointers separately. It compares the range, augmentation
length and CFI excluding trailing zero padding. Plain CIEs agree
verbatim. Exception CIEs agree outside the personality displacement.
Each personality pointer resolves through a relative relocation to
rust_eh_personality in the probe and 0x5cad7b0 in the node. All 16
object exception tables (480 bytes including alignment) agree with
the bytes reached by the corresponding probe and node FDEs. The
comparison length comes from each complete object table section.
It does not independently bound adjacent target padding.

The personality body, allocator, dynamic error cleanup, pinned read
at 0x3d5e960, decoders, database writes, remaining helper calls and
final placement are open. Next compare the store paths at 0x3d49270,
0x3d48af0 and 0x3d49a60 from these ABCI callers.

## Second build with the RocksDB Rust dependency

[backend.py](backend.py) substitutes [rocks.rs](rocks.rs) for
readers.rs in the ABCI probe. It uses the same release compiler with
three final codegen units. The locked rocksdb 0.21.0 crate (Apache-2.0)
uses the bindings-only patch and vendored C header from the
[slot delete](../RE-009-node115-db-table-delete/) setup. This needs
libclang and the same locked cache as the first build, plus the
following from repository root. The dependency build emits naming
warnings. The native RocksDB library is absent. No DB is opened.

```sh
w=research/work-items
p=$w/RE-009-i3923-abci-lthash-arc-link
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$w/RE-009-node115-db-table-delete/Cargo.toml"
python3 -B "$p/backend.py" >work/arc-backend.log
diff -u "$p/backend.log" work/arc-backend.log
```

The [pinned read](../RE-009-i3910-pinned-account-read/) and
[write](../RE-009-i3910-account-batch/) comparisons previously
identified two dependency functions separately. The new comparison
checks them together with all five immediate callers in this build.
The model uses an inline DB at +16, with an internal pointer at +48.
Only the combined +64 access is established. A boxed DB at +64
introduced a second load, and the slot reader grew to 306 bytes.
Retaining another caller returning write success and inlining the
nonempty batch test keeps write out of line.

| Target call sites | Destination range | Raw | Outside fields |
| --- | --- | ---: | ---: |
| 0x3d4876c, 0x3d4889c, 0x3d489e0 | [0x3d5e960, 0x3d5eb99) | 505/569 | 505/505 |
| 0x3d4c3da, 0x3d4c757 | [0x3d5eba0, 0x3d5ed0d) | 293/365 | 293/293 |

[backend.json](backend.json) retains both endpoints, the full FDE
and compiler fields for all seven functions. It was recorded using
`--record`. The checker repeats the build, checks the five linked
destinations and rejects five displacement edits. The three readers
and two deletes have the same comparison counts as above. The key
builders measure 398/411, 332/345 and 334/347 bytes respectively
and concat measures 390/406. Their lengths and source hashes are
recorded as failures. No part of those four functions contributes to
a successful comparison here. The two builds cannot be summed into
a single matching executable. The shorter concat omits the two
constant arguments to reserve. The key builders omit a sign check
on the prefix length. The last build below tests both differences.

## Single link from the ABCI callers to RocksDB cleanup

On base fafd4f6fbf, use the same locked archives, compiler, flags and
bindings as the second build. From repository root run

```sh
p=research/work-items/RE-009-i3923-abci-lthash-arc-link
python3 -B "$p/revm.py" --rocks >work/arc-integrated.log
diff -u "$p/integrated.log" work/arc-integrated.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[The record](integrated.json) gives the commands and the complete
field lists. Initial capture used an additional `--record`. This
mode uses [rocks.rs](rocks.rs) with two changes to the source in
revm.py and retains two more function pointers from [prefix.rs](prefix.rs).

* A second reserve caller taking a vector of 32-byte slots keeps the
  reserve helper general. With this alone the concat comparison returns
  to 406 bytes while the three keys remain short.
* Copying the prefix through a slice in a separate function with a
  borrowed Vec argument retains the negative length check. Collecting
  copied bytes from an iterator instead gives all three lengths but
  swaps register assignments in the slot and account functions.
* The separate copy helper also changes code generation in the account
  delete. With array::from_fn it now passes the original address directly
  and measures 282 bytes. Mapping the array by value keeps the 20-byte
  stack copy and gives 301 bytes. These are compilation observations.
  They do not identify the original syntax or prove either extra
  address-taken function existed in the node.

[The log](integrated.log) covers **30 complete target FDEs in one
build**, including the 27 from the first link, both RocksDB calls from
the second, and one cleanup. The comparator repeats the build, checks
all linked extents and compares CIE, CFI and 18 LSDA records (524 bytes)
as above. There are zero raw-equal bodies, 30 relocation-qualified
bodies and zero mismatches in this selected set. Raw equality is
12,587/13,877 bytes. Outside compiler fields it is 12,505/12,505.
There is no credit for summing across builds or for new windows.

All 66 selected calls resolve, including the five pinned read and write
calls listed above. The final call at 0x3d5eb8c reaches the ReadOptions
drop at [0x3d59410, 0x3d5946d), 81/93 raw, 81/81 outside three fields.
Its linked probe edge is 0x216fc to 0x20900. The drop first destroys the
options pointer at +48 and conditionally releases two buffers. This
reuses the [storage attribution](../RE-009-i3910-pinned-account-read/)
without including the other copy at 0x29edc80. Fifteen additional GOT
checks cover the read and write options, pinned read, write, batch and
allocator calls, including the tail jump at 0x3d5945f. All 49 import
checks reject shifted slots. The call checks reject one-bit displacement
edits and exchanging the two pair cleanups.

The checker follows both linked and node RIP displacements to the
152-byte read-options error at 0x7bd742 and 38-byte write-options
panic at 0x94440f, checks the immediate lengths and rejects a one-byte
shift of each linked literal. The write panic Location at 0x64c0f18
and its linked counterpart resolve to different path prefixes ending
in src/db_options.rs at 3195:9. The full paths differ. The native
RocksDB C++ bodies, remaining Rust calls, error vtable, store branches,
complete data placement and whole-component denominator remain open.
Next follow the account store at 0x3d49a60 from 0x3c28d80.
