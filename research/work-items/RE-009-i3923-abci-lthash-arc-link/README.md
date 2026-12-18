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

## Prefix removal through the slot iterator

Base 09e78b2c87. The [batch comparison](batch.py) uses the same
dependencies, Rust 1.95.0 and three codegen units as the integrated
build. From the repository root, with that offline cache, run

```sh
p=research/work-items/RE-009-i3923-abci-lthash-arc-link
python3 -B "$p/batch.py" >work/arc-batch.log
diff -u "$p/batch.log" work/arc-batch.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds `--record`. [batch.json](batch.json) records
the commands, source hash, decoded extents, relocation fields, linked
destinations and both failures. [batch.log](batch.log) records two
fresh offline builds checked for equality. Neither probe runs.

The [ABCI caller](../RE-009-i3923-abci-lthash-erase/) at 0x3c27d10
previously called an external batch forwarder. [batch.rs](batch.rs)
instead consumes the slot rows, maps each to its key and sends each
full key to a WriteBatch. [row.rs](row.rs) adapts the MIT
[slot-release](../RE-009-i3910-slot-release/) model. Its owned error
delegates destruction to a separate module. This is a layout hypothesis.
The dynamic destructor requires a valid first table slot. Neither the
actual vtable nor the original error type is established.

| Node #115 ELF VA range | Raw | Outside compiler fields | LSDA bytes |
| --- | ---: | ---: | ---: |
| 0x3c27d10..0x3c27f22 | 499/530 | 494/494 | 44 |
| 0x3cfb490..0x3cfb4ee | 79/94 | 78/78 | 12 |
| 0x3d47d20..0x3d47ebb | 358/411 | 355/355 | 28 |
| 0x3d9e820..0x3d9e9b6 | 371/406 | 370/370 | 24 |
| 0x3d56240..0x3d56360 | 266/288 | 264/264 | 28 |
| 0x3d57b50..0x3d57b80 | 44/48 | 44/44 | 0 |

Of eight selected functions, zero are raw equal, six qualify outside
compiler fields and two fail by extent. The six aligned FDEs have
1,617/1,777 raw and 1,605/1,605 outside fields. CIE, CFI and LSDA
checks follow the first build above. No credit is repeated.

The normal call at 0x3c27ee9 reaches 0x3d4c440. The exceptional call
at 0x3c27f0f reaches the 94-byte Vec cleanup at 0x3cfb490. Within
the batch, 0x3d4c563 calls the slot builder, 0x3d4c590 calls concat
and 0x3d4c613 calls write. Both 0x3d4c5f3 and 0x3d4c67d call
0x3d56240. That iterator cleanup calls 0x3d57b50 at 0x3d56353.
The probe resolves all eight corresponding direct calls. A one-bit
displacement edit at either end of each comparison breaks the binding.

The checker decodes both complete batch bodies and checks the empty
interval branch, the qword tag at row+56 equal to two and the zero
count branch. In the node these jump to 0x3d4c5e9, 0x3d4c5dd and
0x3d4c630 respectively. Six linked import references resolve to
WriteBatch creation, deletion, count and three destruction sites.
The checker compares named GLOB_DAT slots to node RELATIVE addends
and rejects a one-byte slot shift on either side. This checks selected
edges only. The native C++ functions remain outside the comparison.

The batch at [0x3d4c440, 0x3d4c699) measures 627 versus 601 bytes.
For example, the probe advances the saved iterator before the pair
cleanup at 0x20caf. The node calls 0x3d54580 at 0x3d4c665 before
the shared advance at 0x3d4c66f. Write at [0x3d5eba0, 0x3d5ed0d)
measures 370 versus 365 in this link. Neither receives aligned byte,
CFI or LSDA credit here. The prior integrated write match remains
specific to its build. Next determine how to share the iterator
advance across both landing pads while retaining the 288-byte
destructor. The scan, Vec internals, helper closure and full ABCI
denominator remain open in this comparison.

## Joining the ABCI batch caller to the table and both cleanup paths

Base f9c2f9dc7a, same Linux x86-64 #115 ELF and SHA-256 above. The
[combined probe](joined.py) moves the key projection into the caller,
passes a generic iterator to the batch routine and defines the error
release function in the crate root. These are compilation hypotheses.
The module boundary in particular affects whether the RocksDB write
callee receives the inner handle directly. The pinned dependency graph,
compiler and three codegen units are unchanged. With the offline caches
described above, run from repository root

```sh
p=research/work-items/RE-009-i3923-abci-lthash-arc-link
python3 -B "$p/joined.py" >work/arc-joined.log
cmp "$p/joined.log" work/arc-joined.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds `--record`. [joined.json](joined.json) retains
the two-build comparison including full unequal extents, commands,
source hash, calls, jump tables and relocation fields. [joined.log](joined.log)
summarizes the results. No probe or captured binary runs.

Of 35 selected FDEs, 33 qualify outside compiler fields, zero are raw
equal and two differ in extent. The aligned set has 12,976/14,307 raw
and 12,891/12,891 outside fields. It combines the 30 earlier integrated
functions with 0x3cfb490, 0x3d56240 and 0x3d57b50. Each shared function
must have the same linked VA and body digest in both traversals.
Linked frame checks include 20 LSDA tables (564 bytes). Write at
0x3d5eba0 now qualifies in the same build as the iterator cleanup.
The probe at 0x21112 loads the database pointer at +56 then the
inner handle at +64, as at 0x3d4c605.

The 76 checked direct call sites include the previous 66, the eight
batch calls above, the exceptional pair cleanup from 0x3d4c665 and
the Vec element drop from 0x3cfb497. In particular 0x2117c calls
0x20af0, the same cleanup definition as the readers and deletes,
which corresponds to 0x3d54580. Checking the edge into an unequal
extent does not validate its implementation. The probe checks the
same 49 import references plus six in the batch.

At 0x3c27d60 the caller compares a qword with five. The unsigned
above branch goes directly to 0x3c27d76. Otherwise the signed dword
at table + 4 × tag is added to the table base. The six entries at
0x7b3784 and the linked table at 0x7c80 resolve as follows.

| Tags | Node destination | Probe destination | Observation |
| --- | --- | --- | --- |
| 0, 1, 5 | 0x3c27d8d | 0x1ff0d | continue to row iteration |
| 2 | 0x3c27d85 | 0x1ff05 | indirect call via first slot |
| 3, 4 | 0x3c27d76 | 0x1fef6 | test capacity before release |

Both tables reject a shifted read and a low-bit edit to each
entry. The default branch is a machine-code observation only.
No claim is made about which tags the scanner can produce.

Two failures remain in [joined.json](joined.json).

* The batch measures 624/601 bytes. The empty interval jumps to
  0x210fb in this build. At 0x21170 the cursor advances before the
  pair cleanup. The other landing pad advances it again on its own
  path at 0x21186. The node shares an advance at 0x3d4c66f.
* The Vec element loop at [0x3da4c20, 0x3da4cc4) measures 192/164
  bytes. The probe tests the tag at 0x20959 then calls the error
  release at 0x20963. The node calls the whole-row helper 0x3d87230
  at 0x3da4cac. The separate [storage comparison](../RE-009-i3910-slot-vector-release/)
  reconstructs these functions in different configurations.

To disassemble the two complete pairs after the temporary ELF is
removed, run from the repository root with the same p variable.

```sh
python3 - "$p/joined.json" <<'PYTHON'
import json, pathlib, subprocess, sys
for va, record in json.loads(pathlib.Path(sys.argv[1]).read_text())["mismatch"].items():
    for label, field in [("target", "node_hex"), ("linked", "linked_hex")]:
        addr, size, _ = record[label]
        path = pathlib.Path("work") / f"arc-{va}-{label}.bin"
        path.write_bytes(bytes.fromhex(record[field]))
        assert path.stat().st_size == size
        subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64",
                        "-Mintel", f"--adjust-vma={addr}", path], check=True)
PYTHON
```

The scanner, actual error vtable, native RocksDB implementation,
other unbound calls, data, whole-ELF layout and ABCI denominator
remain open. No registration or gate change. Next test whether
delegating complete-row destruction on unwind can preserve the
iterator match and recover the 164-byte Vec element loop together.

## Connecting prefix removal to its scanner and decoder

Reference b3cb0dcbab, ABCI RE-009 #3923. Same Linux x86-64 node #115
and SHA-256 above. This probe follows the call from 0x3c27d33 into
the [storage scanner](../RE-009-i3910-slot-scan-match/) and the returned
rows into the LtHash serializer. The previous combined link ended at a
forwarding function for the scan. Here the caller and scanner share
the same compiled SlotKey, U256 and row error types. The table pointer
at state +32 is a layout hypothesis. Its Rust cast requires a live,
properly initialized storage table, which this static comparison does
not construct or execute.

Run the following at repository root with the offline inputs above and
the DB table delete lockfile dependencies cached. The two builds use
rustc 1.95.0, the same linker options, opt-level 3, overflow checks and
ThinLTO. The scanner uses the table-delete versions of alloy-primitives
1.7.3, serde 1.0.230, rmp-serde 1.3.0 and base64 0.20.0. The separate
REVM probe retains its Wave 2 versions. The row rlib uses 16 codegen
units and derives Clone on SlotKey. The calling crate uses three and
retains the scanner function pointer. No target, probe or native DB runs.

```sh
p=research/work-items/RE-009-i3923-abci-lthash-arc-link
python3 -B "$p/scan.py" >work/arc-scan.log
cmp "$p/scan.log" work/arc-scan.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds `--record`. [scan.json](scan.json) records exact
commands, source and extent hashes, object fields, linked references,
frames and controls. [scan.log](scan.log) gives the comparison output.
Addresses are ELF VAs. Target FDE ends and compiler symbol ends are
exclusive. Of 20 selected target extents, 14 qualify, zero are raw
equal and six differ in size. The aligned subset has 3,883/4,319 raw
bytes equal and 3,855/3,855 outside compiler relocation fields.
All 14 have linked CFI checks under the rules above, including seven
LSDA tables totaling 268 bytes. The six failures are excluded from
these byte and unwind totals.

| Target range | Probe VA | Raw | Outside fields |
| --- | --- | --- | --- |
| 0x3c27d10..0x3c27f22 caller | 0x2a140 | 499/530 | 494/494 |
| 0x3d4a1f0..0x3d4a639 scanner | 0x29540 | 990/1097 | 977/977 |
| 0x3d48180..0x3d48321 decoder | 0x29200 | 362/417 | 357/357 |
| 0x3c29370..0x3c294a8 slot entry | 0x28c70 | 276/312 | 272/272 |
| 0x4303530..0x4303701 base64 encoder | 0x2b750 | 409/465 | 409/409 |
| 0x3d580a0..0x3d580d8 decode error cleanup | 0x288a0 | 44/56 | 44/44 |

The scanner seeks the concatenated prefix. Its parser consumes exactly
52 bytes after the table prefix, with the first 20 used for the address
and the remaining 32 read big-endian. The caller iterates the resulting
96-byte rows. A successful value contributes to the subtraction path
through 0x3c27e1a to 0x3c29370. Key projection for deletion is outside
the success test. This is a layout and control-flow inference. The
comparison leaves actual DB contents, snapshot compatibility and the
effects of the unmatched batch open.

The 22 checked references include a function address at decoder +0xaf,
the tail jump at 0x3d580bd and 20 direct calls. A one-bit displacement
edit fails at each site in both images. The linked scanner calls the
decoder at 0x3d4a436 in the target and reaches the status method at
0x3d4a4dc. Its panic Location has the suffix /src/db_iterator.rs at
109:51 in each image with differing path lengths. The probe binds 37
import references to named dynamic symbols and target RELATIVE destinations
and rejects shifted slots. The node's underlying implementations still
require independent verification.

The decoder references 323 matching bytes of base64 engine data at
0x7bd3aa and the six format bytes c0 02 3a 20 c0 00 at 0x4304a5.
The signed dword tables at 0x7bc9b4 and 0x7bcdf4 select corresponding
cleanup paths in the decoder and its out-of-line error destructor.

| Tag | Decoder destination | Error destructor destination |
| --- | --- | --- |
| 0, 1 | 0x3d48292 | 0x3d580b9 |
| 2, 3, 4 | 0x3d482cd | 0x3d580d7 |
| 5, 6 | 0x3d482b6 | 0x3d580c2 |

The first pair releases the I/O error, the middle group skips release,
and the last pair checks capacity before deallocation. Unsigned values
above six bypass the table. The controls shift each table read and flip
one bit in each entry separately. The caller's six-entry dispatch is
also rechecked. These controls do not establish which tags occur in
live state.

The default link also reproduces the 173-byte I/O error drop seen in
the [EVM decoder comparison](../RE-015-node115-evm-db-table-helpers/).
The references at 0x3d48297 and 0x3d580bd both select 0x287f0.
The first instruction after the prologue loads the first word through
the argument, as at 0x3d57fc8. A second definition with the same
symbol measures 206 bytes and takes a value directly. The 173-byte
definition calls a separate Box drop at 0x28880 on unwind. Starting
at 0x3d5804d the node instead reads size and alignment from the
vtable, computes allocator flags and calls through 0x64df4a0 at
0x3d58073. The record preserves both full unequal byte strings.

### Reproducing the inlined deallocation

The second configuration changes only the calling crate's LLVM
`-inline-cold-callsite-threshold` to 60. This is a compilation
experiment. It does not establish the production build flags.

```sh
python3 -B "$p/scan.py" --cold >work/arc-cold.log
cmp "$p/cold.log" work/arc-cold.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The resulting [cold.json](cold.json) and [cold.log](cold.log) retain
the caller, scanner, decoder and both error paths. Both decoder paths
now select 0x28720, the 209-byte definition, over the 206-byte one
at 0x27370. The full FDE at 0x3d57fc0..0x3d58091 has 189/209 raw
and 189/189 outside five four-byte fields. The four GOTPCREL
references at +107, +134, +181 and +197 bind sdallocx to the same
node slot, resolving to 0x635de30. The PLT32 at +205 references
_Unwind_Resume. CFI and all 16 LSDA bytes agree.

The same 20 target extents now have 15 qualifying bodies, zero raw
equal and five extent mismatches. The aligned subset has 4,072/4,528
raw and 4,044/4,044 outside relocation fields, eight LSDAs totaling
284 bytes and 41 checked import references. Both builds reject an
entry-byte change on every aligned body. No results are added across
configurations.

MessagePack dispatch at 0x3151e90 measures 2,041 in the default
configuration and 2,125 with the changed threshold versus 2,066 in
the node. In both links the raw iterator drop at 0x3d55df0 measures
68 versus 103. The target vector wrappers at 0x3cfb490 and 0x3d55e60
are 94 bytes each. Their callers reach one shared 241-byte probe
definition. Batch at 0x3d4c440 measures 671 versus 601. No duplicate
credit, new registrations or gate changes. The earlier 33 matches are
specific to their link. Growth, other helper destinations, vtables,
complete unwind and ELF layout remain unresolved. Next isolate the
raw iterator teardown and determine which options destructor it calls.

### Iterator, options and row ownership on exceptional exits

RE-009 #3923, reference 6d14818757 plus the scanner work above. Same
Linux x86-64 node #115 digest, toolchain and offline constraints. Does
the scanner select different destructors for failures before and after
construction, and can one Rust compilation retain the caller and these
paths together?

```sh
p=research/work-items/RE-009-i3923-abci-lthash-arc-link
for mode in iterator rows; do
    python3 -B "$p/scan.py" "--$mode" >"work/arc-$mode.log"
    cmp "$p/$mode.log" "work/arc-$mode.log"
done
python3 -B "$p/landing.py" >work/arc-landing.log
cmp "$p/landing.log" work/arc-landing.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial captures added `--record` to the two scan.py commands. Both
configurations retain the cold threshold of 60. [iterator.json](iterator.json)
and [iterator.log](iterator.log) use five calling-crate codegen units
and retain the ScanError destructor pointer alongside the I/O error
destructor. These are probe choices. Four units with the same retained
pointer matched the caller and iterator but failed the base64 body
at 0x4303530 at offsets 271, 275 and 276. Retaining just the raw
iterator pointer in the earlier three-unit build left its drop at
68 bytes. These trials do not identify production flags.

The five-unit link retains all 15 prior matches and adds the full
0x3d55df0..0x3d55e57 FDE (0xe5f040). Of 20 target bodies, 16 qualify,
zero are raw equal and four differ in size. The aligned set gives
4,159/4,631 raw bytes and 4,131/4,131 outside relocation fields, with
22 checked references, 45 imports and eight LSDA comparisons. Both
0x3d4a5ce and 0x3d4a5ea call the same iterator release, linked at
0x28210 in this probe. Its 87/103 raw and 87/87 outside fields include
the following four GOTPCREL references (offsets decimal, addend -4).

| Field | Import | Target slot | RELATIVE destination |
| --- | --- | --- | --- |
| +23 | rocksdb_iter_destroy | 0x64e50a8 | 0x5d347e0 |
| +33 | rocksdb_readoptions_destroy | 0x64e5b88 | 0x5d34d20 |
| +58 | sdallocx | 0x64df4a0 | 0x635de30 |
| +91 | sdallocx tail jump | 0x64df4a0 | 0x635de30 |

The iterator loads the native handles at +56 and +48 in that order.
The options-only path at 0x3d4a5f9 selects 0x46eccb0, a 93-byte
dependency outside the lane. Its probe call selects 0x2a530 over the
58-byte definition at 0x2b850. Both destructors skip buffer release
for zero capacity and for the high-bit-only sentinel. For the first
buffer the code negates capacity then branches on overflow or no
carry. For the second it compares to the sentinel then tests for zero.
The pointer offsets are +8 and +32. The comparator checks branch
targets, call versus tail opcodes, the resolved slots and every byte
after applying the compiler relocations independently to both images.
It rejects a shifted destination at each field, a truncated body and
a bit flip at each byte. The records preserve the original object and
linked bytes. No native implementation or allocator behavior is assumed
from these bindings.

### One shared wrapper and two target copies

[rows.json](rows.json) and [rows.log](rows.log) change only the row
rlib, removing the never-inline hint on release_error. Both scanner
calls at 0x3d4a5dd and 0x3d4a603 now reach the same probe wrapper
as the ABCI call at 0x3c27f0f. In the node those are two distinct
94-byte FDEs, 0x3d55e60..0x3d55ebe and 0x3cfb490..0x3cfb4ee. The
comparison checks both against 0x28150, including the same +8 call
field to 0x3da4c20, both sdallocx slots, the unwind operand and
12 LSDA bytes each. Both have 79/94 raw and 78/78 outside fields.
The direct calls at 0x3d55e67 and 0x3cfb497 correspond to one linked
call at 0x28157 to 0x2b6d0. The comparator follows the latter too.

Of 21 target extents, 18 qualify against **17 distinct linked bodies**.
Counting the shared body once gives zero raw-equal bodies, 4,238/4,725
raw bytes, 4,209/4,209 outside fields and nine distinct LSDA comparisons
totaling 296 bytes. The record retains all 24 reference checks and 49
import checks by target site, including the repeated wrapper. This is a
separate build with no additive credit. Prior storage and dependency
windows remain unchanged.

Three extent failures remain in this comparison. The vector loop at
0x3da4c20 measures 206 versus 164. At 0x2b789 the linked cleanup checks
the next tag itself and at 0x2b793 calls through r12. The node calls
the complete row helper at 0x3da4cac. Batch at 0x3d4c440 measures
610 versus 601, and the decoder's MessagePack callee at 0x3151e90
measures 2,125 versus 2,066. Full node and linked bytes for all three
are in the mismatch records. No trimming or registration.

### Which object is live when scanning fails?

[landing.py](landing.py) checks both builds against the node and
decodes the six call-site records at 0x2f7f8c and ten at 0x305068.
[landing.log](landing.log) lists the half-open ranges, landing pads,
action offsets and local paths through resume or panic. The 12 calls
with nonzero landing pads include five calls within cleanup code.
The checks reject a shifted LSDA header, truncation inside the site
table and exchanging the decode and null-iterator cleanup paths.

| Site | Pad | Observed order before optional prefix deallocation and resume |
| --- | --- | --- |
| 0x3d4a436 decode | 0x3d4a5c3 | iterator, rows |
| 0x3d4a4b0 growth | 0x3d4a5a3 | conditional error, iterator, rows |
| 0x3d4a4dc status | 0x3d4a5d5 | rows, iterator |
| 0x3d4a59b unwrap failure | 0x3d4a5f1 | options, rows |

The return from 0x3d4a273 is tested at 0x3d4a288. Zero branches to
0x3d4a594, where the Location for db_iterator.rs:109:51 is passed to
the unwrap failure. This path has no iterator destruction. The status
path passes rsp+32 to the row wrapper, while the decode and growth
paths use rsp+8. This supports a move of the vector before the status
call. The ABCI caller covers the dynamic call at 0x3c27d8b and calls
at 0x3c27e1a and 0x3c27e52 with a common row cleanup before resume.
The batch call at 0x3c27ee9 is inside a no-pad interval.

These are static local paths. The traversal assumes returning helpers
except at the two specified terminal destinations. It leaves actual
throw behavior, the dynamic report vtable, personality action semantics,
other callers and whole-component identity open. No gate change.
Next test delegation of whole-row cleanup at 0x3d87230 in this link.
