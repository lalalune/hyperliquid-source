# RE-010 #3917 · Map entry on deposit and withdrawal paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation helpers reached from bridge. Baseline 7f27ca4a76 plus the
[outstanding counts](../RE-010-i3917-bridge-outstanding-counts/) probe.
All addresses are ELF VAs. Static comparison only. No gate change.

## Observations

After the call at 0x368dc27 to the deposit counter and its unsigned limit
test, 0x368d380 calls two L1Map entry operations. The withdrawal tracker
0x368acd0 calls another inner entry. Each row covers one complete .text
FDE and a complete compiler symbol, in [body file](bodies.bin) order.
Call sites are decoded from the enclosing FDE start. For repeated calls
the table gives the first site.

| Call site | Half-open range | Inferred role | Raw equal | Equal outside RELA |
| --- | --- | --- | ---: | ---: |
| 0x368dc87 | 0x3cc6eb0..0x3cc73ca | Event to deposit record | 1254/1306 | 1250/1250 |
| 0x368dd11 | 0x3cc9260..0x3cc96c8 | Report to voter maps | 1088/1128 | 1084/1084 |
| 0x3cc6f62 | 0x3dce8f0..0x3dceba4 | Collect tree rows into vector | 647/692 | 640/640 |
| 0x3cc6fcc | 0x393d320..0x393d473 | Drop owning tree iterator | 308/339 | 303/303 |
| 0x3cc717b | 0x4531f20..0x4532057 | Drop slice of event and record pairs | 286/311 | 283/283 |
| 0x393d460 | 0x38f5ef0..0x38f6030 | Drop owning iterator guard | 295/320 | 292/292 |
| 0x453203f | 0x4531700..0x45317cf | Drop event and record pair | 189/207 | 187/187 |
| 0x368b40d | 0x3cceac0..0x3ccef28 | Withdrawal report to signature maps | 1089/1128 | 1084/1084 |
| 0x368e1ef | 0x3db8c30..0x3db8f72 | Deposit keys | 803/834 | 802/802 |
| 0x368b8d6 | 0x3dbb6b0..0x3dbb9f2 | Withdrawal keys | 803/834 | 802/802 |
| 0x368c4d5 | 0x3dc7f10..0x3dc8252 | Set vote keys | 803/834 | 802/802 |
| 0x368edd6 | 0x3dd7f00..0x3dd8242 | Set signature keys | 803/834 | 802/802 |
| 0x3cc7051 | 0x3895fa0..0x38961aa | Build event tree | 468/522 | 462/462 |
| 0x3cc9410 | 0x388f4b0..0x388f663 | Build deposit report tree | 393/435 | 387/387 |
| 0x38960bb | 0x3da55b0..0x3da56e7 | Drop event vector | 285/311 | 283/283 |
| 0x3da56cf | 0x3d8adb0..0x3d8ae7f | Drop event and record pair | 188/207 | 187/187 |
| 0x3ccec70 | 0x3889740..0x38898f3 | Build withdrawal report tree | 392/435 | 387/387 |

The outer call reaches event deque and tree searches at 0x45544d0
and 0x35beca0. Both inner entries use 0x45541a0 and inline a tree
search referencing memcmp. The length comparisons at 0x3cc6eda and
0x3cc928a use 32. After the two deque searches the comparisons at
0x3cc700e and 0x3cc93ca use 63. The [Rust model](../RE-011-i3917-bridge-signature-trackers/probe/base/src/lib.rs)
demotes a tree below 32 and promotes a compact map on a miss at 64
or more entries. [limits.rs](limits.rs) exercises all three types at
31/32, a miss at 63, hit and miss at 64, and retention of all 65 keys.
Concrete names and types are inferences.

The two inner functions have the same instruction layout outside 11
relocations each. Five fields distinguish the bindings. The deposit
entry calls 0x3dbe4b0, 0x393a200 twice, 0x388f4b0 and 0x458c6e0.
Withdrawal calls 0x3dd7580, 0x393cba0 twice, 0x3889740 and 0x458cd30.
The comparator rejects exchanging those bindings. Each disjoint FDE
is compared once using its own caller and compiler specialization.
The three entry comparisons total 3562 foundation bytes, with 3418
equal outside relocations. The 36 library comparisons span 16561
bytes and receive no additional registration. The two 207-byte drops
have the same instruction layout and destinations. The 435-byte tree
builders are registered twins with different calls. No bridge bytes claimed.

## Collecting the first ten keys

Each tracker writes 10 into the iterator argument before calling the
collector. The stores are at 0x368e1d9, 0x368b8c0, 0x368c4bc and
0x368edbd in table order. The compact iterator increments by 136, 104,
48 and 48 bytes at collector offset 0x58. Each tree path calls its
iterator twice in the static instruction stream. The targets are
0x37c7af0, 0x37c5300 and, for both set cases, 0x37ca060. The two
48-byte cases have identical instructions and destinations after RELA
normalization. Their separate probe jumps reach the same implementation.
These are two physical call sites and one shared collector layout.

The control with the inline hint on L1Map Iter::next produces four
806-byte collectors. Removing just that hint gives four complete
834-byte matches outside the fields. The probe models take(10) followed
by projection to borrowed keys and Vec collection. The limits test
covers 0, 9, 10, 11 and 65 keys including a split ring and a tree.
The outlined tree_next jumps are adapters. The actual probe iterator
bodies are 521 versus 553 bytes and 500 versus 532 for the set cases.
The collectors do not establish the caller's policy for those keys.

## Promotion and cleanup

The single-crate builds call the stable sort directly. They produce
521, 434 and 434 bytes for the three tree builders. Moving the identical
tracker source to the package library and calling it from a minimal
binary changes that call to a six-byte GOT call. In the cross-crate
build each entire function matches after checking its RELA fields.
The approach follows the earlier Arbitrum row collect experiment
(18d530c661). The source and target slots are checked separately.

| Tree | Node GOT slot | Stable sort FDE | Vector cleanup |
| --- | --- | --- | --- |
| Event | 0x64e9490 | 0x3701370 | 0x38f3b50 |
| Deposit report | 0x64e9280 | 0x36f2e30 | 0x38f2270 |
| Withdrawal report | 0x64e9078 | 0x36e67e0 | 0x38f3260 |

In the library build the withdrawal entry is 918 bytes. Its call to
the tree builder identifies the probe function independently of the
1128-byte entry comparison. In this build the three underlying vector collections
differ in extent. Node 0x3daf460 spans 1028 bytes against
718, and 0x3dc9540 and 0x3dd0fd0 each span 1109 against 649.

## Following the two report conversions into cleanup

The tracker probe also reproduces both report conversions with
`-C codegen-units=2`. In this build each tracker calls the report
tree builder directly after the outer tree builder. Each report
builder calls a 1109-byte vector conversion. These use the concrete
tracker model in place of the opaque row used in
[the earlier ring experiment](../RE-002-node115-alloc-ring-row-units/).
The two calls at 0x388f4dc and 0x388976c distinguish identical
instruction layouts by their cleanup destinations. The 136-byte
event row conversion at 0x3daf460 remains open.

Two units give a 294-byte deposit deque drop against 262 and a
192-byte vector drop with nine differing bytes outside linker fields.
The probe adjusts the pointer by 32 before passing the votes.
The node passes the row start and its callee reads at offset 32.
Seven units reproduce those complete caller and callee functions.
The same build produces the 649-byte control for both report
conversions. Its three cleanup calls identify the deque, vector and
owning iterator drops in that order. The vector and iterator drop
symbols must name the corresponding report and voter types.

| Node call | Half-open ELF range | Units | Raw equal | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x388f4dc | 0x3dc9540..0x3dc9995 | 2 | 1076/1109 | 9 |
| 0x388976c | 0x3dd0fd0..0x3dd1425 | 2 | 1076/1109 | 9 |
| 0x3dc9905 | 0x458c6e0..0x458c7e6 | 7 | 231/262 | 9 |
| 0x3dc9975 | 0x3d8a800..0x3d8a8c0 | 7 | 172/192 | 6 |
| 0x3dc9982 | 0x3d8c0b0..0x3d8c10e | 7 | 78/94 | 4 |
| 0x458c7cd | 0x4533c40..0x4533ca4 | 7 | 88/100 | 4 |
| 0x458c74d | 0x452fc60..0x452fdca | 7 | 334/362 | 7 |
| 0x452fdb7 | 0x452bfd0..0x452c07b | 7 | 163/171 | 2 |
| 0x3d8a82d | 0x3d89580..0x3d896ea | 7 | 336/362 | 7 |
| 0x3d896d7 | 0x3d82690..0x3d8273b | 7 | 164/171 | 2 |
| 0x452fcf6 | 0x3911120..0x39114ca | 7 | 906/938 | 8 |
| 0x452fd96 | 0x39094e0..0x390988a | 7 | 906/938 | 8 |
| 0x3dd1395 | 0x458cd30..0x458ce56 | 7 | 263/294 | 9 |
| 0x3dd1405 | 0x3d8b5c0..0x3d8b680 | 7 | 172/192 | 6 |
| 0x3dd1412 | 0x3d8c960..0x3d8c9be | 7 | 78/94 | 4 |
| 0x458ce3d | 0x4533e50..0x4533ec4 | 7 | 104/116 | 4 |
| 0x458cdad | 0x452ef20..0x452f08a | 7 | 336/362 | 7 |
| 0x452f077 | 0x452c990..0x452ca3b | 7 | 163/171 | 2 |
| 0x3d8b5ed | 0x3d88200..0x3d8836a | 7 | 338/362 | 7 |
| 0x3d88357 | 0x3d84070..0x3d8411b | 7 | 164/171 | 2 |
| 0x452efb6 | 0x3909890..0x3909c3a | 7 | 907/938 | 8 |
| 0x452f056 | 0x39114d0..0x391187a | 7 | 906/938 | 8 |

The two cleanup branches for each report reach separate 362-byte
bodies and 171-byte map drops. For deposits the drop starts with the
report pair. For withdrawals the caller passes the votes. The two
branches converge on the same two 938-byte tree iterator functions
per report. Each iterator has four deallocator references and two
unwrap failure paths. The PC32 references to 0x646ebc0 and 0x646ec38
resolve on both sides to the same rustc 59807616e source path ending
in `alloc/src/collections/btree/navigate.rs` at 600:48 and 198:39.
The GOT reference at 0x64df830 resolves to 0x1680c10. The paired
iterator bodies in the two-unit withdrawal build were 922 bytes.

These 22 extra physical FDEs span 9446 bytes. They receive no new
registry credit. Counts describe comparisons across separate builds.
The caller and callee results do not establish a single linked image.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 run

```sh
p=research/work-items/RE-010-i3917-bridge-deposit-entries
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[check.py](check.py) uses two fresh directories and the locked offline
ThinLTO build and tests from the counter packet. Both use overflow checks,
opt-level 3 and `-C link-arg=-Wl,--emit-relocs`. The default build gives
a 918-byte withdrawal inner entry. Recompiling the same source with
`-C llvm-args=-inline-threshold=300` gives 1128 bytes. This flag is
a code generation experiment. The node's original flags remain unknown.
Only independent tests execute. [Offline output](offline.log) includes
the tests and comparisons. The `--write` option generates the
body and records. Existing entries must reference this packet and
match the same source hashes and extents. The
default check expects their foundation registrations.

## Evidence and limits

[records.json](records.json) gives hashes, raw differences, direct
bindings and 292 four-byte .rela.text fields.
Ten calls use section-relative addends into .text and must land at the
corresponding drop_in_place symbols. Eight fields address the two source locations. The remaining 274 addends are -4.
The verifier rejects single-byte changes at all 20123 source positions,
every field omission, each target redirect and 39 one-byte truncations.
Both clean builds must reproduce every record. No operand is replaced.

Each unwind call resolves through a PLT jump and JUMP_SLOT to
_Unwind_Resume on both sides. Other direct calls are checked against
source symbols and exact node FDE starts. GOT references include
memcmp, cleanup panic, allocation failure and allocator slots.
The probe allocator is a stand-in. The drop at 0x393a200 is 1920
bytes against 1872. Withdrawal's 0x393cba0 is 1920 against 992.
Deposit caller 0x368d380 remains 3933
bytes against 3823. No transitive, unwind metadata, vtable, data
or component equivalence is inferred. Next isolate the caller's
signer iteration and staging of the two optional keys.
