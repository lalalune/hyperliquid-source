# RE-012 #3911 | Does the writer reach the full Chrono serializer in one PIC link?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bc2c5939fd with the delay table, writer drain and sibling
packets. Addresses are ELF virtual addresses. This packet establishes
joint placement of previously separate comparisons. It adds no window
or gate credit.

## Observed edges

The reader of the writer state at 0x4fcaf9a calls through 0x64e70a0 to
0x47718a0. The drain calls the 332-byte table 0x476be20, whose sort at
0x476bf37 uses slot 0x64eb170. At 0x4771af3 it calls the 791-byte
frame 0x47744e0. The direct calls at 0x4774531 and 0x4774634 reach
[0x4779470, 0x47795c0) and [0x4776230, 0x4776ddc). The frame's
0x4774721 call passes the line to 0x14c37f0.

The first serializer writes quote bytes at 0x47794ad and 0x4779510.
Both capacity checks branch to calls to 0x4787e90, the same helper
used by the pair collector. The formatter takes a Display callback
at 0x4783120, the table at 0x6496c30 and the two-byte template at
0x43b857. The table contains four relocated pointers surrounding a
size of 24 and alignment of 8. The str and char methods both use the
collector's escape routine 0x4778320. A formatting failure tests
the error word at rsp+0x10. A present error reaches 0x5c54780 via
0x64e13c8. Absence reaches the 24-byte message at 0x7e1775 and
the expect site at 0x6496c60. The check compares the ser.rs suffix
and position 451:52. Build root, filename length and prefix differ.

## Reconstruction and comparison

The [older frame](../frame/README.md) needed a forwarding timestamp
adapter and a PIE report unit. That split the timestamp into 40 and
306 bytes and shortened the table by one byte. [This build](build.py)
serializes the first field directly, removes the artificial root that
retained the address of Chrono's serialization function and uses seven
report codegen units. The borrowed pair iterator and output module
stay unchanged. No library source or hint is changed. The report
library uses the default PIC model, the location library uses two
units and the binary uses 16 with ThinLTO and --emit-relocs. These
settings reproduce the link shape. Their use in the original build
is unknown.

Two builds agree on [all recorded results](records.json). The parent
check follows the table, rotation and drain. The frame and sequence
checks follow the timestamp and collector in the same linked file.
The [offline log](offline.log) gives individual raw counts. The drain
is 1216/1305 raw, the table 302/332, rotation 351/387, frame 737/791,
collector 2896/2988 and record 148/171. Each compares equal outside
the four-byte relocation fields. The timestamp now reaches the real
NaiveDateTime Serialize implementation. The earlier [timestamp
packet](../../RE-012-node115-report-timestamps/README.md) used a
separate object with a shorter Display trampoline.

| Target | Role | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x4779470 | timestamp | 284/336 | 280/280 |
| 0x4783120 | Display | 73/81 | 73/73 |
| 0x4779250 | I/O error drop | 186/206 | 186/186 |
| 0x4787e90 | reserve | 134/142 | 130/130 |
| 0x4779240 | adapter drop | 14/14 | 10/10 |
| 0x4778550 | string | 16/16 | 12/12 |
| 0x4779170 | character | 160/162 | 158/158 |
| 0x4779220 | format dispatch | 11/19 | 11/11 |

The eight complete FDE and symbol comparisons cover 976 bytes, two
raw-equal bodies and six relocation-qualified only. The [checker](check.py)
binds all 29 four-byte PC32, PLT32 or GOTPCREL fields from .rela.text.
It resolves GOT destinations and all four table pointers, tests shared
edges and rejects a changed low bit at each of 976 positions and both
one-byte length changes for every body. The table dispatch links back
to the same table. The formatter error drop is a distinct 206-byte
function from both 209-byte frame and stream error drops.

The timestamp CFI program has four extra trailing DW_CFA_nop bytes
in the rebuild. Its six call-site rows and 41 LSDA bytes through the
negative filter and empty specification agree. The error drop has
14 equal LSDA bytes. Both CIE personality references resolve to the
same personality as the respective drain. No other formatter body
has an LSDA. The CIE pointer displacement is excluded by the parent
decoder. The comparison does not claim identical unwind sections.

## Alternative placement with shared stream cleanup

A second pair of links moves JSON framing into the output module,
keeps the record writer beside the drain and retains the serde_json
error drop in a separate module. Seven codegen units still suffice.
The same 16 selected bodies qualify, with one raw-equal formatter
method (adapter drop) and seven relocation-qualified only. The
timestamp CFI now agrees without extra padding. Both links reproduce
the following additional relationships.

* The drain's operand at +682 and the record's two error calls reach
  0x50e30 in the rebuild, corresponding to 0x14c4d00. The frame
  reaches 0x4ebb0 for 0x4775060. The formatter reaches 0x56b20 for
  0x4779250. These are distinct functions with 209, 209 and 206 bytes.
* The drain and record both call the same 346-byte flush routine
  corresponding to 0x1533e80. The [flush checker](../flush/check.py)
  verifies 300 raw bytes, all 298 bytes outside 12 relocation fields,
  three imports, the constants and seven LSDA rows in that same link.
  Its error call at +167 also reaches 0x50e30. This still merges the
  separate native 0x1538380 and 0x14c4d00. No extra credit for copies.
* The 0x14c3950 writer accessor shrinks to 36 bytes against 354.
  The first pair reached 354 bytes, but its flush was 325 against 346
  and the drain used the frame error copy. Neither build closes all
  edges. The module boundaries are reconstruction choices.

## Controls and open questions

Retaining the independent Stamp root alone gives an 815-byte frame
calling a 316-byte collect_str. Changing seven units to eight alone
gives an 815-byte frame calling a 306-byte collect_str. Both controls
keep the full table and drain comparison. The reconstructed tests
cover a fractional timestamp, lengths 127, 128 and 129 before LF,
and 65 ordered rows. No captured code executes.

Two numeric writers remain 806 vs 492 bytes at 0x4777ad0 and 610 vs
384 at 0x47781a0. Two native reserve addresses collapse. Clock,
tick, allocator, open and writer drop still differ in extent. Resolving
the outer GOT slots does not establish their entire downstream bodies,
including date/time formatting, the JSON error conversion and growth.
Next isolate the integer field writer while preserving this caller.
None of these repeated helper addresses contributes a new denominator.

## Offline replay

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM
22.1.2, Python 3.12.3 and GNU objdump 2.42. Dependencies and their
locks are those of the [sequence build](../sequence/build.py).
Only the independent Rust test harness runs. Six drivers compile.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain/timestamp
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4779470 --stop-address=0x47795c0 artifacts/node/115/hl-node
python3 -B "$p/build.py"
python3 -B "$p/check.py" >work/stamp-check.log
diff -u "$p/offline.log" work/stamp-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
