# RE-001 #3906 foundation — three L1Map insert layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main dce6a79d39 plus the RE-001-foundation-insert-2dc2a60
borrow specialization. Can independently compiled Rust account for
the two different ring index diagnostics and the cleanup paths of
these three inserts? Three relocation-qualified comparisons, 4,098
bytes of which 3,843 agree raw. No gate change.

## Reproduce

Run at repository root on Linux x86-64 with the tool versions printed in
qualified.log. Use fresh output directories. This uses std and rustc
directly. build.sh supplies the target, overflow, optimization and
ThinLTO options. Linking allows unresolved allocator symbols for the
static study. Never run the linked programs. Only post-ThinLTO object
sections supply comparison bytes.

```sh
p=research/work-items/RE-001-foundation-insert-2dc17f0
for i in 1 2; do
    bash "$p/build.sh" work/ordered$i
    bash "$p/build.sh" work/control$i negative
    bash "$p/build.sh" work/swapped$i swapped
done
python3 "$p/census.py" work/ordered1 work/ordered2 >work/ordered.log
python3 "$p/census.py" work/control1 work/control2 --negative >work/control.log
python3 "$p/census.py" work/swapped1 work/swapped2 --swapped >work/swapped.log
cmp "$p/qualified.log" work/ordered.log
cmp "$p/negative.log" work/control.log
cmp "$p/swapped.log" work/swapped.log
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
for range in 2daee20:2daf2df 2dc17f0:2dc1c46 2dc4cf0:2dc53dd 2dfa400:2dfa455 2437be0:2437d46; do
    objdump -d -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} artifacts/node/115/hl-node
done
```

MIT inputs under research/work-items include the map and entry modules
from RE-001-node115-foundation-l1map-insert-calls, the allocator from
RE-001-foundation-entry-2dba5e0 and borrow.py from the packet above.
census.py adapts RE-001-foundation-insert-2dc83f0 and uses the
RE-008-node115-l1map-entry-layouts import and direct caller checks.
Regeneration uses the first census command with --write, register.py
with --write once for the new delta, and make catalogue.

## Target observations

ELF VAs, half-open .text ranges from decoded FDEs. qualified.log lists
the direct E8 sites decoded from their caller starts, masks, symbols,
destinations, unwind bytes and helper comparisons. Both diagnostic
Locations reference base/src/l1_map/entry.rs through RELATIVE
relocations. These references and the compiled map operations support
foundation ownership. Callers and helpers receive no credit here.

* [0x2daee20, 0x2daf2df), FDE 0x11a38ec. Calls at 0x23eea6a and
  0x23f3b18. The tree loop at +0x3a2 compares a stored dword at +8
  against ebp first. On equality it compares r15 against the stored
  qword at +0. The unsigned operands are reversed between comparisons.
  The occupied path reads a qword at row offset 16 before overwriting
  it (+0x2ef). On index failure the vacant path reaches +0x449
  (64:17, mutable) and the occupied path reaches +0x462 (60:13, shared).
* [0x2dc17f0, 0x2dc1c46), FDE 0x11a4fe4. Calls at 0x2ace2e7 and
  0x2ad2308. Copies use 168 bytes (+0x1a3), ring rows 176 (+0x37c).
  The cleanup calls at +0x42e and +0x443 go to distinct bodies.
  0x2dfa400 visits offsets 80, 120 and 0. Its call at 0x2dfa414 goes
  to 0x2dd8a20 (sender drop in RE-012-node115-channel-forwarder-workers)
  and its tail jump at 0x2dfa423 goes to 0x2e066f0 (container drop in
  RE-008-node115-consensus-vecdeque-iter-bytes). The two Vec fields
  of the probe model layout and drop requirements only. They do not
  reproduce this sender cleanup. At 0x2437be0 the two locked
  decrements use pointers from +80 and +88. The later release scales
  the first capacity by 32 and the next container starts at +32.
* [0x2dc4cf0, 0x2dc53dd), FDE 0x11a532c. Call at 0x2a86f36.
  Unsigned qword comparison at +0x4f8, 32-byte rows (+0x3ec)
  and a 24-byte value (+0x567). The drop loop at +0x600 steps 32
  bytes, skips zero capacity and releases capacity times eight.

## Rust inference and controls

The priority model uses Reverse<u32> followed in ordering by u64.
The occupied arm copies the old value via get before writing via
get_mut. The vacant arm borrows the resulting occupied entry and calls
get_mut. Using get_mut for both folds the two panic blocks together.
Moving the shared read to the vacant arm instead reproduces the full
extent, CFI, LSDA and non-relocation bytes **but reverses the Locations**
at +0x453 and +0x46c. swapped.log records rejection using independently
decoded object data. The other two probes use the borrowed vacant
path with mutable access. Their negative keeps the original consuming
insert_entry(value).into_mut().

| ELF start | Raw / length | Four-byte fields | Equal outside fields | Negative length |
| --- | --- | --- | --- | --- |
| 0x2daee20 | 1151 / 1215 | 16 | 1151 / 1151 | 1190 |
| 0x2dc17f0 | 1007 / 1110 | 26 | 1006 / 1006 | 1126 |
| 0x2dc4cf0 | 1685 / 1773 | 22 | 1685 / 1685 | 1733 |

Each build pair agrees on extracted code, relocations, referenced
helpers and unwind records. PC32, PLT32 and GOTPCREL operands with
addend -4 are checked against the decoded instructions and target
destinations. A one-byte extension, truncation and a low-bit flip at
every byte fail, including inside fields. The LSDA agrees over the
object section, CIE except the personality pointer, FDE range,
augmentation length and CFI except trailing zero padding. Sizes and
link fields of the complete unwind records remain open.

## Remaining gaps

The three ring searches at 0x24cacc0, 0x24c64a0 and 0x24c5770 agree
raw (467, 308 and 289 bytes). Six further helpers agree outside their
fields. The log retains every unequal helper extent and the 769
non-field differences in the 938-byte 0x2441210. The 168-byte record
is a layout witness. Its two drop instances are each 432 bytes
against 85 and 358 in the target. Arc payloads, the final container
types, vector element identity and source structure remain inferred.
No vtable reference identified in the inserts. Indirect callers,
recursive bindings, linked layout, runtime and whole-ELF identity
remain open. Next test the sender model at offset 120
and the 40-byte handle separately to distinguish the two record drops.
