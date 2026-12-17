# RE-012 #3911 | When does the delay report switch representations?

Transport, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference `475496c0d0d231e85babc239c4038c8325c3cfa4`.
Static ELF virtual addresses. No captured code executed.

## Evidence

The single new window is [0x476be20, 0x476bf6c), a complete 332-byte
FDE. [records.json](records.json) includes the caller edge, target bytes,
rebuilt symbol, relocations and unwind records. At 0x4771990 the writer
drain passes an iterator at rsp+24. The callee copies 64 bytes and collects
via 0x477cb30. It skips sorting below two rows, takes 0x4768da0 for 2–20,
and loads 0x476cbd0 through 0x64eb170 above 20. The [adjacent collapse
at 0x477c6b0](../RE-012-i3911-a-collapse/) rejoins both paths.

At 0x476be8c the caller reloads the reduced length, compares it to 64,
and takes the unsigned lower-or-equal edge to 0x476beda. There the
head is zero and the shrink call passes zero as its minimum. The larger
case forms the end pointer using 48 times length, passes an owning
iterator to 0x4765cf0 and stores the minimum signed 64-bit value at
output offset zero. Cleanup at 0x476bf42 drops the deque. Cleanup at
0x476bf57 drops the row vector. Both resume unwinding.

## Implementation and comparison

[Independent Rust](src/lib.rs) interprets this as a small VecDeque or a
large BTreeMap of rendered delays. The key projection follows the
[earlier static analysis](../RE-012-node115-lock-report-key/). The
[location crate](location/src/lib.rs) models the out-of-line formatter.
The type names, crate boundary and inlining attributes are experimental.
With 16 codegen units, separating generic iterator collection and
conversion of the owned, sorted rows recovers the three loads before the
threshold branch. Keeping the conversion in the collection function
also produced 332 bytes but loaded capacity and pointer after branching.

Both builds reproduce the same 332 [linked bytes](rebuilt.bin).
302/332 bytes agree literally, 292/292 outside ten actual four-byte
link fields. Nine PLT32 displacements include the two cleanup calls
against .text with addends 0xf11c and 0xf24c. The remaining PLT32
addends and the driftsort GOTPCREL addend are -4. The comparison checks
all destinations including both unwind PLT imports. All six decoded
LSDA rows agree. The CIE comparison excludes the PC-relative personality
displacement. Source CFI has four extra trailing DW_CFA_nop bytes.

The checker follows eight non-resume edges in the same builds.

| Target | Inferred role | Target / source bytes | Raw equal |
| --- | --- | ---: | ---: |
| 0x477cb30 | Collect rendered rows | 1788 / 1772 | Unequal extent |
| 0x477c6b0 | Keep last adjacent row | 450 / 450 | 434 |
| 0x4765cf0 | BTreeMap from iterator | 375 / 375 | 343 |
| 0x476b700 | VecDeque shrink | 376 / 376 | 346 |
| 0x4768da0 | Insertion sort | 337 / 337 | 329 |
| 0x476cbd0 | Stable driftsort entry | 277 / 277 | 251 |
| 0x476c640 | Drop deque | 289 / 289 | 277 |
| 0x476c5c0 | Drop vector | 124 / 124 | 116 |

Seven helper bodies agree outside their own link fields. Those second-level
operands are recorded without claiming transitive binding or registering
any additional window. The collector retains its full rebuilt bytes and
hash without an aligned comparison. Its role follows from the caller and
the earlier key evidence. The input iterator type remains an inference.

Matching directly inside the iterator closure produced 1,652 bytes.
Moving key rendering into a by-value Site method gave 1,772. In a
diagnostic listing only, ignoring call and jump operands leaves one
target-only store at 0x477ccf6 and a different alignment NOP. That store
saves r13 at rsp+24 on the named key path after either allocation and
copy or selection of the empty sentinel. The checker decodes both full
bodies (376 vs 375 instructions), checks this difference and retains the
operands of all other non-control instructions. This diagnostic provides
no control-flow or byte equivalence for the collector.

## Shared formatter reached through the collector

The two calls at 0x477cc06 and 0x477cf4b use 0x64e0b00. Both resolve
to [0x1508b00, 0x1508dff), including the cleanup tail. The rebuild has
corresponding GOTPCREL fields at collector offsets 216 and 1037.
The formatter is a complete FDE on each side and a 767-byte linked
symbol in the build. Both builds give 696 raw equal bytes and 695/695
outside 18 four-byte link fields. All four LSDA rows agree. The source
CFI ends with four more zero bytes than the target. The same CIE
personality exclusion as for the parent applies. The formatter is a
shared dependency with unresolved component ownership. No registration
or additional transport credit for this body or its callbacks.

The [location crate](location/src/lib.rs) implements Display by matching
the borrowed file and line, then calls to_string and replaces slashes
with colons. This reproduces the two references on the stack, the
c0 01 3a c0 00 stream, two sets of SIMD constants and the failure
location in alloc/src/string.rs at 2916:14. The Display callbacks at
0x15ebbc0 and 0x15eb990 qualify at 22 and 250 bytes after their own
link fields. This tests the interpretation in the [argument
packet](../RE-001-node115-rpc-location-format-arguments/). A direct
format! of the two fields in the original build gave 503 bytes.
Display with one location codegen unit gave 626, omitting the pointer
distance test in the vectorized replacement. Two units gave 767.
Reproduce the second control by setting the location package codegen
units to one in a scratch copy and reading the key symbol with nm -SC.

The formatter record includes both complete bodies, actual relocation
offsets, types and addends, explicit destinations, constant contents,
panic location, two vtables and downstream comparisons. The String
writer vtable has size 24 and alignment 8. Its destructor and write_fmt
qualify outside their link fields. write_str is 108 vs 97 and write_char
270 vs 259. The error Debug vtable has null drop, size zero, alignment
one and a 25-byte normalized method match. The allocator and sized free
remain 194 vs 178 and 165 vs 152. Core formatting, allocation failure
and unwrap failure compare equally outside their own relocation fields.
Those second-level references are not all bound. No claim of vtable
identity or whole-program equivalence. A single bit changed at each
of the 767 positions is rejected. Rust tests exercise named keys,
empty names, slash preservation versus replacement, UTF-8, both line
limits and a rendered collision.

## Reproduce

From the repository root with rustc 1.95.0 and Python 3.12.3, Capstone 5.0.7, Linux x86-64.
[Offline log](offline.log) includes the checks. This runs only the new
library tests. Both linked executables are read statically.

```sh
p=research/work-items/RE-012-i3911-delay-table
bash "$p/build.sh"
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x476be20 --stop-address=0x476bf6c artifacts/node/115/hl-node
```

Tests straddle both sort and representation boundaries. With 65 input
rows and two equal names, the surviving 64 rows take the deque path and
the later payload wins. The checker rejects a one-bit flip at every
position including all linked displacements. To regenerate use the checker
with `--write --register` followed by `make catalogue`.

## Limits

No gate requested. Absolute placement, personality identity, helper
closure, whole data layout and runtime effects remain
open. No vtable call in the 332-byte body. Next isolate the 16-byte
collector extent difference at 0x477cb30, starting with the 48-byte
bucket moves and the optimization of the named key path.
