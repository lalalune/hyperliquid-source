# RE-005 node115: the parents of the shared-Debug census's accessor, store and clone bodies

## Question

The shared-Debug-vtable packet (PR #3141) catalogued the 32
vtables of the 8-byte tagged std io error value and closed with a
reference census it did not resolve: 33 further reference sites
whose bodies consume the same (data, vtable) pair shape —
6 field accessors, 10 enum accessors, 14 pair-stores and
3 pair-clones. Those sites' bodies were recorded structurally
only; which parent trait or concrete type each body serves was
left open. This packet answers that, body by body, and marks
what the binary cannot answer.

## Corrections (2026-12-23)

The first version of this packet recorded values that the pinned
binary contradicts. Each was re-read from the disassembly of
a6e2897c... and the generator now checks it against the bytes:

- `returns_vtable` was 0x63f8f58 for all six field accessors. That
  holds only for 0x63fa140; the other five return their own codegen
  unit's copy of the io-error vtable (table below). Likewise, only the
  0x63f9240 and 0x63f9150 enum accessors return 0x63f8f58/0x63f8fd0;
  the other six bodies return other copies of both vtables.
- All 14 store sites and 3 clone sites were wrong: most lay outside
  their function and none was the load of the vtable. They are now the
  `lea` sites, equal to the ones in RE-005-node115-shared-debug-vtables.
- The described store and clone behaviour (a 16-byte MOVAPS store, a
  pair returned in rax:rdx, 0x2ccaaf0 lacking the cleanup) is not in
  the code. The bodies are described anew below.
- The four construction xrefs do not exist: none of those addresses
  references 0x6444b60 or 0x6444980, 0x3f8bba0 is not a function start,
  and no tokio-openssl source path occurs in the binary.
- The parents have no separate method at +0x58; the first six-method
  group starts there. The parents are also not unnamed: their Debug
  slot leads to the vendored anyhow crate. And they do not hold the io
  error themselves; the accessor belongs to another box vtable.
- The +0x38 TypeId writer 0x14c5950 is not shared with any parent.

## Findings

### The shared parent layout is std::error::Error

Every vtable that owns one of the census's accessor bodies has
the same first six method slots (after the drop/size/align
header), the layout this toolchain (rustc
59807616e1fa2540724bfbac14d7976d7e4a3860) emits for
`dyn std::error::Error`:

| slot | role | how it is pinned |
| --- | --- | --- |
| +0x18 | Debug::fmt | body identity per type (below) |
| +0x20 | Display::fmt | body identity per type (below) |
| +0x28 | upcast cell → the Display-only sibling vtable at base−0x20 | holds in all 11 parents |
| +0x30 | `source()` | returns (data, vtable) pairs or None — the census's "pair-returning accessors" |
| +0x38 | hidden `type_id` | 14-byte body writes a 16-byte constant through the out pointer; the constant is equal for every vtable of one concrete type and differs across types (two families measured) |
| +0x40 | deprecated `description()` | every parent uses the default body returning the (ptr, 40) pair for "description() is deprecated; use Display" |
| +0x48 | deprecated `cause()` | a second body with the same arm logic as `source()` (for openssl::ssl::Error, twin 52-byte instantiations) |
| +0x50 | `provide()` | the default no-op (1-byte ret) in every parent |

So the census's ten "enum accessor" sites are the `source()`
(+0x30) and `cause()` (+0x48) slots of five Error vtables, and
its six "field accessor" sites are one slot inside six further
Error-family vtables (next sections).

### The five enum-accessor parents are two concrete error types

Both types wrap the same tagged word: word
0x8000000000000000 → the value at +8 is an io error (returned
with an extended io vtable); word
0x8000000000000001 → None; a small/pointer word → the value at
+0 is an ErrorStack (vtable 0x63f8fd0 or a copy, itself pinned here
as a leaf error: its source/cause slots are the shared 3-byte None
body 0x14c5840, its Debug writes "ErrorStack(", its Display
writes "OpenSSL error" / ", "). The vtable copies each body returns:

| parent | source() returns io / ErrorStack | cause() returns io / ErrorStack |
| --- | --- | --- |
| 0x63f9150 | 0x63f8f58 / 0x63f8fd0 | 0x63f8f58 / 0x63f8fd0 |
| 0x63f9240 | 0x63f8f58 / 0x63f8fd0 | 0x63f8f58 / 0x63f8fd0 |
| 0x640e648 | 0x640e4e0 / 0x640e558 | 0x640d678 / 0x640d6f0 |
| 0x644e7f8 | 0x644e600 / 0x644e678 | 0x644e600 / 0x644e678 |
| 0x64c7438 | 0x64c74f0 / 0x64c7568 | 0x64c7348 / 0x64c73c0 |

- **openssl::ssl::Error** (32-byte Self; vtables 0x63f9150 and
  0x64c7438). Debug bodies 0x14cafa0 / 0x5d01740 write the
  struct name "Error" with fields "code" (an ErrorCode at +0x18,
  formatted as "ErrorCode(") and "cause" (the tagged word at
  +0); Display is the shared openssl error Display body
  0x5badac0; the drops free the ErrorStack Vec at +0 or
  tail-drop the io error at +8 by the same tag word.
- **The vendored native-tls OpenSSL backend's error enum**
  (40-byte Self; vtables 0x63f9240, 0x640e648, 0x644e7f8, all
  sharing Debug body 0x475bee0 and Display body 0x475c850).
  The Debug body dispatches through a 4-entry jump table and
  writes the variant names, in declaration order: Normal
  (formats the ErrorStack at +8), Ssl (formats the value at
  +0x20), EmptyChain, NotPkcs8 (write_str only). The Display
  body writes "at least one certificate must be provided to
  create an identity" and "expected PKCS#8 PEM" and delegates
  to the ErrorStack Display text. Neighbouring bodies panic in
  z_vendor/native-tls/src/imp/openssl.rs (line 90) and, for the
  0x640e648 instance, z_vendor/tokio-native-tls/src/lib.rs
  (line 124).

### The six field-accessor parents are anyhow error-box vtables

Each of the six vtables (0x6444b60, 0x64845c0, 0x6494f80,
0x6496a80, 0x649e3f0, 0x63fa140; Self sizes 64/80/72/72/64/64)
has the Error layout above up to +0x50. Its Debug slot is a 6-byte
jump through .got cell 0x64dfc18 to 0x14566a0, the body that loads
the panic Locations z_vendor/anyhow/src/fmt.rs:54 and
error.rs:939, so Self is that crate's error box. From +0x58 on,
K identical six-method groups follow (K = 8, 4, 2, 4, 7, 15
respectively — the extent is always 0x58 + K·0x30), one per boxed
payload type. In each group, in slot order:

1. a 62–183-byte worker body (drop glue),
2. a field accessor returning (self+0x38, the payload's own
   vtable); the census's field accessors are the instances of this
   slot whose payload is the io error,
3. a pair return (self, the box vtable for that payload),
4. a 33-byte keyed lookup: byte-compare a 16-byte key against
   a per-group constant; return self+0x38 on equality, null
   otherwise,
5. a 72–141-byte worker body (drop glue: conditional inner
   drop, then free through the shared dealloc slot),
6. a 3-byte body returning 0.

The io group of each parent, and the group that returns the parent
itself, are different ones:

| parent | io group (accessor slot) | accessor returns | io group's box vtable (64 bytes) | parent's own group |
| --- | --- | --- | --- | --- |
| 0x6444b60 | 3 (+0xf0) | 0x64445c0 | 0x6444890 | 6 |
| 0x64845c0 | 3 (+0xf0) | 0x64842f0 | 0x6484548 | 1 |
| 0x6494f80 | 1 (+0x90) | 0x6494e90 | 0x6494f08 | 0 |
| 0x6496a80 | 3 (+0xf0) | 0x6496828 | 0x6496a08 | 0 |
| 0x649e3f0 | 3 (+0xf0) | 0x649e030 | 0x649e300 | 4 |
| 0x63fa140 | 11 (+0x270) | 0x63f8f58 | 0x63f9c18 | 9 |

So the six vtables are the parents of the accessors only by
position (the groups directly follow them in .data.rel.ro); the io
error at +0x38 lives in the box whose vtable the io group returns.

The Debug/Display slots of these vtables are delegation shims
(load Self's first word, call through [word+8], then
tail-dispatch on the third argument's vtable): the wrappers
forward their Error formatting to an inner object. A full .text scan
finds one rip-relative reference to each of the six vtables: the
pair-return body of its own group (`xref_evidence`).

### The store and clone bodies

Each census site is a `lea rax,[io vtable]` followed by one 8-byte
move that stores it; records.json pins the vtable copy per body.

Six of the seven pair-store bodies (234–269 bytes; all but
0x2e7db50) are one template: box the io error passed in rsi, drop
and free the (data, vtable) pair already held at rdi when it is
non-null, then write the new pair there. The second site of each is
the same write on the unwind path. The seventh, 0x2e7db50 (3229
bytes, hyper-fork HTTP connect), builds a failed result with a
message ("tcp open error", "tcp set_nonblocking error" or "tcp bind
local error"), the boxed io error and the vtable at +0x20 of its out
pointer, and frees no previous pair.

The three "pair-clone" bodies (215–224 bytes) clone no pair: they
copy the byte string (rsi, rdx) into a new allocation, box the io
error passed in rcx, and write string pointer, length, boxed error
and vtable to the 32-byte out pointer in rdi.

## Boundary

- The payload type behind each of the six field-accessor parents is
  not named here; only the box (vendored anyhow), the group layout
  and the io group are pinned.
- For the native-tls enum parents, which named variant owns
  the small-word source() arm is not asserted: the Debug jump
  table maps the small-word arm to Ssl (formatting +0x20)
  while the accessor returns the word at +0 as an ErrorStack.
  The observed word→pair mapping itself is pinned.
- The pair-store/pair-clone bodies carry no panic Location of
  their own except 0x2e7db50; their stores and vtables are
  pinned, their source-level identities are not.
- Two slot bodies are shared between the io vtable 0x63f8f58 of
  PR #3141 and the parents of the same codegen unit (the +0x40
  description body 0x14c5750 and the +0x50 provide body 0x14c58a0).
  They appear here only as slot-role
  evidence for the parents; the io-vtable census itself is
  PR #3141's subject and is not re-claimed.

## Method

All vtables were re-derived from the materialised binary
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
by applying .rela.dyn RELATIVE relocations and scanning
.data.rel.ro for drop/size/align headers whose drop is an FDE
body — the same machinery as the census packet.
`tools/accessor_parents.py generate` rebuilds records.json
from the binary and `check` verifies the retained copy; the
generator asserts the sibling rule, the description string,
the type-id body shapes and per-type constancy, the field
and enum accessor bodies with the vtables they return, the group
shape, and the vtable load and store at every store and clone site.
The uniqueness of the xrefs was measured by a separate scan and is
not re-run by the generator. `tests/test_accessor_parents.py` re-runs the full
analysis and compares it against the retained records.
frames.txt indexes the disassembly excerpts in this directory.
