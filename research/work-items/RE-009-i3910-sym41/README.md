# RE-009 #3910 · U256 sequence visitors under all four orderings

Storage, Linux x86-64 node #115 only. The reference is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a static experiment. Neither the node nor any generated test
executable ran. All offsets below are relative to ELF virtual addresses.

**Each observed direct caller sets the flag that excludes the copied-byte
sequence fallback.** The array path can still reach a sequence method.
Within a reader both candidate methods construct the same Rust error under
the assumptions below. The compiler and linker distinguish those symbols,
and the four PLT32 fields stay open. No registry, coverage or milestone
change is proposed.

| Reader | Array field | Copied bytes field | Two independent candidates | Previous extent retained |
|---|---:|---:|---|---:|
| Binary `0x3151e90` | +454 | +1655 | `0x431e220`, `0x431e380` | 2,058 / 2,066 |
| Hex `0x3244cc0` | +452 | +1762 | `0x431e4e0`, `0x431e870` | 2,228 / 2,236 |

## Inputs and order of analysis

The earlier [binary](../RE-009-i3910-wave639/),
[hex](../RE-009-i3910-vendor41/) and [order](../RE-009-i3910-setter41/)
evidence was known. This is a retrospective test. [outside.py](outside.py)
checks the full target SHA and the two prior placement slices at offsets
322 and 2,171 with all four words zero. It hides both complete target
bodies through alignment, both search rows and both FDEs before analysis.
The LSDA is used for landing-pad checks only after the comparison plan.
[prove.py](prove.py) requires identical [plans](proof.json) and
[controls](controls.json) with `cc` and `90` fills. It never selects one
role ordering. [replay.py](replay.py) then reads the four measured words
and the caller unwinds, and tests all 16 assignments including the 12
where one or both pairs collapse to a single symbol. All pass the old
masks. The code uses digests to check provenance, never as ordering keys.

The [split Rust probe](harness/lib.rs) keeps a MessagePack
`Deserializer<ReadRefReader<[u8]>>` and `Uint` at 64, 128 and 256 bits.
The [single-crate control](harness/src/main.rs) gives 2,065 and 2,235 bytes.
Its `any_num` call is a PLT32 where the split probe uses GOTPCREL.
The split probe yields both complete caller shapes, including the same
32 and 38 four-byte relocation positions as the prior placements.
[objects.json](objects.json) includes the compiler code, fields, distinct
v0 names, section numbers, final addresses and decoded CFI.

The first `visit_seq` symbol in each 256-bit reader is specialized for
`&mut rmp_serde::decode::SeqAccess`. The second uses serde's
`SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>`.
They have equal unlinked bodies and equal relocation records within
each pair. Of 23 exterior 116-byte FDEs matching the compiler body
outside +30, +52, +74, +86 and +96, two in each case share the exact
Expected table from the reader's separate +1838 or +2002 relocation.
The compiler names the same table at both sites. The remaining four
bindings agree across 18 adjacent 105-byte methods. Three of them also
have the same compiler symbols as the hex reader's +2027, +2052 and
+2074. With those bindings, placing each 116-byte compiler body
reproduces its complete bytes. This is shared support for the proposed
candidate sets. It supplies no order within either pair.

## A real compilation can change the order

A bit is 0 when the array method lies below the copied method and 1
when it lies above. The first bit refers to binary, the second to hex.
The [legacy cohort](trials.py) includes the default and explicit
`-Cmetadata=sym41-N` for N from 0 through 127. Each link retains 12
integer sequence methods in a single codegen unit with symbol sort,
section number and linked order agreeing. All six reader bodies remain
unchanged outside their relocations. These metadata labels are synthetic
controls. They do not recover the node's Cargo metadata or crate graph.

| U256 order | Ordinary legacy links | Same four narrower order signs |
|---|---:|---|
| 00 | 25 | none |
| 01 | 38 | none |
| 10 | 35 | 3, 110 |
| 11 | 31 | 82 |

The narrower signs are `1110` in binary128, binary64, hex64, hex128
order. None of the 129 trials reproduces even the full relative order
of those eight named methods. Choosing the most frequent sign or
matching the two exterior peer groups is unsupported. The peers both
give `01`. The v0 split control gives `11`. The archive includes the
[baseline](baseline.log), [8–63](sweep.log) and [64–127](extend.log)
cohorts with all twelve suffixes, offsets, ranks, addresses and body
hashes per build. The last cohort resumed at 123 after the remote
command deadline. [The command log](extend-build.log) keeps both
attempts. Every index occurs once in the final measurements.

## Constraining the entire neighborhood

[cohort.py](cohort.py) walks the contiguous run from `0x431e060` to
`0x431ea40` using per-function alignment, five outgoing references,
and the two compiler method shapes. Four U256 slots have known family
and unknown role. Eight narrower slots have a disjoint call, a specific
width formatter and a named role. Ten methods use a 16-byte
`field identifier` expectation. [labels.json](labels.json) retains
those ten in ordinal order without claiming a nominal Rust type.
All 22 code extents sum to 2,354 bytes excluding alignment.

Ten fresh key types exercise serde's field identifier route. In the
[first](harness/fields.rs) and [explicit-retention](harness/slots.rs)
controls the library object scan misses their visitors. The complete
PIEs contain twenty 98-byte methods each. Keeping `keep_fields` in
the [library crate](harness/retained.rs) with `inline(never)` produces
twenty 105-byte methods. The experiment uses one array witness per key.
The extra ten copied-sequence forms are outside the controlled run.
This supplies examples of the right method shape, without identifying
the ten target types.

[layout.py](layout.py) creates four LLD links of the same post-ThinLTO
objects, varying only the pair order in a symbol-ordering file.
The [four results](layout.json) have the same relative offsets and
extents as all 22 exterior slots. Every method agrees with the exterior
shape outside five relocations. Across these fresh links, all 22
linked methods are byte-identical at fixed addresses with identical
resolved operands and decoded CFI. All four narrow readers remain
byte-identical. [allocated.json](allocated.json) checks every allocated
section against link 00. Per swapped pair, four code bytes change,
exclusively in the two call words. Four physical `.eh_frame` bytes
and two `.eh_frame_hdr` bytes also change. The 20-byte build ID changes
on every non-default link. All other allocated sections agree.

**The physical FDE order is a real dissent.** LLD reorders code under
the explicit control while retaining the input FDE order. None of the
four forced links has the target's sorted sequence of 22 contiguous
32-byte records. In contrast, all 11 [ordinary legacy FDE checks](frames.json)
have the 12 integer records contiguous and sorted at stride 32, across
all four order signs. The split v0 order is monotone with intervening
records. [physical.py](physical.py) separately assumes address-ordered
contiguous records as in the legacy samples. It anchors the span and
common CIE at the neighboring exterior functions `0x431dff0` and
`0x431ea40`. Relocating compiler frame programs in this order gives
identical 704 bytes at `0xe9b114` and 176 index bytes at `0xc352fc`
for every alternative, in agreement with #115. This conditional
projection compares an already located method run. It adds no unwind
coverage. A historical input object or another disjoint source of
symbol order would be needed to break the tie.

## What executes on each path

The [pinned crate excerpts](sources.log) explain the DL argument in
the probe. Uint chooses `deserialize_any` for the human-readable form
and `deserialize_bytes` otherwise. MessagePack forwards bytes to any,
which calls `any_inner` with `allow_bytes=true`. The array arm uses
`visit_seq(&mut seq)?` inside the depth macro, so the error skips
the subsequent increment. For binary payloads the false flag would
invoke a copied iterator over either borrowed or owned bytes. The
default serde visitor ignores the sequence argument and constructs
an invalid-type error. In this probe `Error::custom` is
`Error::Syntax(String)`. These are source-level interpretations
corroborated by the checks below.


[ingress.py](ingress.py) scans every byte-aligned signed word in the
redacted `.text`, allowing zero through four subsequent bytes before
the putative PC. It validates matching operands from the enclosing FDE
with Capstone. Of 33 hits on the six starts, two are spurious interior
words and 31 are direct calls to the readers (16 binary and 15 hex).
There are 15 caller FDEs. This includes the [account reader](../RE-009-i3910-account-visitor/)
`0x3262b90` at fields +1086 and +766. No further exterior user of the
four methods was found. No RELATIVE addend enters any of the six
extents. No absolute 64-bit start word occurs in the scanned sections
listed by [outside.py](outside.py).

Twenty-nine calls immediately follow `mov edx,1`. In `0x3212cd0` the
store at +2188 precedes `je` at +2193, with call instructions at
+2199 and +2689 on the two arms. For the 15 callers, checks cover
direct control transfers and all 55 indexed jumps. Each indexed jump
uses a signed 32-bit displacement table with either a byte index or a
checked unsigned bound. The scan includes 256 entries for byte indices
even when a valid enum allows fewer. None can enter at a protected
instruction after bypassing its limit or flag setup. The same holds
for 137 distinct within-function landing-pad offsets. Evidence assumes
normal function entries, valid instruction boundaries, no code mutation,
and valid Rust enum state. This is a bounded direct-call result. Computed
pointers, other section encodings and dispatch from unexamined code
remain possible.

[paths.py](paths.py) recovers all 225 plus 18 arms within each reader.
The following two conditions are separate.

* For array markers the path checks the remaining depth at reader +34,
  decrements and stores it, and branches away at exhaustion. With
  sufficient depth it passes a temporary result buffer and sequence
  state. On a normal error return it copies the 32-byte payload,
  writes outer discriminant 1 and exits without restoring that decrement
  along this error edge. No claim is made that a live input reaches it.
* For binary payloads with enough data the reader advances its cursor
  and reduces the remaining length before testing DL at +1126 or +1124.
  Only the zero arm can reach the copied-sequence call. The 75 and 74
  instructions in the respective reverse slices contain no call and
  no write to DL or a containing register. The indexed arms entering
  those slices are `c4`, `c5` and `c6`. The two second calls are therefore
  excluded for the measured flag value, even if an array error is
  reachable. The second call, if reached with a different flag, writes
  the result directly. Its sequence object need not be read.

## Error, unwind and address observations

[methods.py](methods.py) checks the method code and outgoing references.
Each method ignores the input sequence and uses tag 10 for Unexpected.
The GOT slot `0x64dfed0` resolves to `0x5c4f380`. The tag dispatches
to +647, writing `sequence` through the formatter's +24 method.
`0x452a050` loads the Expected trait object's method at +24.
Both ZST tables have a null destructor, zero size and alignment 1.

| Table | Expected method | Normal diagnostic under standard formatting |
|---|---|---|
| `0x6485b08` | `0x43513c0` | `invalid type: sequence, expected 256 bits of binary data in big endian order` |
| `0x6485888` | `0x4351320` | `invalid type: sequence, expected a 32 byte hex string` |

The verifier decodes the default formatting tokens at `0x44f07a` and
the two nested templates, checks the decimal pair table used by
`0x1689420`, and checks both methods call the same writer. This is a
static derivation for those two templates. The shared Error constructor
`0x3046740` matches the actual 154-byte `Error::custom<fmt::Arguments>`
outside its four compiler fields. It receives a result address advanced
by eight bytes and an aligned argument pointer. Its even-pointer path
calls `0x141e3a0`. That path calls `0x1680500` with a String writer
whose +24 method resolves to `0x141e8f0`. The latter can grow the
allocation and copies bytes through memcpy. Normal return stores the
String descriptor and inner error discriminant 6. The visitor writes
outer discriminant 1. The argument data, normal diagnostic and error
tags agree within each pair under equal input, conventional formatting
and allocator behavior. There is no assertion of allocation success,
pointer identity, determinate padding, equivalent timing or complete
reconstruction of formatting and allocation.

Each method has the same decoded CFI as the fresh compiler witness,
with no LSDA. The parent's first LSDA range of 1,712 or 1,854 bytes
covers both sequence calls with no local handler. The constructor
also has no LSDA. Inside the shared formatting routine a cleanup range
`[269,363)` includes the formatter call and lands at +376, with conditional
free and unwind propagation. Both parent CFI tables agree with their
respective fresh Rust links. This does not erase address identity.
The constructor can expose a saved return PC of visitor +100,
and each linked visitor has a different FDE and PC. Stack traces,
profiling, code inspection and any address-sensitive helper could
distinguish the order. No callback here passes its own PC as a value.

## Comparison, controls and replay

The [after-freeze comparison](comparison.json) observes array then copied
destinations `0x431e380`, `0x431e220` and `0x431e4e0`, `0x431e870`.
The four bijective orders 00, 01, 10, 11 differ from the joint target
by 4, 8, 0 and 4 bytes. The agreement of 10 is retrospective.
[controls.json](controls.json) checks wrong-family substitutions, flag
and depth edits, caller flag removal on both paths, template corruption,
wrong dispatch, header, constructor and thunk edits, and one-bit changes
at each byte of each method. The comparison adds two altered CFI and
four invented landing-pad controls. All 16 bytes stay masked.

From the repository root, the static verification requires #115,
the prior placements, `tools/unwind_compare_115.py`, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and NumPy 2.4.4 as tested.

```sh
p=research/work-items/RE-009-i3910-sym41
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

The independent [compiler rebuild](rebuild.sh) uses Linux x86-64,
Rust 1.95.0, ThinLTO, checked overflow, 16 CGUs, GCC 13.3, LLD 22.1.2,
GNU nm 2.42 and offline cargo caches for [this lock](harness/Cargo.lock).
[Upstream notices](NOTICES) cover generated compiler fragments, including
the ruint and Rust notices from [journal-more](../RE-009-i3910-journal-more/NOTICES).
The probe depends on serde 1.0.228, rmp-serde 1.3.0, rmp 0.8.14 and
ruint 1.20.0. No claim of exact production crate identities follows
from matching method shapes.

```sh
o=work/sym41-rebuild
nice -n 17 bash "$p/rebuild.sh" "$o"
bash "$p/sources.sh" | cmp "$p/sources.log" -
```

To regenerate the larger legacy cohort as well, keep the same fresh
build directory. The second loop discards each trial's local object
and executable after capture, reusing 82 and 110 if already built.
The first loop retains them. Allow
space for about 400 MiB total when retaining the first loop.

```sh
nice -n 17 bash "$p/sweep.sh" "$o" > "$o/sweep.log"
cmp "$p/sweep.log" "$o/sweep.log"
nice -n 17 bash "$p/extend.sh" "$o" > "$o/extend.log"
cmp "$p/extend.log" "$o/extend.log"
```

The [relocated Boat 09 rebuild](relocated.log) includes re-linking 82 and 110 to check the
narrow-order cases. It reproduced the compiler objects, default and 0–7
order records, all four full layouts, FDE records and allocated-section
comparisons byte for byte. The other 118 metadata settings were
measured once. The original [build](build.log), [object capture](capture.log),
[layout](layout.log), [raw differences](diff_link.log), [frame orders](frames.log)
and [static replay](replay.log) preserve the measured scope.
