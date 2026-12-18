# RE-009 #3923 · ABCI priority tracker paid sequence

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 1127ba75e3. Static analysis only. All addresses are ELF VAs.
Which sequence specialization writes the pgp field, and how does it encode rows?

## Observation

The [pt writer](../RE-009-i3923-abci-priority-tracker-field/) calls
0x4171970 at 0x3d3577e. The .text FDE spans [0x4171970,0x4172113).
At 0x4171987 and 0x417198b the function loads the base and row count
from +8 and +16 of its third argument. A count fitting u32 goes to
write_array_len. Above that limit the other arm requests 128 bytes
at 0x41719cf, writes through a temporary serializer and checks the
element counter for addition overflow. The loop scales the count
by 64 and advances by 64. At 0x4171aaa it forms the key address at
row +40. The value address is the row itself.

Each element is a tuple of two. The immediate path calls 0x41cf6c0
at 0x4171b40, then 0x3bef6d0 at 0x4171bff. The buffered equivalents
are 0x41ce910 at 0x4171ca4 and 0x3befd50 at 0x4171d88.
Both paths can drain the forced-bytes tuple buffer before the value.
See [key and buffer evidence](../serialization-rmp-map-pairs-115/).
Sequence end is 0x41acea0. The object retains the cleanup paths
through the call to 0x63f0a50 at 0x417210e.

## Reconstruction and comparison

[paid.rs](paid.rs) models 20-byte hex keys, four zero-skipping values
w, u, C, P and borrowed key/value entries. The two value writers match
489 and 863 bytes outside their own relocation fields. The semantic
names and signedness are inferred. The word at +32 and outer container
tail are layout placeholders. The extra projections of w and P are
build context for sharing the key serializer. They do not assert two
additional checkpoint fields.

The compiler STT_FUNC is 1955 bytes. The two builds agree. 1857 bytes
match raw, and 1851/1851 match outside the 15 PLT32, 10 GOTPCREL and
one PC32 fields. All fields are four bytes with addend −4. The checker
decodes all 25 calls and resolves indirect slots through RELATIVE
relocations. It compares the overflow location separately. The node
points to rmp-serde/src/encode.rs line 525 column 17. The local path
differs and two added inline annotations move the same checked increment
to line 527 column 17. No data identity claim.

Four FDEs pass the fixed-byte comparison. The twins at 0x22283f0,
0x2267500 and 0x41496a0 have different value destinations. The pair at
0x22283f0 also matches both value bodies outside relocation fields.
The call at 0x3d3577e selects 0x4171970, the only registration here. The compiler also reproduces the existing parent and
optional child without adding coverage for either.

The CIE (32 bytes) and FDE (84) match after placing the indirect
personality reference, CIE distance, function PC and LSDA reference.
The first 81 LSDA bytes including the full call-site table match raw.
The checker excludes trailing object alignment. It verifies the
personality slot and leaves the personality implementation open.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e). Use a fresh
directory. The probe is compiled only. No linked program runs.

```sh
p=research/work-items/RE-009-i3923-abci-priority-paid-sequence
b=research/work-items/RE-009-node115-abci-rmp-f64-serialize-field/probe
cargo +1.95.0 fetch --locked --manifest-path "$b/Cargo.toml"
python3 -B "$p/rebuild.py" work/abci-paid
python3 -B "$p/verify_paid.py" work/abci-paid >work/abci-paid.log
cmp "$p/offline.log" work/abci-paid.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The optional-field probe supplies the locked dependencies and compiler
settings. Cargo metadata resolves the repository's vendored impl-serde
0.4.0 path offline. Builds use --locked --offline, -Csave-temps, four
jobs, ThinLTO, 16 codegen units, release opt-level 3 and overflow checks.
The parent newtype outline remains in effect. The two new inline hints
affect UnknownLengthCompound::from and sequence serialize_element.
The first capture used --save on verify_paid.py. From the base, apply
`bash "$p/register.sh"` then `make catalogue` to register the delta.

[census.json](census.json) retains native bytes, masks, differences,
calls, helper comparisons, unwind results and control objects.
[bodies.bin](bodies.bin) contains just the unplaced compiler body.
[offline.log](offline.log) shows the compact result. A 72-byte row
gives a 1957-byte function. Using ? for tuple creation keeps the length
but changes 203 fixed bytes, including widened tuple length stores.
Each fixed byte flip fails comparison. Each changed relocation operand
passes masking and fails its destination check. Both length controls fail.

## Remaining gaps

Eight of twelve compared direct helper bodies match outside relocations.
Both tuple key projections are 397 versus 357 bytes. The integer
writers are 788 versus 626 and 926 versus 901. Shared helpers receive
no credit. Final placement, complete helper and data identity, map
maintenance, and the component denominator remain open. No gate change.
