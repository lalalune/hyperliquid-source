# RE-010 #3924 · Empty-context preflight at 0x3becda0

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether independent Rust reproduces the complete private
action-dispatch preflight between the [wrapped caller](../RE-010-node115-wrapped-action-caller/)
and its [delay selector](../RE-010-node115-dispatch-delay-selector/).
The baseline is `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The scope is one function, with the same body shared by all three callers.

## Observed in the ELF

The slot at 0x64e7e98 resolves to 0x3becda0. The caller checks decode
0x2c69416, 0x55f495c and 0x55f4f56 inside their enclosing FDEs.
The target FDE at 0x1242300 spans [0x3becda0, 0x3bed895), starting at
file offset 0x3bebda0. All 557 instructions decode and each internal
branch lands at an instruction boundary. Offsets below are from the start.

| Offset | Observation |
| --- | --- |
| +0x48 | The low bit at request +0x89 diverts to reply byte 15 before either helper. |
| +0xac | The first call uses state +0x40, effective key +0x74 and 12 clock bytes from exchange +0x60. The previous clock is unused. |
| +0xfc | The selector sees the action and a private 64-byte settings copy. Word 0x1a2 denotes the floating result at +8. |
| +0x11e to +0x1d5 | Floor byte 1 selects MAXSD with request +0x38 as second operand. The error branch transfers 112 bytes to disposal, loads 0.4 at 0x459098 and bypasses the floor. Both paths then multiply by state +0x70. |
| +0x1da to +0x252 and +0x3a0 to +0x3ea | Magnitude zero preserves either zero. An unsigned range on the unmasked bits accepts positive subnormals. Normal magnitudes require a positive sign. Other products become zero. Only strictly positive results continue. |
| +0x27c to +0x403 | The counter uses state +0x20 and the **original** key +0x60. The duration is bounded to i64::MAX nanoseconds before checked addition. The three date loads resolve to 0x4679d0, +8 and +4. |
| +0x418 to +0x4cc | A deadline strictly below the nonnegative due timestamp in milliseconds produces outer tag 16 and error 0xd0 at +0x10. The count entry already exists. There is no increment or queue insertion on this exit. |
| +0x4d1 to +0x92d | Metadata comes from exchange +0x28 and the optional leading sequence, defaulting to zero. The date map demotes a tree below 32 entries and promotes a compact map on a miss at 64. |
| +0x945 to +0xa5e | Clone into row +0x10, grow on demand, move 328 bytes and saturate the user and total counts independently. Reply tag 13 carries the two metadata words at +8 and +16 and the clock at +24. |

## Reconstruction and comparison

[preflight.rs](preflight.rs) implements the decision, time arithmetic,
entry creation and append. [details.rs](details.rs) supplies an inert
240-byte action with callbacks for the selector and ownership boundaries.
The request's exclusive borrow, field names, synthetic events and enum
payloads are layout witnesses. The code reads the request and passes a
copy of settings to the callback. It accepts no wire format.

The [build](build.py) uses Rust 1.95.0, the repository's Chrono 0.4.38
and duration support, [hybrid map](../../../src/node115-base/src/l1_map.rs)
and locked jemalloc sources. In an isolated copy, `entry` is inline and
`or_default` out of line. Keeping the row and vector-growth specialization
in their own crate gives the observed GOT call. The synthetic release
symbol is defined in the test program. The effective-key borrow, early-exit
block and `select_unpredictable` for three bit decisions
are compiler layout choices. The original Rust spelling is unknown.

[records.json](records.json) records inputs, raw mismatches, role checks,
helper extents, both frame records and negative runs. [rebuilt.hex](rebuilt.hex)
is the full unplaced STT_FUNC from a saved post-ThinLTO object. Two clean
Rust builds agree. The program links. Only the synthetic test harness runs.

| Check | Result |
| --- | --- |
| Raw code | 2,703 / 2,805 bytes |
| Outside 28 four-byte RELAs | 2,693 / 2,693 bytes |
| At independently specified symbol and slot addresses | 2,805 / 2,805 bytes |
| Unwind | 32 CIE bytes, 68 CFA bytes, 69 LSDA bytes and all ten call-site rows agree |

The only text exclusions are 16 PLT32, eight GOTPCREL and four PC32
operands. The [verifier](verify.py) checks the unmodified object first.
It separately computes each signed displacement from the role address,
addend and field position. It resolves the GOT entries, the memcpy import
and the resume PLT, and reads both compiler constants from their defining
object sections. The unwind comparison resolves link-time references by
personality and LSDA contents. No trailing CFA padding is removed.

## Negative evidence and limits

Writing the effective-key projection directly in the call moves the
address addition and changes ten fixed bytes. A second build changes
the fallback to 0.5. Its entire function text, relocations and unwind
record still match, so the constant comparison is essential. Low-bit
flips at every target and compiler byte, four extent changes, five
attribute changes per relocation and independent literal and unwind
changes must all be rejected.

The [supplementary comparison](offline.log) of count entry 0x3cd0030
finds 1,029 of 1,067 fixed bytes equal in a 1,103-byte function. The count and bucket accessors compile to
275 and 331 bytes against 255 and 321. The synthetic selector, clone and
release also have different sizes. The primary comparison makes no
assumption that the helpers are byte-identical. Placement
establishes operand identity at the documented boundaries. It gives no
callee, whole-component, runtime or whole-node equivalence credit.

## Evidence and replay

Change type is non-UI. [The Linux log](offline.log) includes twelve
[preflight tests](cases.rs) and three map tests. The numeric test spans
16,384 sign, exponent and significand combinations. Other cases check
selector failure, floor bytes, history replacement, strict deadline
rounding, missing sequence, clock overflow, independent saturation,
ring wraparound, promotion, demotion and an injected clone panic.

Run from the repository root with Python 3.12 and Capstone 5.0.7.
The first command replays frozen captures. The logged build checked a
scratch copy of the shard. The commands here check its repository path. The second also needs native
Linux x86-64 Rust 1.95.0 and the C build tools for the vendored allocator.
No node or visor is started.

~~~sh
p=research/work-items/RE-010-i3924-ad23-emptytime
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Integrated build

The [Linux integration replay](linux-3ec.log) records the initial
comparison failure on `3ec973d625a1aced38545d4d46000651ed099323`. The
map source at that revision adds two methods. Ten Rust definition names
had different compiler suffixes. Pairing those names one to one by path,
symbol type and size accounted for all thirteen changed references.
The full revised names are retained and checked. The original compiled
excerpt, relocation offsets, kinds, addends, role checks, target constants,
frame, negative results and shard all remained byte-identical.
