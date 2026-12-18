# RE-001 #3906 foundation — copied bytes in spot levels at 0x28199c0

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison at 80ec0ff75d. What does the spot book level reader
do with a byte sequence when each level entry expects a pair?

## Evidence

The foundation map-reader entry [0x28199c0, 0x2819de3) is the full
ELF .text extent of FDE 0x114c40c. The call at 0x1b5ce18 is in
0x1b5c920, the same MessagePack dispatch that calls 0x27ccc70 and
0x27d30e0 in RE-001-node115-spot-levels-27ccc70. The checker follows
its caller chain from 0x1850600 through 0x18ddae0, with the
`spot_books` and `levels` references at 0x1858ac0 and 0x18de115.
The caller sets up begin, end and zero count at 0x1b5cdfd.

The visitor clamps the byte count to 0x1e1e (7710 rows, 1 MiB divided
by 136 rounded down). It multiplies by 128 plus 8 for allocation.
An empty iterator takes the builder path at 0x2819c2d. For nonempty
input the counter is incremented and checked for wrap at 0x2819aaa.
The panic Location at 0x642e2b8 names serde_core/src/de/value.rs
line 1096 column 17. At 0x2819ab3 a single byte is zero-extended
for the call at 0x2819ac0 to 0x2648a20.

That 126-byte callee has a single straight-line path. It widens SIL,
loads the invalid-type template at 0x44f07a and uses vtable 0x6435b50.
The +24 slot resolves to 0x26a13d0, which supplies the 17-byte
`a tuple of size 2`. After formatting at 0x18be120 the callee stores
2 at result +8. The visitor tests this word at 0x2819ac5 and jumps to
0x2819cae, where it copies the error and writes 1 to the output tag.
This supports rejection on the first scalar byte on normal return.
The 136-byte copy and duplicate-key paths in the generic visitor are
present even though this scalar reader cannot return a pair. This is
a static inference and covers neither other input representations nor
exceptional allocation and formatting exits.

## Implementation and comparison

The existing licensed Rust probe in RE-001-node115-spot-levels-27ccc70
(src/lib.rs, Cargo.toml, Cargo.lock from f7b5253f97) builds
SmallMap<NonZeroI64, Level<SpotMarket>> using the wave5 SmallMap and
RE-008 book model. Its previous registration covered other input
forms. RE-001-node115-perp-levels-27dd7b0 used this address as an
opposite-market control. Here two clean spot builds select the
SeqDeserializer over Copied<Iter<u8>> in the map_rows objects.
The order-book types remain layout inferences.

One complete STT_FUNC, 976/1059 raw equal and 975/975 outside 21
four-byte PC32, PLT32 and GOTPCREL fields with addend -4. One
relocation-qualified window, zero raw matches, zero unmatched.
census.json records the operands, hashes, CFI and 80-byte matching
LSDA. bodies.bin contains the compiled text. offline.log retains
the source and target comparisons, controls and helper misses.

The perpetual FDE at 0x27f4d20 passes masking. Each individual
substitution below also passes masking and fails destination checks.
No second registration of that FDE or any helper.

| Offset | Role | Spot | Perpetual |
|---|---|---|---|
| +0x101 | scalar reader | 0x2648a20 | 0x26508a0 |
| +0x264 | growth slot | 0x64e6978 | 0x64e6720 |
| +0x298 | builder | 0x2dab690 | 0x2da8aa0 |
| +0x411 | vector cleanup | 0x277ac70 | 0x277a0b0 |

The growth slots both resolve to 0x43bcc20. The two scalar readers
use distinct vtables with the same formatting method. All 1059
single low-bit mutations, a one-byte shift, truncation and extension
fail the combined check. The spot scalar reader matches 107/126 raw
and all bytes outside fields. The spot builder matches 479/533 raw.
Loop drop 0x22ffc20 differs at 111 non-field bytes, 0x2447830 has
958 compiled vs 938 target bytes and 0x3701e90 has 266 vs 305.
Further helper, data, vtable, CIE, personality and link closure remain
open. No gate change. Next isolate the 39-byte sort extent difference.

## Reproduce

Run from the root with empty work/spot-bytes-{1,2} on Linux x86-64.
The script uses rustc 1.95.0, locked offline dependencies, overflow
checks, opt-level 3 and ThinLTO with 10 map_rows units. It imports
levels.py and the RE-008 census verifier. Neither the probe nor the
captured binary executes. Versions appear in the log.

```sh
p=research/work-items/RE-001-foundation-spot-bytes-28199c0
bash "$p/check.sh" work/spot-bytes- >work/spot-bytes.log
cmp "$p/offline.log" work/spot-bytes.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x28199c0 --stop-address=0x2819de3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2648a20 --stop-address=0x2648a9e artifacts/node/115/hl-node
```

Append --replay to the check.sh command to reuse the two builds.
For initial generation run compare_spot.py with the first release/deps
directory and --write, then verify both builds and register using
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`.
