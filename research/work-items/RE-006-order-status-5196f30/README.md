# RE-006 #3915 · Which order enum strings and helpers do the writers use?

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 591b08e54d, unrebased ELF VAs. Static only. The eleven registered
extents represent four different unlinked bodies. This replaces their
comparisons in place, retains prior candidates and adds no extents or gates.

## Evidence

| Writer inferred from the Rust build | FDE starts | Bytes each | Dispatch |
| --- | --- | ---: | --- |
| TP/SL JSON | 0x2401f40, 0x2402170, 0x449bf30 | 217 | compare byte at RDI with 1 |
| Time in force, MessagePack | 0x25da920, 0x4497300, 0x5192780 | 165 | five signed table offsets indexed by byte at RSI |
| Time in force, JSON | 0x2edf080, 0x44973b0, 0x5192830, 0x5192a10 | 470 | five signed table offsets indexed by byte at RDI |
| Order status, JSON | 0x5196f30 | 3289 | forty signed table offsets indexed by byte at RDI |

[offline.log](offline.log) gives one incoming edge per copy decoded from the
containing FDE, every end VA (exclusive), raw frames, arms, table bytes,
literal and call sites and all unequal byte positions. At 0x50730ea a JMP
enters 0x5196f30. Its table at 0x91d2cc sends tag zero to +20. At +54 the
object references the four-byte `open` in a merged constant section at
symbol offset 56. Its target copy is 0x459ec8. Two other aligned hits,
0x4541a8 and 0x455090, occur inside longer text. At +1615 the PLT32
operand binds the escape helper at 0x50a3510. These two fields accounted
for all eight remaining unequal bytes in this function.

Each TIF table selects Alo, Ioc, Gtc, FrontendMarket and LiquidationMarket
in that order. The table at 0x91d264 belongs to MessagePack. Its arm
offsets are 39, 113, 76, 85, 48. The adjacent tables at 0x91d278 and
0x91d28c use JSON offsets 20, 196, 111, 151, 63. TP/SL tag 1 selects
`sl`, tag 0 selects `tp`. The checker follows the capacity-available
path from each valid arm through the name load and EDX length to its
writer. The full-capacity branches and reserve calls are included in
the complete text check. Invalid Rust enum discriminants are outside
the inferred input domain.

## Implementation and comparison

Two offline builds of the [existing census](../RE-001-node115-first-party-serialize-census/)
use SerEnumFam28, 46 and 70. Each ELF symbol must span its object section
and match the unlinked bytes in the census bodies.bin at the logged offset.
The object names and target copy addresses are target-informed. This is
a placement check, with no claim of independent address prediction.

[status.py](status.py) uses x86-64 PC32 and PLT32 with S-4-P. For each table
it independently links the object cells using the text section, arm addend
and cell address. It checks every target string against the object symbol,
including interior symbols in constant pools. The packed names advance by
their lengths in variant order, with six separate status locations. All
eleven distinct helper endpoints have their own equal catalogue comparisons
checked by symbol family, FDE size and digest. There are no vtable calls in
these bodies. The CIE and full FDE match after placing the CIE backlink and
initial PC. No LSDA occurs here.

Of 6,315 physical bytes, 5,667 agree directly in the object and 6,168 in
the two previous placement packets. All 6,315 agree after 180 relocations,
removing the last 37 masks. Negative controls reject +8 at each operand,
one low-bit change per text byte, shorter and longer bodies, mutations of
75 table cells, 81 literal references and four frame fields per function.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, Capstone 5.0.7 and locked dependencies cached. The release profile
uses ThinLTO, opt-level 3 and overflow checks. Neither executable runs.

```sh
p=research/work-items/RE-006-order-status-5196f30
h=research/work-items/RE-001-node115-first-party-serialize-census/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
for name in a b; do
  CARGO_TARGET_DIR="$PWD/work/status-$name" RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build -j 5 --offline --locked --release \
    --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
done
python3 -B "$p/status.py" work/status-a work/status-b >work/status.log
cmp "$p/offline.log" work/status.log
```

Use `--generate` to emit placed.bin and `--register` separately to apply
the replacements via byte_windows_io. No component denominator, integrated
link or runtime behavior follows from these comparisons. The helper
catalogue has different serde_json version labels from this 1.0.140 harness.
The actual dependency graph remains unknown. The existing Foundation
comparison at 0x5073030 covers the surrounding serialize_entry body. It
saves the value pointer from RCX in RBX at 0x5073044 and passes it in
RDI at 0x50730d6 before the tail jump. Next identify which upstream
caller supplies this pointer and which field of its input it names.
