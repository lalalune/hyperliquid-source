# RE-008 / #3926 — Vote payload writers at 0x5afe850 and 0x5afe9a0

Component consensus. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 98827506961288d8db81c904c03a5038cb9adc07. Partial identity evidence.
Can the two UserUsd calls in RE-008-i3926-vote-state-5366180 be explained
by the same independently written Rust payload?

## Evidence

ELF VAs, exclusive ends from .eh_frame. The .text file offset is VA minus
0x1000. Literal VAs equal file offsets. census.py decodes the incoming E8
instructions from their caller FDE starts and checks both complete callees.

| Caller | Call | Callee | Bytes | Interpretation |
| --- | --- | --- | ---: | --- |
| 0x536a470 | 0x536a58f | 0x5afe850..0x5afe99f | 335 | buffered writer |
| 0x536a740 | 0x536a85c | 0x5afe9a0..0x5afebc4 | 548 | vector writer |

At 0x5afe870 the buffered path tests the serializer flag at +11 and emits
a map or array of length two via 0x57ce100 or 0x57ceba0. The keyed path
uses destination (0x93eb06, 11 bytes) then usd (0x93eafc, 3 bytes).
At 0x5afe8e6 the address argument is payload+8. At 0x5afe90f the amount
is loaded from payload+0. Both payloads pass Address (0x935ee7, length 7)
to serialize_newtype_struct. The vector writer uses flag +27, constructs
0x82 or 0x92 at 0x5afe9b5..0x5afe9c9, and writes the keys inline. Its
0x5afea51 result test branches past the amount on address failure. Its
five cold reserve calls target 0x5963a10.

The newtype targets 0x52f7bf0 and 0x52f15d0 are already registered
in RE-010-alt-action-serializers. Their distinct write_str edges at
displacement field +109 go to 0x57cf860 and 0x57cf5d0 respectively.
These external helpers are xref evidence only. Six other distinct call
targets are checked against raw-equal registered helper bodies. No helper
gets new credit here.

## Implementation and comparison

payload.rs models a 20-byte address newtype and u64 in declaration order
destination, usd. VotePayment is a local name. The widths and hex encoding
are inferred from the argument layout, the newtype paths (42-byte scratch,
20-byte input), and write_uint. The earlier batch-31 UserUsd only serialized
the amount and its symbols were 83 bytes each. This experiment uses that
packet's locked harness and base_l1map hexadecimal formatter in fresh
scratch copies. build.sh replaces only the scratch binary entry source
and directs Cargo to a temporary rmp-serde 1.3.0 copy with one
`#[inline(never)]` on serialize_newtype_struct. This models the observed
out-of-line call. The original compiler options and attributes are unknown.

The two STT_FUNCs give 815/883 bytes equal raw, zero wholly raw-equal
windows, and 815/815 outside 13 PLT32 calls and four PC32 literals.
census.json preserves every offset, symbol, literal, destination, hash
and raw difference. bodies.bin stores the unmodified Rust object bodies.
Each field has width four and addend -4. The separate placement check
uses the observed address map, selected by compiler symbol and writer,
and the formula destination minus (field VA + 4). All 883 bytes then
agree. This is a consistency check with known placements. It does not
reproduce the node link. Reversing the per-writer helper choices fails,
as do a one-bit change at each byte and a one-byte truncation.

## Joint build

The extra joint run uses the original batch-31 entry point. compose.py
substitutes the two-field model for its UserUsd definition and serializer
in the scratch library. For each parent that matches outside relocation
fields, joint.py follows the actual PLT32 symbol at +288 or +285 into
the same build and checks that complete child against the FDE called
by #115. Both parent/child pairs qualify in one build. Multiple compiler
symbols for a given VA earn no additional credit. This is a check of the
two edges and four function bodies only. The rest of the parent's tree
still uses layout models.

## Reproduce

Run from the repository root with unused directories under work. Linux
x86-64, rustc 1.95.0, opt-level 3, ThinLTO, overflow checks, 16 CGUs.
The two clean builds and unmodified dependency control are in offline.log.
Only Cargo builds and static inspection are used.

```sh
d=research/work-items/RE-008-i3926-vote-payment-5afe850
for n in 1 2; do
    bash "$d/build.sh" "work/payment$n"
    python3 -B "$d/census.py" "work/payment$n"
done
bash "$d/build.sh" work/paymentcontrol control
python3 -B "$d/census.py" work/paymentcontrol --control
bash "$d/build.sh" work/paymentjoint joint
python3 -B "$d/joint.py" work/paymentjoint
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

The stock rmp-serde control inlines the address conversion and fails
both extents (306 and 563 bytes). No prefix comparison. The result
supports a common payload layout reached by both vote writers. Other
owners, exact domain names, quantity units, and whole-program behavior
remain unestablished. The full
dependency graph, data and vtable layout, ELF relocations, unwind
instructions and LSDA remain open. No gate change. Next resolve the sequence helpers used by the parent state writers.
