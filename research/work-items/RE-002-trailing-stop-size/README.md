# RE-002 #11387 #3929 · Serde buffered trailing-stop reader at 0x3a8cb60

Action-wire, dependency vendored-crates. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. Static ELF reads and offline Rust builds only.
Can the [p15 partial](../RE-010-p15-trailing-stop-content-partial) recover
its last fixed byte without losing the size decoder called by the node?

## Observed

[decode.py](decode.py) checks direct calls at VA 0x36bad90 and 0x36c1d71
in FDEs starting at 0x36b8c90 and 0x36bf4f0. Both reach the same FDE
0x3a8cb60..0x3a8e36d. It compares this range once to one complete
post-ThinLTO ContentDeserializer::deserialize_struct STT_FUNC.
The old body has 08 c3 at +6078, the target and visitor have 08 d8
(or al, bl) at 0x3a8e31e. The register order matters for byte identity.

| Build | Raw equal / 6157 | Fixed equal / 5573 | Size callee, +1299 and +3807 |
| --- | ---: | ---: | --- |
| Derived with two nested newtypes retained | 5632 | 5572 | 344 B, matches |
| Derived with plain String | 5633 | 5573 | 401 B, rejected |
| [Visitor](trailing.rs) consuming both wrappers | 5633 | 5573 | 344 B, matches |

The visitor reads sz as Unvalidated<DecimalString> and immediately
stores its inner String for both sequences and maps. activationPx retains
Option<Unvalidated<DecimalString>>. This is an independently authored
layout and decoding hypothesis. Neither original types nor a handwritten
visitor in the node are established. The probe uses the existing
[content harness](../RE-002-node115-deps-wave-content) with serde 1.0.229,
rmp-serde 1.3.0, vendored serde_json 1.0.152 (raw_value, unbounded_depth)
and its jemalloc ABI model. This supports compatibility of that combination.
This window alone cannot select an exact crate release or allocator build.

## Operand and unwind checks

Only 59 PC32, 57 PLT32 and 30 GOTPCREL four-byte object fields are masked.
[bodies.bin](bodies.bin) holds unplaced compiler bytes in visitor, base,
string order. [records.json](records.json) records each operand, target
destination, helper bytes and controls. The two visitor builds agree.
Shifting the target by one byte, flipping its first bit or removing the
first relocation fails. The original p15 evidence remains in prior_candidate.

* Size reaches 0x3a9c8b0. Optional price reaches 0x3989910 at +1680 and
  +5116, and calls the same size reader at +85 and +129. Three calls
  at +84, +138 and +186 in that reader reach 0x398c560. The plain String
  control bypasses the middle reader for size even though its caller
  qualifies. Its 401-byte candidate is the same compiled string reader.
* All 18 examined local bodies (4709 bytes including that nested reader)
  agree outside their own object fields. No additional window credit.
  Remaining caller destinations are sdallocx 0x635de30, panic paths
  0x1680cab, 0x1680bd0 and 0x1681da0, JSON error 0x5c54c30 and unwind
  PLT 0x63f0a50. Their implementations and recursive closure remain open.
* All six field names and 33 signed dispatch entries at 0x7a9e34
  (15, 6, 6, 6) agree. Five local vtable headers agree with target
  layout and their method slots lead to FDEs. Method identity and
  external metadata at 0x6491648 are open. Two target serde/src/private/de.rs
  panic sites agree on line and column (1716:31, 1641:21). Full build
  paths, all data, CIE and final placement remain open.
* FDE instructions agree after trimming trailing zero padding. All
  240 object exception bytes agree from the target LSDA pointer.
  No independent end boundary is claimed for the target table.

## Reproduction

From the repository root on Linux x86-64 with new work/trail-115
subdirectories. [build.sh](build.sh) refreshes the one local path
dependency offline and builds locked at opt-level 3, ThinLTO, overflow
checks, 16 codegen units and at most five jobs. No binary is run.

```sh
p=research/work-items/RE-002-trailing-stop-size
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/decode.py" --replay
for v in visitor visitor2 base string; do bash "$p/build.sh" "$v" "${v%2}"; done
python3 "$p/decode.py"
python3 "$p/register.py"
python3 -m pytest -q tests/test_trailing_stop_content_partial_115.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate with decode.py --write, register.py --apply and make catalogue.
No gate change. Next compare the JSON error target against nearby releases
in the same build and resolve its vtable references.
