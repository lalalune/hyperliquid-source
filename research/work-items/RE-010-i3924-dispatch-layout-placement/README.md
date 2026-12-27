# RE-010 #3924 · Three dispatch layouts with all handler bodies withheld

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The original Rust packet](../RE-010-i3924-ad23-evmsend/) already
reported the placed result using its measured bindings. The question here
is whether the same placements can be reproduced without loading the three
handlers' code bytes or the prior list of expected destinations. They can.
All three predictions are made before the first comparison. A negative
control zeros all three ranges together and rejects reads into them while
the predictor runs.

| Profile | Start | Relocations | Raw before | Raw after | Gain |
| --- | --- | ---: | ---: | ---: | ---: |
| Central | 0x2c33880 | 50 | 2,664 | 2,857 | 193 |
| Timed | 0x5577ed0 | 37 | 2,456 | 2,568 | 112 |
| Recording | 0x55774c0 | 37 | 2,456 | 2,568 | 112 |
| All | | 124 | 7,576 | 7,993 | 417 |

## Method

[verify.py](verify.py) extracts the complete function from each stored
Rust object in the original objects.json, checks that its unlinked slice
matches rebuilt.hex, and classifies the symbols and data in the RELA
fields. It does not load the original records.json, CALLS table or target
disassembly. Before the final comparison, each signed four-byte operand
is calculated as S + A − P with addend −4. Each placeholder must be zero
and disjoint. For a GOT reference S is the slot.

* The recorded request-wrapper identity selects the text and number
  request callers for that layout. In the text caller, the direct calls at
  +0x77 and +0x165 supply preparation and commit. The number caller's
  +0x1c3 call independently checks commit. Its counterpart in the other
  layout is rejected by the controls. The text caller's +0x123 load also
  checks the memcpy import.
* Other referenced functions are identified by registered Rust windows,
  validated against the corresponding FDEs and hashes. The verifier
  resolves slots in .got by the registered destination, checks the
  dynamic memcpy symbol, and finds the unique PLT stub for the unwind
  import by decoding its RIP-relative jump.
* The compiler's 135-byte SendAsset drop helper matches 29 FDEs outside
  its six fields. Choose the nearest start and require all six calls to
  use the registered deallocation slot. Proximity is a heuristic. This
  does not make the Rust type uniquely identifiable.
* Two other formatter bodies at 0x2bacad0 and 0x5644fd0 provide writer,
  template, diagnostic message, error table and panic location operands.
  Select the nearer function, decode the RIP-relative addresses and check
  pointed-to bytes against the object constants. The separate system
  address predicate supplies the vector via its comparison at +17.

The experiment is target-assisted. Roles and sibling sites were selected
after inspecting existing evidence. Withholding the handler bodies
demonstrates replay without those bytes. It does not establish independent
source-only linkage, the behavior of any called function, vtable identity,
complete dispatch coverage or an acceptance gate. This is static analysis
only, without a fresh Rust build. Neither probes nor the captured node are
executed.

## Offline replay

From the repository root with the pinned artifact and Python dependencies:

```sh
python3 -B research/work-items/RE-010-i3924-dispatch-layout-placement/verify.py
python3 -B -m unittest discover -s tests -p test_dispatch_layout_placement_115.py -v
```
