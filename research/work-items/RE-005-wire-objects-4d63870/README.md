# RE-005 #3912 · Relocation-qualified Action comparisons at 0x4d63870 and peers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Static only. Source baseline 59a8e3d7f4 including
3384c501de. Action-wire plus three alloc and two vendored-crate windows.

## Evidence

How much of the visitor, vote and JSON work agrees before predicting
any addresses? Following the [compiler-window correction](../RE-005-i3912-action-compiler-windows/README.md)
in 94bd1f6ec2, keep predictions made from other parts of #115 for
xref and helper diagnostics only. Withholding a target function still
leaves the rest of the original image available to the predictor.

[historical.json](historical.json) preserves all 58 affected entries,
including prior candidates, original paths and predictions. The original
packets remain intact. Each diagnostic path in [comparison.json](comparison.json)
points to the corresponding compiler and placement experiment with its
build, field, unwind and caller evidence. No credit for the two additional
u10 address-set entries already registered from unplaced code.

| Source | FDEs | Extent | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original Rust candidate restored | 47 | 42,182 | 41,200 | 41,142 | 260 |
| Rust object extracted from immutable compiler record | 11 | 14,188 | 13,426 | 13,320 | 217 |
| Total | 58 | 56,370 | 54,626 | 54,462 | 477 |

## Implementation and comparison

For 0x4d63870, 0x4d63350 and 0x4d63410, follow both historical
candidates back through the earlier visitor placement to the unlinked
serde census object. For 44 vote FDEs including 0x4d3ae00, 0x4d3bbe0
and 0x4d3d990 restore the original ordering probe. For the other eleven
use the untouched object hex in the individual census files. These
are 0x4d3cb30, 0x4d3cf40, 0x4e0a200, 0x4ef64c0, 0x4ecbb50, 0x4fb0590,
0x4d3dcd0, 0x4ef6a20, 0x4fb7650, 0x50a1ba0 and 0x5115180.
[objects.bin](objects.bin) contains only these eleven, in address order.
No object is derived by clearing fields in a target or predicted body.

[compare.py](compare.py) authenticates the ELF, checks each whole
.text FDE, checks the historical placement against the target, then
compares the object independently using its four-byte compiler fields.
Each field must be zero before linking. The comparator rejects a missing
first field and changes at unmasked endpoints. The index keeps each
target once even when two PCs use the same compiler symbol. The 58
placement predictions formerly agreed in all bytes. Compiler comparisons
remove 1,744 bytes of apparent agreement. Zero whole raw matches, 58
relocation-qualified matches and zero unmatched. Independent linking,
helper variants, data, unwind layout and component identity remain open.
No gate changes. Next isolate the reserve and key helper specializations
of the pretty JSON writer at 0x5115180.

## Reproduce

Linux x86-64, Python 3.12. Compiler inputs are saved Rust 1.95.0
objects. See the individual source packets for clean build commands.
From repository root after installing this packet, run the first
command with `--write --register` to regenerate and restore using
byte_windows_io in each existing shard. Then run make catalogue.

```sh
d=research/work-items/RE-005-wire-objects-4d63870
python3 -B "$d/compare.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
python3 -B -m unittest tests.test_alt_serde_visitor_links_115 tests.test_node115_alt_vote_ordering tests.test_action_wire_i3912_peer_relocations_115
make verify catalogue-check
```

[offline.log](offline.log) gives the replay totals and focused tests.
