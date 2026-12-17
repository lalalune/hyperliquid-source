# RE-015 node 115: unwind identity of out-of-CGU constants windows (35 of 38 windows, 12 not compared before; 38/38 with codec-unwind)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: constants (issue 3909, identity gate, unwind item 5 of RE-001-node115-constants-scope-census).
Static only; the node is never executed. No byte window is registered or re-credited.

## Method (unwind.py)

Builds (rustc 1.95.0; `unwind.py --build` puts the target dirs under `build/`, which git ignores):

| Label | Harness | Binaries |
| --- | --- | --- |
| table-data-identity | RE-015-node115-constants-table-data-identity/harness | app |
| cross-cgu-codec-placements | RE-015-i3909-cross-cgu-codec-placements/harness | constants_cross_cgu_codecs, chain_ser |
| aws-name-visit-enum | RE-015-node115-aws-name-visit-enum/harness (rmp 0.8.14 lock) | constants_cross_cgu_codecs, chain_ser |
| scratch-name-pair | harness/ (this packet: the table-data-identity link root plus `static_config::scratch_name_pair()`) | app |
| chainname-debug-forwarders | RE-008-node115-chainname-debug-forwarders/harness | one, two |
| replica-bucket-lookup | RE-015-node115-replica-bucket-lookup/harness | app |

For each registered constants window outside the CGU `0x1772000..0x1779000` (32 at this commit), plus the six windows
this packet compared before RE-001-node115-constants-window-owners moved them to risk and foundation (`MOVED` in unwind.py), every harness FDE of
the same size in every binary is tried with the relocation-qualified body comparator of
RE-015-node115-constants-cgu-unwind-identity. Each pair found is compared: pc_range, augmentation length, CFA program
bytes (trailing `DW_CFA_nop` padding reported separately) and LSDA bytes (header, call sites, actions, type table).
CFA programs and LSDAs hold only function- or LSDA-relative offsets, so byte equality is a strict check.

## Observed (offline.log, records.json)

- 35 of 38 windows pair, 111 pairs in total (twin windows pair with several harness copies).
- pc_range: 111/111 equal. Augmentation length: 0 in all pairs.
- CFA programs: 110/111 byte-equal; 111/111 equal after removing trailing `DW_CFA_nop` bytes. The one difference is
  `0x154aa00` (replica bucket lookup): the harness FDE carries 4 more trailing zero bytes than the node FDE.
- LSDAs: 14 pairs carry one in both images, 14/14 byte-equal (282 node bytes in total; 20 or 21 B each, on
  `0x14bde70`, `0x14bf120`, `0x26909a0`, `0x2690b40`, `0x46822e0`, `0x4682470`, `0x57c32d0`). No presence mismatch.
- Node CIEs used: `0x103d604` (zPLR) and `0xca6ed8` (zR); RE-015-node115-constants-cgu-unwind-identity already shows
  both byte-equal outside the personality pointer.
- `0x1568d80` (scratch_name_pair) pairs with the scratch-name-pair build (body 70/86 raw-equal, relocation-qualified).
- `0x14c2880` (RE-008 Chain Debug forwarder) pairs with the chainname-debug-forwarders build (body 39/47).
- Added at the second run: `0x14c1cb0` (AwsName `visit_u64`, aws-name-visit-enum build), `0x564d360` and its copy
  `0x57d15b0` (Chain Debug, chainname-debug-forwarders bin `two`). CFA equal for all three; none has an LSDA.
- Unpaired (3): the three 689-B serializers `0x2674b80`, `0x467f2d0`, `0x57c1de0`. None of the six builds holds a
  relocation-qualified body of the same size for them.
- Body raw-equal counts in records.json are for pairing only; these windows were registered by earlier packets with
  their own sources and are not re-credited. Placed-operand windows (`0x15474d0`, `0x1568d80`) are left untouched.

## Relation to earlier packets

RE-015-node115-constants-codec-unwind already compared complete linked CIE/FDE records and LSDAs for 26 windows built
from the cross-cgu-codec-placements harness. 23 of the 35 windows paired here are among them, so for those this packet is
an independent re-check, not a new result. **New here: 12 windows**: `0x14be160`, `0x14be630`, `0x14bf120`, `0x14c07c0`, `0x14c12b0`, `0x14c1cb0`, `0x14c2880`, `0x15474d0`, `0x154aa00`,
`0x1568d80`, `0x564d360`, `0x57d15b0` (CFA equal for all 12, `0x154aa00` modulo 4 trailing nops; the 21-B LSDA of `0x14bf120` equal).
The three unpaired 689-B serializers (`0x2674b80`, `0x467f2d0`, `0x57c1de0`) are among the 26 that packet
already compared, so across both packets all 38 windows listed here have an unwind comparison.
`unwind.py` prints the split; the unit test checks it.

## Not covered

- .eh_frame_hdr placement, absolute FDE positions and the order of FDE records.

## Reproduce

    python3 research/work-items/RE-015-node115-constants-out-of-cgu-unwind/unwind.py --build
    python3 -m unittest tests.test_constants_out_of_cgu_unwind_115 -v

The unit test needs no build: it compares the node CFA programs and LSDAs with the committed harness bytes (ours-cfa.bin).
