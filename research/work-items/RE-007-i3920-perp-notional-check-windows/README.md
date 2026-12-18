# RE-007 #3920 · Upper perp notional check: windows for 0x5b00f70 and its twin 0x276d0f0

Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis
only; nothing is executed.

## What this packet adds

[RE-004-i3908-b-notional](../RE-004-i3908-b-notional/README.md) compiled the upper perp notional check
(src/node115-assets/src/perp_notional) and compared its linked 223-byte body with 0x5b00f70, but did not register a
window: it waited for its callee, the cap lookup 0x3d19870, to close. Under the project rule of 2026-12-17 a window
whose relocation fields are filled from #115 counts, and the callee is a separate window. This packet registers the
comparison and adds the twin 0x276d0f0, which was on the dex-registry p01 list.

## Observations

verify.py, for each extent (offline.log):

- The extent is one complete #115 FDE of 223 bytes.
- The body of RE-004-i3908-b-notional (body.bin, digest from its records.json) equals it outside four 4-byte fields:
  the GOT field at 0x78 and the literal fields at 0xa2, 0xaa, 0xbe.
- The GOT field of both extents reaches slot 0x64e4e88, which holds 0x3d19870. Each literal field points at #115 bytes
  equal to the probe constants.
- A one-bit change outside the fields is rejected.

| Window | Bytes | Raw-equal | Direct callers |
| --- | ---: | ---: | --- |
| 0x276d0f0 | 223 | 207 | 0x2894d54 |
| 0x5b00f70 | 223 | 208 | 0x517ad1b, 0x517be0b |

The field values come from #115, not from linking the probe; the probe's own linked values differ (the source packet
records them). Both windows are newly registered.

## Ownership

The source and the callee packet ([RE-004-node115-perp-notional-cap](../RE-004-node115-perp-notional-cap/README.md))
are attributed to assets, and so are these windows. The callers are order-path functions near the order serializers;
the dex-registry list held 0x276d0f0 only by address proximity.

## Limits

- The callee 0x3d19870 is not part of this comparison; the source packet lists what in it is still a stand-in.
- 0x276d0f0 differs from 0x5b00f70 only inside the relocation fields.

## Reproduce

    python3 research/work-items/RE-007-i3920-perp-notional-check-windows/verify.py
    python3 research/work-items/RE-004-i3908-b-notional/verify.py --rebuild    # rebuilds the body, see that packet

Test: tests/test_assets_perp_notional_check_windows_115.py.
