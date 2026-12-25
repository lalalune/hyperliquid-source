# RE-006 #3911 · Three metered unbounded sends, 0x2ceda40, 0x2cedc50, 0x2cedf60 (1,371 B)

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

This closes the residual left by [RE-012-i3911-metered-send](../RE-012-i3911-metered-send/README.md), which stopped at
451/501, 361/384 and an unequal extent. That packet records the call sites and field semantics; they are not repeated here.

## Result

| FDE | Item | Bytes | Raw equal | Bound relocations | Other differences |
|---|---|---:|---:|---:|---:|
| 0x2ceda40..0x2cedc4d | listener task, 64 B | 525/525 | 501 | 6 | 0 |
| 0x2cedc50..0x2ceddf8 | execution state view, 176 B | 424/424 | 380 | 11 | 0 |
| 0x2cedf60..0x2cee106 | mempool item, 48 B | 422/422 | 398 | 6 | 0 |

Filling each compiler relocation with its #115 destination reproduces the #115 bytes exactly. The FDE instructions and
exception tables also agree (checked by `check_unwind` on `--rebuild`). Direct callees are #115 FDE starts, except the
`_Unwind_Resume` stub, which is checked through its import slot.

## What changed

The earlier probe needed `-memssa-check-limit=2` and still had the rejection stores in the wrong order. With the default
limit, two source details give the #115 code ([channel.rs](source/channel.rs)):

- tokio's error is unwrapped into the item before the result is matched (`map_err(|SendError(item)| item)`). This gives the
  payload-then-tag store order and the second stack copy. Without it the bodies differ (the `source_control` in
  [records.json](records.json)).
- the result has a name and the handed-off item does not. Naming the item, or matching the call directly, gave 461 and 392 bytes.

## Assumptions and limits

- `-inline-threshold=275` is passed to the probe crate only. At the default threshold the same source keeps tokio's send out
  of line. The node's own flags and codegen-unit partition are not established by this.
- The mempool item uses a transparent wrapper whose `Drop` is `inline(never)`. #115 calls 0x2c9b1b0 from both exits, but this
  probe would otherwise inline that release on rejection. Why #115 keeps it out of line is open.
- The `ManuallyDrop` handoff models an early read of the whole item. The original expression is unknown.
- Item types come from the batch 17 message model ([source/messages/lib.rs](source/messages/lib.rs), unchanged). Only
  their size, niche and out-of-line release matter here. Type and field names are descriptive.
- The registered sibling 0x2cede00 (`Frame`) was tried with this source at 1 to 5 codegen units and did not match
  (219 to 371 bytes against 339). It keeps its own packet, so a common source for all four sends is not shown.
- `src/net-utils` is unchanged; its `send_status` has the same behavior.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-metered-sends/verify.py --self-test --rebuild

The rebuild makes two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry entries in
`Cargo.lock`), plus the source control. Output: [offline.log](offline.log).
