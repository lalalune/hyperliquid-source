# RE-006 #3915 · Multi-row order admission and scratch lifetime

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 1f61499b01d64b8b96c98356f5d879c7ae3dfda0.

## Evidence

Change types: non-ui

Proof of change: The original Conversion callback had no incoming result
buffer or channel for invalid asset metadata. Book::prepare connects the
existing asset, spot, numeric, market and group Rust projections through
one traversal. A cold exit reports the visited index and leaves output
alone. Ordinary failures discard any prepared rows.

Observed ELF VAs (text offset VA minus 4096, FDEs in offline.log).
0x5931727 and 0x59318a5 both pass rsp+64 as destination to 0x3bf0630
and 0x517b760 respectively. Neither the vector growth call nor staging
at rsp+0xf6 addresses this slot. 0x59318d1 takes rsp+72, so each success
stages bytes [8,80) including gaps in the stores at 0x517bf2c..0x517bf7c.
The second row can write just a status at 0x517b7d0 or 0x517b9cd. In
contrast, a missing perp at 0x46aadf7 writes the ID to separate callee
scratch and forwards that image (see sibling asset-entry). 0x59318cb
branches directly to the overlapping copies at 0x5931b38, then the input
and prepared buffers are conditionally released at 0x5931bf1 and
0x5931c19 through the same GOT slot, with lengths 56 and 72 times
capacity. See row-conversion-handoff for label replay of those copies.
0x5932168 checks tag, direction, flag and asset in sequence after conversion.

## Reproduction and limits

Test results: From repository root run the following on Linux x86-64.

```sh
p=research/work-items/RE-010-node115-order-group-admission
for q in batch-slot asset-entry spot-roundtrip row-admission; do
    bash "$p/$q/check.sh" || exit 1
done
cargo fmt --manifest-path src/node115-order-group-admission/Cargo.toml -- --check
```

Runtime logs: offline.log records the focused rustc 1.95.0 debug/release
runs, checksums, 22 tests each, Clippy, Capstone operands and static
comparison. All 4444 cases per profile agree, including visits, cap
weights, owned rows and result images. Clearing scratch after success
changes 640 cases, ignoring the stop 764, retaining failed prefixes 960
and shifting the copy 697. The three sibling suites also passed.
make verify passed on base. make catalogue-check reported stale shared
README.md. No captured code ran.

The 0xaaaa bucket encodes untouched output on invalid decimals. For
local late group rejections only the status has native meaning, the
remaining bytes check the Rust projection contract. Inactive bytes are
synthetic throughout. Account sentinel, nonmember keys, precision six,
fixed marks, cap and precheck image are fixtures. No compiler window,
native allocation or full gate claimed. Next resolve prepared capacity
at 0x5931919 and distinguish growth from early exit.
