# RE-006 #3915 · Orderbook asset admission before scaling

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 662a2878866456dd0d30bd5375fcb6f50a499665.

## Evidence

Change types: non-ui

Proof of change: The prior entry required an internal asset, precision and
post-lookup scratch. Independent Rust in
src/node115-order-group-admission/src/conversion/asset.rs now selects the
DEX, checks the raw row and passes Admission and initialized buffers to
the continuation. driver.rs connects this to Admission::convert_row.

ELF VAs. The call at 0x59318bc reaches 0x517b760. At 0x517b7b3 the dword
at row+32 and tables at state+0x1330 and +0x90 enter 0x46aac00 via
0x64e5b38. Below 10000 the ID is unchanged. From 110000 through 99999999
subtract 100000. Divide by 10000 for the 0x510-stride DEX and take the
remainder for the local row. The other ranges use the spot path, with
10000 subtracted only below 110000. A missing DEX or local row at
0x46aadf7 stores 0x64 and internal ID at +8. Spot failure stores 0x195.
The caller copies the entire slot for both. Spot success writes only
0x67 to the destination. Perp success leaves zero and ID at +8/+16
across the 0x156 store before scaling. The replay checks those bytes
through halted market status 0x75.

0x517b87a calls 0x421a3c0 via 0x64e6a80. Eight pairs of RIP-relative
comparisons identify 16+4 bytes each. The final 12 bytes of each tail
vector are zero. Membership and a clear low bit at row+54 select 0x19c
before the stored DEX index (+0x50) or precision (stride 32, +29)
checks. Cold exits are Rust errors, encoded only in the harness as
repeated e1/e2. Logical table names are inferred. Scratch is synthetic.

## Reproduce

Test results: Run from repository root on Linux x86-64, rustc 1.95.0.

```sh
p=research/work-items/RE-010-node115-order-group-admission
bash "$p/asset-entry/check.sh"
bash "$p/row-admission/check.sh"
```

Runtime logs: offline.log records FDEs, relocations, focused Capstone
bytes, compiler, input hashes and debug/release tests. Each profile passed
21 tests and 6144 comparisons of 112 bytes, spot argument and continuation
flag. Includes 80 successes. Removing the offset, slot initialization,
error copy or restriction changes 1920, 480, 2400 or 304 cases respectively.
The sibling 8064-case replay and clippy passed. Only Rust and offline
analysis ran. No masks, new dependencies, code identity or gate claim.
The key helper is already registered under l1-shared.

## Limits

Injected spot round trip, fixed identity sets supplied by caller, logical
market selection, no native panic/drop or allocator effects. Valid Boolean
flags only. Next recover 0x46aa570 and check the first-token reverse map.
