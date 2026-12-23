# RE-001 #3929 — Gas auction construction at 0x3be5a00

Exchange, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 20fb72a422. S3 row 66407 leaves this 362-byte FDE unattributed.
Which state does the time bucket initialize? All addresses are ELF VAs.

## Ownership observations

R_X86_64_RELATIVE slot 0x64e6b68 resolves to [0x3be5a00,0x3be5b6a).
The three vote handlers call through it at 0x28d31c8, 0x5392296 and
0x539d0b6. Each checks for result tag 418. The first copies a
12-byte clock from +0x60 at 0x28d3171..0x28d3188. Success transfers
64 bytes from result+8 via 0x28d31e2..0x28d322d to the indexed store
at 0x28cfb0c. The offset table at 0x5ffe48 starts with these words.

| Exchange offset | Key in .rodata | Call to writer 0x5673520 |
| --- | --- | --- |
| 0x3a40 | perp_deploy_gas_auction | 0x5481237 |
| 0x3a00 | register_token_gas_auction | 0x548120c |
| 0x3a80 | spot_pair_deploy_gas_auction | 0x5481262 |

The checker verifies the table and all three string addresses, lengths,
source offsets and calls in the 0x5480950 FDE. The constructor is
allocated to exchange on that state evidence, consistent with
[the checkpoint scalar map](../RE-009-node115-rmp-auction-root-scalars/)
and [begin-block restart](../../../src/exchange/src/begin_block.rs).
The dex-registry lead from the three multi-action callers is less
specific. No ownership change for those callers. Selector reachability
and the full extent of the offset table are outside this claim.

## Recovered behavior

Field names are inferred from the writers. An absent initial price uses
min_gas. A supplied price strictly below that unsigned minimum returns
341 at 0x3be5a1b. Equality passes. Only the tag is meaningful on failure.
At 0x3be5a21..0x3be5a45 the duration is 1,000 times the smaller of
seconds and 172,800, with zero selecting 111,600,000 ms. Both divisors
are therefore nonzero. The elapsed bucket is the larger of the whole
periods in 31,536,000,000 ms and those in the nonnegative Unix clock
milliseconds. The clock uses a packed date and truncates nanoseconds
to milliseconds. Zero ratio selects 2 at 0x3be5b2b. Success writes
an absent end amount, period, bucket, ratio, start price, token and
minimum in that order. The inactive end amount payload is unspecified.

## Comparison and limits

Two independent compiles give the same whole gas_auction STT_FUNC,
362/362 bytes raw equal, unique across equal-length FDEs. No masks,
relocations, external branches, calls, RIP data references, LSDA or
personality. CIE and range agree. The object CFA program has four extra
trailing zero bytes (DW_CFA_nop). Unwind is padding-only, with both
programs retained. Passing the clock by value gives 355/362 bytes.
The checker rejects each one-bit change at every byte's low bit, both
one-byte extent changes and a shortened FDE. See comparison.json for
raw function bytes, hashes, call sites, store and comparison offsets.

The clock arithmetic adapts the MIT Clock implementation in
[the spot-system probe](../RE-006-node115-orderbook-spot-system-order-match/lib_jem.rs),
computing subsecond milliseconds first. This is a layout representative.
No claim about the source declarations, behavior on malformed clocks,
complete callers, runtime execution, linked data, vtables or a gate.
Next trace the vote discriminants feeding the three table indices.

## Reproduce

Static only. From repository root, Linux x86-64, Python 3.12.3,
Capstone 5.0.7 and rustc 1.95.0. Direct std-only Rust, edition 2024,
O3 and overflow checks. No Cargo graph, linking or execution.

```sh
d=research/work-items/RE-001-node115-gas-auction-init
bash "$d/build.sh" work/auction-one
bash "$d/build.sh" work/auction-two
python3 -B "$d/check.py" work/auction-one work/auction-two | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3be5a00 --stop-address=0x3be5b6a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x28d3117 --stop-address=0x28d322d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x28cfb0c --stop-address=0x28cfb58 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x54811f3 --stop-address=0x5481267 artifacts/node/115/hl-node
```

Use trailing `--write` for the report and compiled body. Use
`--register` and `make catalogue` for the one exchange placement.
