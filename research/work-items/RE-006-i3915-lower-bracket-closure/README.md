# RE-006 #3915 · Lower orderbook neighbour claims on node #115

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference registry at `5742236fee`. Only FDE starts below `0x3800000`
are candidates. This packet adds zero byte windows.

## Which of the 159 leads survive?

The [readiness report](../RE-001-node115-identity-readiness/README.md)
uses [snapshot 2](../RE-001-node115-fde-residual-ledger/residual.tsv).
All 20 lower leads also appear in [snapshot 3](../RE-001-node115-fde-residual-ledger-s3/residual.tsv).
The sets overlap completely on those 20 addresses.

| Ledger | Lower leads | Bytes | Exact registry extents | Of these, first-party orderbook | Open | Open bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 20 | 9,552 | 17 | 9 | 3 | 1,409 |
| 3 | 29 | 24,448 | 19 | 11 | 10 | 15,387 |

Exact here means both endpoints and the node body hash agree with a registration.
It gives no independent assurance of that registration's source or operands.
Eight exact extents in each snapshot belong to dependencies or other components.
The live check permits later registrations of open rows and prints them separately.

## Evidence for the ten open extents

[records.json](records.json) preserves 12 incoming lower E8 sites, 112
outgoing direct calls to FDE starts, 25 references to L1 source locations
and two reciprocal vtable edges. These findings test the neighbour
inference and leave component ownership open.

| FDE | Lower callers or table | Interpretation and supporting evidence |
| --- | --- | --- |
| 0x2c2e230 | 0x29414e0 | [TWAP creation](../RE-010-node115-twap-order-handler/), clearinghouses.rs line 17 |
| 0x2c2e7e0 | 0x2d40ae0 | [Spot priority requirement](../RE-010-node115-exchange-spot-orders/), spot_meta.rs line 590 |
| 0x2c2ebc0 | 0x2d417c0 | [Perpetual priority requirement](../RE-010-node115-exchange-priority/), clearinghouses.rs line 11 |
| 0x2c2f020 | 0x2a2fb70, 0x2c0a610 | [TWAP cancellation](../RE-010-twap-cancel-path-115/), perp_dex.rs and clearinghouses.rs |
| 0x2c2f7d0 | 0x250f1e0, 0x2c1fd40 | [Cancel by client ID](../RE-010-node115-batch-handlers/), calls 0x231aec0 and 0x231d1c0 |
| 0x2c2f930 | 0x285e890 | [Margin amount](../RE-010-node115-margin-handlers/), exchange/impl_abstraction.rs line 279 |
| 0x2c300a0 | 0x262aa00, 0x2bf2ed0 | [Trading](../RE-001-node115-loc-edge-2c3137a/), both exchange/impl_trading.rs and books.rs |
| 0x2e32e60 | 0x2e07a00, 0x2e1da10 | [Block clone](../RE-008-node115-vote-time-emulation/), calls [timeout certificate clone](../RE-008-node115-consensus-identity-batch-21/) at 0x2e32f48 |
| 0x2e332e0 | 0x6451368 | [32-byte service](../RE-006-i3915-service-bracket/), cleanup 0x2df56f0 |
| 0x2e33360 | 0x64513f8 | [40-byte service](../RE-006-i3915-service-bracket/), cleanup 0x2df3380 |

The last three are the remaining snapshot 2 leads. The other seven first
appear in snapshot 3. Both priority routines call 0x45547e0 and 0x4217e60
and reference impl_wei.rs at 6:1, while their market-specific checks differ.
At 0x2c300a0, two books.rs references at 0x2c31416 and 0x2c31428 coexist
with an exchange Location at 0x2c3137a. This 6,254-byte extent is the only
intersection of the ten with the three [RE-006 closure lists](../RE-006-node115-orderbook-closure/).
Adding the two inventories would count it twice.

## Reproduction and limits

Run `python3 verify.py` and `sha256sum -c MANIFEST.sha256` here. Static
ELF analysis uses pyelftools 0.33 and Capstone 5.0.7 in x86-64 mode.
Incoming displacements must decode as calls from the containing .text FDE
start. The scan omits callers above the cutoff, tail transfers and indirect
calls. Outgoing targets are context only. Source references are RIP-relative
LEAs to RELATIVE-backed Location shapes with paths beginning l1/src/.
Linear decoding cannot establish reachability or exclusive ownership.

The verifier rejects redirected calls, swapped methods and a shortened
FDE. It also reruns the two clean Rust 1.95.0 offline locked builds in
each of the [lookup](../RE-006-i3915-perp-resting-lookup/) and
[service](../RE-006-i3915-service-bracket/) verifiers. Both sized clone
models still miss. See [offline.log](offline.log). No target execution,
gate change or whole-component denominator.
