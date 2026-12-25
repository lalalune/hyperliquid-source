# RE-007 #3916 · Exchange oracle history in the #115 pretty JSON writer

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker new23-child-risk-043. Reference checkout
`989d665b6bf56d0d1cff0bdaa12b744fb720b766`. This packet adds the static
binding verifier, its compact output and a relative checksum manifest.
No shared source, registry or gate changes.

## Observation

The specific child is `src/node115-risk-state-codecs/l`. Its
`oracle::OraclePxs` derives Serialize for a single `pxs2` vector.
The existing [Rust comparison](../RE-007-node115-risk-state-codecs/)
exercises serde_json pretty output via `oracle::exercise` and `ser`.
That comparison stops at the serializer. Here the incoming edge is
the call at 0x25faeb1, in a different callback from the
[0x3d52ea0 peer](../RE-001-node115-pretty-time-deques/).
The [MessagePack history](../RE-009-node115-rmp-oh-time-stream/)
independently places `oh` at Exchange +0x3d78 with 40-byte rows.

| ELF VA | Observed JSON path |
|---|---|
| 0x2c6c800 | Saves incoming RDI in RBX. At 0x2c6d089 RSI takes RBX+0x3d78 for the call at 0x2c6d093. |
| 0x2ce5cc0 | In the zero-tag arm RCX receives that pointer. RSI and EDX select two bytes `oh` at 0x60d0dd before the tail jump. |
| 0x25a5750 | Saves RCX in RBX, calls 0x26077c0, writes colon-space and constructs two start/end pairs. Calls 0x25fabc0 at 0x25a58a2 then 0x25a58ba with the same compound. Nonzero RAX from the first skips the second. |
| 0x25fabc0 | Empty range exits. Saves current pointer and advances by 40. Opens an array, passes the referenced row base to collect_str at 0x2506190, writes comma-newline, passes saved base +16 to 0x2d18300, closes the array and loops until end. Either element error exits before the back edge. |
| 0x2d18300 | Forwards the payload in RCX to the registered map entry at 0x2597d70 with four bytes `pxs2` from 0x459fb8. |

## Inference and limits

The offset, key, split and peer writer support interpreting this as
Exchange oracle history pairs of time and snapshot. The first element's
concrete Display implementation remains unproved. The four deque words
behave as capacity, data pointer, head and length. With capacity 5, head 4
and length 3 the byte ranges are [160,200) then [0,80), giving payload
offsets 176, 16, 56. The remaining 24 bytes per row fit the child vector.
No claim about the producer, live values, update policy or Rust type names.

For coordinator review the unregistered range writer at 0x25a5750
(871 bytes) and callback at 0x25fabc0 (1323 bytes) are candidates for
future source matching. These 2194 bytes have no new object comparison.
The registered risk body has 474/518 raw equal bytes. All 44 differences
are the 11 four-byte fields in the existing child object records.
The verifier compares before masking, recomputes PC-relative destinations
(including GOT slots), and binds the key and map-entry call. Other helpers,
final linking, unwind equivalence and whole-node equivalence remain open.
No new Rust compilation or transferred coverage.

## Evidence

Change types: non-ui

Test results: From repository root with Python 3, Capstone 5.0.7,
pyelftools 0.32 and the #115 FDE index, run

```sh
D=research/work-items/RE-007-node115-new23-child-risk-043-proof
python3 "$D/verify.py" >work/043-replay.log
cmp "$D/offline.log" work/043-replay.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

The verifier reads five actual .eh_frame records and checks instruction
boundaries, intraprocedural dominance and branch destinations with calls
modeled as returning. It compares the lifted split against modular indexing
for all valid heads and lengths through capacity 32 (11969 cases), rejects
swapped wrapped ranges and feeds a corrupted `pxs3` slice to the key check.
These are static checks. No captured executable ran.

`make doctor` passed. `make verify` exited 2 on a pre-existing packet
digest mismatch for `src/node115-frame-stream/src/lib.rs` on the reference
checkout. The earlier clean f9da05f51b run stopped on
`src/node115-agent-erase-state/nonce.rs`. Packet replay is isolated.
