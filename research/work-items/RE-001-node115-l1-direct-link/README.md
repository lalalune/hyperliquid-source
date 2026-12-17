# RE-001 #3929 · Direct linked-user handler at 0x2cfe960

Action-dispatch, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 7f9d28442f873c47d5d17c80f85544192d5128e5, ELF virtual
addresses with exclusive ends. Static comparison. No gate requested.

## Observed

The [entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv)
identifies central arm 85. Calls at 0x2bdc5ef and 0x2c14c8c in the router
and wrapper reach 0x2cfe960..0x2cfec20. FDE 0xd9050c describes 704 bytes.
The [previous builds](../RE-010-node115-batch-and-link-handlers/README.md)
covered the timed and recording handlers and left this extent open.

The user at request +40 is 20 bytes. State +0x40a0 selects the tree search
0x35bdc20 or deque search 0x4559130. The former indexes 21-byte values at
+232. The latter indexes 41-byte rows, value at +20. A missing record,
absent value or different caller reaches error 0x16f at 0x2cfead0. The 40 bytes at 0x6167d7 are emitted as two vector loads plus an
immediate. A match reaches the tree at state +0xb78 and scans 20-byte
keys using memcmp. Equality at 0x2cfeb8d skips insertion. A vacant leaf
or empty root reaches 0x26dc590 at 0x2cfec04. Either success gives tag 14.

## Inference and comparison

[linked.patch](linked.patch) applies only to a scratch copy of the MIT
RE-010 source. Model the second tree as BTreeSet of 20-byte keys and let
Rust perform insertion. The reduced state padding preserves the offsets.
Other field names, types and codegen unit boundaries remain probe choices.
An equivalent zero-sized map value is possible. The [comparison](comparison.json)
includes both original and patched bodies. The unmodified probe calls mark
and gives 421 bytes. Two patched builds give the same 704-byte STT_FUNC,
673 raw equal bytes and all 672 bytes outside eight object relocations.

The only masks are four-byte PLT32 calls, GOTPCREL calls and PC32 data
references. Addends are -4 except +12 for the second 16-byte literal
chunk. [check_link.py](check_link.py) validates each target operand, both
RELATIVE destinations, the dynamic memcmp import and literal bytes.
Omitting any one mask fails. Flipping one bit at each byte fails either
comparison or destination validation. The CIE matches. The FDE matches
except CIE pointer and initial PC, with no LSDA. No placed bytes or
callee code receive credit. Helper identity, other state fields, linked
layout, unwind behavior and full action semantics remain open.

In the [parent allocation](../RE-001-node115-l1-envelope/members.tsv),
replace the open row at 0x2cfe960 with this relocation-only comparison.
The proposed 672 dispatch functions now have 29 raw, 579 relocation-only
and 64 uncompared. Count the two calls once and retain the two 421-byte
siblings independently. Across the eight proposals this gives 8,432
functions, 1,926 raw, 6,399 relocation-only, nine failed comparisons and
98 open. Next resolve the three 812-byte deposit vote siblings beginning
at 0x283cc50, 0x5869820 and 0x5869b50.

## Replay

Linux x86-64, Python 3.12 with pyelftools 0.33, rustc 1.95.0, GNU patch,
existing locked RE-010 end-block harness and two preceding L1 packets
plus the ownership packet. The build emits objects only for the probe.
ThinLTO, 16 codegen units, -O, overflow checks. No target execution.
[offline.log](offline.log) records the caller, site bytes, bounds,
length, raw equal, equal outside relocations, relocation count and
control length.

```sh
p=research/work-items/RE-001-node115-l1-direct-link
bash "$p/build.sh"
python3 "$p/check_link.py" >work/direct-check.log
cmp "$p/offline.log" work/direct-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_link.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
