# RE-001 / #11360 / #3929: greeting discriminants are not a version field

Worker 25; component transport/node-runtime. Target exclusively Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline HEAD `cf03b711009d20cc17199cd0d6d252e1df99f532`;
fetched origin/main `d31950852d7f73c5c27495bf42a3a5646caaed54`.
Relevant interpreter, ELF readers and greeting source have no diff against that
main snapshot. Only this new packet is authored; earlier packets are unchanged.

## Bounded question and result

Can the initial gossip greeting's rejection be interpreted as rejecting a
protocol version, and do both codec directions agree at its actual boundaries?

The measured decoder has three fields: bool, BroadcastGroup u32 enum, TcpId u32
enum. It does not consume a version field. The first has values 0/1, the second
0/1, the last only 0. Treating release numbers 114, 115 or 116 as any of these
fields produces a bool or enum error, including 115 itself. Appending 115 or 116
as an extra byte does not affect this decoder's successful result:
three bytes are consumed and the suffix remains. This rules out a version test
*at this decoder*, not elsewhere in the connection.

This is new stub-free interpreted boundary/round-trip evidence, not a new
schema discovery. Earlier schema/address leads are
[decoder](../RE-012-node115-transport-greeting-decode/README.md),
[outgoing encoder](../RE-012-node115-peer-response-queue/greeting-send/README.md)
and [reply policy](../RE-012-node115-gossip-listener-replies/README.md).

## Evidence

All addresses are linked ELF virtual addresses, half-open extents.
`measurements.json` binds four FDE extents/body hashes and two ELF relocation
addends; `raw-disassembly.txt` retains their full GNU disassemblies with bytes (trailing whitespace stripped).
FDE extents are not a whole-program function census.

- Decoder `0x2ce1590..0x2ce172e`: bool comparison at `0x2ce15df`;
  group 0/1 branches at `0x2ce1602/0x2ce1606`; ID-zero branch at
  `0x2ce1675`; success tag 18 at `0x2ce1726`.
- Both u32 reads call `0x2cd79c0..0x2cd7ab3`. Its short-input path uses
  relocation slot `0x64e7f70` to `0x5822490..0x58225b5`.
  Actual target instructions are interpreted, not replaced by parser callbacks.
  The second error-helper slot `0x64e7f78` is bound but its callee is
  not reached by these vectors.
- Encoder `0x2cd8270..0x2cd8368` appends the two supplied field bytes
  followed by zero; the measured path has capacity three and length zero.
  Growth/allocation branches are excluded.
- No helper stubs or normalization masks. Only defined semantic output fields
  are compared; inactive error payload/padding bytes are not interpreted.

The 55 decoder vectors cover all four valid compact greetings; values
0, 1, 2, 114, 115, 116, 250, 251, 255 and, for u32 fields, 65535,
65536 and 4294967295; noncanonical u16/u32 encodings of valid tags;
truncation lengths 0/1/2; budgets 0/1/4/5/8/9/1000; and four suffixes.
A three-byte valid greeting charges nine units. Error checks retain the
offending enum/name/value, consumed bytes and charged budget.

All 19 successful cases are fed through the target encoder and then decoded
again: canonical bytes are exactly `send_abci broadcast_group 00`.
The interpreter visits 247 distinct instruction addresses across four FDEs.
This count is the selected vector union, not complete branch coverage.
Three in-memory instruction corruptions change the result: bool threshold,
group comparison and ID branch condition. They bypass the image digest guard
only inside explicitly labeled controls and do not alter the artifact.

## Connection sequence boundary

The independently checked portion is the three-byte greeting payload:
`00 00 00`, `00 01 00`, `01 00 00`, or `01 01 00`.
The prior [frame packet](../RE-012-node115-peer-response-queue/greeting-frame/README.md)
places it after `00 00 00 03 00` (big-endian length plus raw marker),
and the prior [async reader](../RE-012-node115-async-greeting/README.md)
connects the frame reader through `0x2b79e30`, `0x2700010` to this
decoder. These enclosing paths are contextual evidence, not replayed here.

The reply is a distinct six-variant ABCI greeting, not an echo of the input.
Prior reply-policy evidence distinguishes capacity, state quota, no quorum,
silent close, live admission and delegated state admission. The existing
[rejection continuation](../RE-001-node115-rejection-greeting-continuation/README.md)
concerns connection-limit failure, not a demonstrated version mismatch.
Reply bytes, first request, connect scheduling and disconnect ordering are
outside this replay. No unsupported-version sequence can responsibly be
specified until a version-bearing field and its decision site are identified.

## Reproduce

From repository root on the assigned Linux checkout:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i11360-w25-greeting-discriminant-boundaries/replay.py
(cd research/work-items/RE-001-i11360-w25-greeting-discriminant-boundaries && sha256sum -c MANIFEST.sha256)
```

Default replay checks saved measurements without writing. Explicit `--record`
regenerates only measurements inside this packet. It authenticates the whole
target before constructing the interpreter and never executes the captured ELF.
Python standard library and existing MIT repository ELF/interpreter modules
are the only dependencies. Exact versions, source hashes, options, commands
and initial failed harness attempts are retained in `checks.json`.
Raw baseline output is in `validation.txt`; verbose logs are in ignored work/.
`make -j2 doctor verify` and `make -j2 reproduce` both passed.
The full suite and catalogue remain coordinator-owned.

## Implementation and limits

Independent MIT analysis code only; no Rust reconstruction, compiler comparison,
identity credit or gate change. No captured execution, sockets or chain effects.
The interpreter is a model, not hardware execution; helper bindings are limited
to the recorded slots and chosen paths. Packet fixtures are authored, not traffic.

The broader #11360 acceptance remains open. The concrete blocker for the
requested version-rejection claim is absence of an identified version field,
version comparator and binding from it to the peer rejection path. Next trace
the reply consumer and subsequent first-request schema for such a binding;
do not equate the capture release number with a wire-protocol version.
