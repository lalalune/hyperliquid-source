# RE-005 #3912 · Nested bridge vote entry at 0x466d360

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One vendored serializer dependency. How does the tagged bridge deposit
vote embed a VoteEthDepositAction in pretty JSON? Static ELF evidence only.

## Call chain and payload

At 0x36af0cf the .text FDE starting at 0x36aef70 calls 0x421d0c0.
The preceding block advances the payload pointer by eight and constructs
Action, L1ValidatorVoteBridgeDeposit, type and l1ValidatorVoteBridgeDeposit
slices. The 502-byte callee passes L1ValidatorVoteBridgeDepositAction
and field count one to 0x471ba50. At 0x421d137 it passes the six-byte
key action and original payload pointer to 0x466d360.

The measured FDE is [0x466d360, 0x466d7ac). Decimal offsets below
start at that entry. The call at +20 uses the incoming key. After
the separator and nested object open, three keys reach 0x4713ba0.

| Key | Key call | Payload and value |
| --- | ---: | --- |
| user | +165 | +185 forms the address at byte 72. +253 and +258 pass lengths 42 and 20 to 0x3ee7590 at +266. |
| usd | +303 | +285 reads the first word. +377 calls 0x46ef580. +422 copies through memcpy. |
| ethId | +454 | +474 advances the payload by eight for 0x44d3100 at +525. |

This is consistent with the amount, event ID and address layout from the
[standalone vote](../RE-005-i3912-pretty-vote-deposit/README.md).
[driver.rs](driver.rs) adapts its Rust model and roots the borrowed
map method with a variable string key. The sequence of nested fields
is inlined. The caller and that standalone vote receive no new credit.

## Build and checks

[build.sh](build.sh) uses the existing locked RE-010 harness, rustc
1.95.0, ThinLTO, two codegen units, checked overflow and inline hint
threshold 225. [profile.py](profile.py) adjusts the temporary serde_json
1.0.154 [borrowed writer profile](../RE-005-i3912-pretty-force-epoch/profile.py).
It outlines the outer map entry, expands inner field key and value calls,
passes the inner writer at object open, writes delimiters directly and
separates decimal conversion. The serialize_value hint is ordinary inline.
No edits to repository vendor sources or claim about original build flags.

Two clean builds agree on the whole [unlinked section](bodies.bin)
and [records](census.json). Of 1,100 bytes, 993 match raw and 988/988
match outside the 28 actual PC32, PLT32 and GOTPCREL four-byte object
operands with addend −4. The linked body also agrees outside those
operands. Replay tests a bit flip in each byte, checks masked changes
redirect an operand and rejects truncation. Forcing serialize_value
inline yields the same size but reverses the order of the delegate load
and payload projection twice. Bytes +180 through +188 and +469 through
+476 change.

CIE bytes, range and unwind instructions agree. The compiled FDE has
four additional trailing DW_CFA_nop bytes and length 0x50 versus 0x4c.
Both records are retained. Initial PC and CIE distance are placement
dependent. Neither FDE has LSDA.

## Limits

Key, reserve and three panic functions agree outside their own relocation
operands. The decimal converter differs at +277 and +278. Compiled address
and event helpers have 43 and 924 bytes versus 260 and 498 in the node.
The two copy calls resolve to memcpy GLOB_DAT, at 0x64df508 in the node.
Diagnostic path and line numbers differ. No vtable dispatch was observed.
Nested implementation identity, external resolution, final placement,
error semantics and whole-ELF equivalence remain open. No gate change.

## Reproduction

From the repository root with fresh output directories and cached
locked crates. Tool versions and comparison output are in
[offline.log](offline.log). Neither ELF is executed.

```sh
d=research/work-items/RE-005-i3912-pretty-bridge-entry
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/lane29/ea
bash "$d/build.sh" work/lane29/eb
python3 -B "$d/census.py" --builds work/lane29/ea work/lane29/eb
python3 -B "$d/census.py"
```

For regeneration use the two-build command with `--write` and refresh
the manifest. Registration on an unregistered base uses
`python3 -B "$d/register.py"` and `make catalogue`.
