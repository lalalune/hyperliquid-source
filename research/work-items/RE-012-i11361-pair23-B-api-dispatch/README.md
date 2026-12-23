# RE-012 / #11361 — Which request branches can reach the #115 refusal response?

This packet covers the hl-node HTTP integration of `info-api` and `evm-rpc`.
The sole reference binary is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source comparison is fixed at `979e2fa219541d989738686f494d3d5c00d0d557`,
before the paired change. All instruction and data addresses are unrebased ELF
virtual addresses. Code ranges have exclusive ends.

## Evidence

[info.tsv](info.tsv) joins all 55 request names to their entry, poll, response
wrapper, failure decision, timed closure, candidate reader and the source
branch in [http_server.rs](../../../src/hl-node/src/http_server.rs). Of these,
29 had a success path at the reference commit and 26 fell through to the
diagnostic at line 819. Some of the 29 can answer only on narrowly specified
local state. The table records those conditions. The earlier
[55-request inventory](../RE-001-i11361-w20-info-request-evidence/) counted 11
at another revision. Its reader attribution is a candidate based on proximity
to a +0xb00 load. This replay verifies each listed reader body hash and every
listed closure extent. Unresolved reads are marked with a dash.

**The initial dispatch matters.** Starting at the 55 request entries from
0x600060 and again at their 53 resume entries from 0x5fff80 separates the
following cases in the service poll 0x29738e0..0x2977559.

- Fourteen arms can produce service error 57 on the ready path. Twelve branch
  on a 16-bit tag unequal to 0x1a2. The exceptions are clearinghouseState
  (low bit set at 0x2974e30) and marginTable (low bit set or unequal tag at
  0x29747b5..0x29747c2). Pending is separate. For example, clearinghouseState
  first compares with 2, while marginTable first compares 16 bytes with
  the pair (2, 0) at 0x452990. The failure-branch column gives each decision VA.
- An additional arm, fileSnapshot, can produce the same error **only before
  awaiting**. The peer checks at 0x29739b7 and 0x29739d8 precede the length
  check. For an admitted peer, a path length of 101 bytes or more falls
  through 0x29739f7, sets error 0x158 at 0x2973a5e, and jumps to 0x29754ea.
  The resumed poll cannot recover this path. The check precedes the nested
  snapshot operation. Compare the [peer and null response evidence](../RE-001-i11361-w24-filesnapshot-null-response/).
- All 15 paths set r13d to 57 at 0x29754f8 and reach the output store at
  0x2975c0c. The other 40 arms have no such constant-tag path in this
  traversal. This does not rule out other errors. There are 54 immediate
  success tags. userFees forwards its first word at 0x29742e0. Its index 21
  depends on the trial tag being 0 or 1, as in the
  [interpreted fee payloads](../RE-012-i11361-user-fees-reply/).

The HTTP handler loads vtable 0x6441e80 and calls slot +24, relocated to
0x29738e0. At 0x2e40225 tag 58 is Pending. At 0x2e403ee, tag 57 bypasses
the normal serializer via 0x2e40406. The error flag selects reply tag 4 at
0x2e4072b. At 0x2e40827..0x2e40835 this selects 500. The converter at
0x2b92590 calls 0x2e4a270 for tag 4 and stores the supplied status. Its input
is the four bytes `null` at 0x459f48. These anchors agree with the
[interpreted HTTP response](../RE-015-i3921-dex-refusal-115/observations.txt).
They distinguish a native service refusal from the local fallback for
missing data. Connectivity alone cannot establish which input triggers a
particular reader's failure.

## Comparison and test cases

The companion change uses these paths in seven handlers. The new
[refusal tests](../../../src/hl-node/src/http_server/refusal_tests.rs) exercise
the body parser and dispatcher in process. They cover local state and constructed
requests only. The Rust test and build results belong to the integrated run.

- DEX length is measured in bytes. The tests use 50 two-byte characters plus
  one byte with no market loaded. See [DEX readers](../RE-015-i3921-dex-refusal-115/)
  and [marginTable outer poll and map lookup](../RE-015-i3921-margin-table-refusal-115/).
  A registry containing only Main cannot resolve a nonempty name via 0x446af70.
  The missing-name tag is 0x156. An absent custom table is 0x16a. The tests
  distinguish a built-in 49 from absent 50, 52 and u32::MAX, and successful
  null for an unknown subAccounts owner from a refused DEX.
- openOrders checks 101 at 0x297aeac and writes 0x158 at 0x297aec9.
  frontendOpenOrders does this on both timing paths at 0x2a3dafb and
  0x2a3dc01, storing 0x158 at 0x2a3db21 and 0x2a3dc2a. The checks precede
  the shared collector 0x2b7c4b0. Its 100 at 0x2b7c4f3 instead caps the
  frontend order count for selected users. The collector checks length 8
  and the literal `ALL_DEXS` at 0x2b7c4fc..0x2b7c50f. Other names use
  0x64e6a68 → 0x446af70. The collector propagates the tag on lookup failure
  (0x2b7c5b3). Service branches 0x2974ce0 and 0x297519d reach the same
  error tag. See [collector xrefs](../RE-012-info-open-orders-115/).
- Both snapshot variants are tested with an overlong path on loopback
  IPv4 and IPv6 and with a skipped peer. The latter returns 200 with null.

## EVM method cross-check

[evm.tsv](evm.tsv) joins each of 29 literal pointer/length pairs and registration
calls in 0x2a05f60, 0x2e375a0 and 0x17512c0 to the corresponding local branch.
The registration stores a descriptor and tag on the stack. After lookup,
0x2e39044 (tag 0) or 0x2e3913b (tag 1) calls descriptor slot +40. Under
ordinary relocation and successful registration there are 13 tag-zero
callbacks and 16 tag-one callbacks. For each tag-one callback a table load
resolves its future poll via slot +24. A second table load near the indirect
poll call identifies the inner poll, including block-by-number 0x2a24880
and block receipts 0x2a238e0. This extends the [two permit routes](../RE-011-evm-permit-routing-115/).
For eight tag-zero callbacks the last address column identifies a unique
direct callee in 0x2a10000..0x2a30000. This range filter yields candidates,
with no result for the other five. It cannot resolve all handler ownership.

The baseline block-by-number fallback to a local digest conflicts with the
[missing-height path](../RE-011-i3922-block-number-missing/). Registration
and source branches alone establish neither payload parity nor synchronized
account, block, storage or log behavior. No transaction was forwarded.

## Replay and limits

From the repository root with the authenticated artifact, the reference Git
object, and `work/index/node-115-fde.tsv` from `make fde-index`, use Python
3.12.14 and Capstone 5.0.7 (here Darwin 25.6.0 arm64).

```sh
p=research/work-items/RE-012-i11361-pair23-B-api-dispatch
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check src/hl-node/src/http_server/refusal_tests.rs
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib http_server::refusal_tests
```

The first three checks are static or formatting checks. The last command
requires the companion server change and is listed for integrated validation.
The static replay reads the ELF as data and uses Capstone x86-64 detail mode.
It checks 280 FDE starting addresses and ranges against .eh_frame itself,
records raw instruction bytes, applies no normalization and verifies inputs
and outputs in [records.json](records.json) and [offline.log](offline.log).
Four in-memory controls bypass the snapshot check, change error 57 to 12,
swap the eth_call callback for eth_estimateGas and replace the block-by-number
inner poll with block receipts. Each changes the derived result.
`--write` regenerates the TSV and JSON outputs.

The traversal follows both conditional successors and assumes returning
calls preserve r13 under SysV. Feasibility, all helper behavior, indirect
dispatch beyond the selected vtables, allocator paths, compiled identity
and whole-ELF equivalence remain open. No captured code, network, or chain
action ran. No gate is requested. The next comparison needs a recorded
synchronized state with a registered named DEX and a known EVM block
header, before and after restart on the revision used for the operations tests.
