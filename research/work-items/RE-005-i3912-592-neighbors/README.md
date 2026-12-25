# RE-005 #3912 · Which component owns the four 0x592 neighbors?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `0d6d79b979106d7816ce712872cc40f390eaa5cd`. Static ELF
analysis and offline Rust tests only. All addresses are linked virtual
addresses before load bias. Ends are exclusive.

**ABCI owns both new prechecks on the observed paths.** The two adjacent
response encoders also have ABCI callers. This resolves four leads in the
[bracketed action-wire inventory](../RE-010-node115-action-wire-mapped-inventory/inventory.tsv).
The proposed two windows add no action-wire bytes or completion gate.

| Worker call | Complete precheck | FDE record | LSDA | Raw equal | Equal outside RELAs |
| --- | --- | --- | --- | --- | --- |
| 0x5b361e0 | 0x5921480..0x5921e12 | 0x138af08 | 0x3d85f0 | 2,355 / 2,450 | 2,346 / 2,346 |
| 0x5b3c490 | 0x5921e20..0x59227b2 | 0x138afbc | 0x3d8618 | 2,355 / 2,450 | 2,346 / 2,346 |

## Caller and layout evidence

[check.py](check.py) searches the complete .text for E8 and E9 encodings
to all four starts and decodes each hit from its enclosing worker or
serializer FDE. This search cannot exclude indirect uses. Each of the two
2,552-byte [nested workers](../RE-009-abci-nested-job/README.md) compares
the prior tag with 418 at +0x23e. Inequality jumps to +0x300. Equality
dereferences the state holder twice, passes the envelope in RSI and the
address pointer in RCX, then calls at +0x260. The returned 16-bit tag at
rsp+0x1e0 and the following bytes feed the output row. This extends the
[prepare model](../../../src/node115-abci/src/actions/prepare.rs) and the
[item preparation analysis](../RE-017-abci-item-prep-115/README.md).

The two remaining starts have different callers. 0x548372c in the
[nested writer](../RE-001-node115-abci-nested-response/README.md) calls
0x59229a0..0x5922bc3, which calls 0x4d8fcd0 at 0x5922b55. 0x54832f6 and
0x5483369 in the [buffered writer](../RE-001-node115-abci-buffered-response/README.md)
call 0x5922bd0..0x59230c3, which calls 0x4d8ead0 at 0x5922df9.
These status/response serializers are already covered upstream. They are
recorded only in `excluded`. See the independently decoded
[response arms](../RE-017-abci-res-variants-115/README.md).

The two new bodies share 465 instructions and 53 local jumps each. Their
unplaced text differs only at 14 state operands. Every displacement increases
by 0xb70 in the first row. The names follow the previously compared
[group routers](../RE-010-node115-nested-group-selection/README.md).
Five calls select four different direct helpers. Their operands refer to
distinct object symbols even though the RELA field bytes are zero.

| Observed role | Timed (0x5921e20) | Recording (0x5921480) |
| --- | --- | --- |
| Chain byte | +0xb9a | +0x170a |
| Agents | +0x3b80 | +0x46f0 |
| Owner lookup | +0x3c58 | +0x47c8 |
| Sub-account index | +0x3ca0 | +0x4810 |
| Tracker | +0x4018 | +0x4b88 |
| Tag 0xba / other entry | 0x4d90ee0 / 0x4d907c0 | 0x4d915c0 / 0x4d909b0 |
| Group calls at +0x403 and +0x5e5 | 0x4d90ba0 | 0x4d90d40 |
| Resolve at +0x5b5 | 0x55e8d30 | 0x55e9020 |

## Rust reconstruction and observed guards

[outer.rs](outer.rs) models only the checks between helper calls. Its
extern Rust callbacks are opaque. Six new tests supply synthetic results
and exercise both layouts. The compiler comparison uses a separate build
without the test callbacks. [action.rs](action.rs) adapts the MIT ordering
from [the low group router](../RE-010-node115-dispatch-low-group-router/main.rs).
The sparse vote payload, interior mutability, 112-byte error, agent and
owner blocks and 48-byte sub-account rows are layout hypotheses. They are
unsuitable for interpreting live objects.

* Envelope +0x10 selects tag 0xba. On this branch the helper also receives
  +0x18, the optional named address at +0x150, +0x148 and the first two
  words. Both entry calls propagate errors. Only the other branch checks
  the tracker as a sorted deque or B-tree, then the original address in
  the agent map. A tracked account with no such entry gives 0x124.
  The common [account scan](../RE-009-abci-account-scan/README.md) can
  then give 0x81. When the chain byte differs from 3, the first group
  result is discarded, including its error path, before classification.
* With no named address the prepared result repeats the account. Otherwise
  class 2 gives 0x15. The checker decodes all 92 signed offsets at 0x79ab60
  via 0x36c2fa0 and compares the classification lists with
  [vault_address.rs](../../../src/hl-node/src/vault_address.rs).
  On chains 2 and 3 the address literals at 0x93801d and 0x938031 are
  restricted by mask 0x100000002080 to indices 7, 13 and 44.
* A resolved vault must have a present group set with no entries left
  after removing zero. An absent set or a remaining entry gives 0x15.
  A group error propagates. A leader mismatch gives 0x80.
  The success branch writes 1 at +2. Otherwise the empty index, singleton
  comparison or general lookup can give 7. A missing or different owner
  gives 0xeb and a nontrading class gives 0xea. Successful rows keep
  the effective account, owner and original address at +3, +23 and +43
  with tag 418. The two other success paths write zero at +2.
  See the [earlier signer guards](../RE-010-i11358-signer-guards/README.md)
  and [named-account analysis](../RE-010-i11358-vault-address/README.md).

## Comparison and limits

[pair.bin](pair.bin) and [swapped.bin](swapped.bin) are complete original
x86-64 ET_REL outputs of rustc 1.95.0, LLVM 22.1.2. Two fresh builds
reproduced each file byte for byte. The proposal uses only the former,
with symbol offsets 5,792 and 8,304. Per body only 17 PLT32, six GOTPCREL
and three PC32 four-byte SHT_RELA fields with addend −4 are excluded.
[comparison.json](comparison.json) retains every offset, symbol, mismatch,
destination, caller, branch and frame. Resolving S + A − P separately
against the observed addresses gives the target bytes. This diagnostic
uses the known destinations and provides no independent linker prediction.

The checker binds both chain addresses and the zero group key to actual
object data. It verifies RELATIVE slots for classification, sub-account
owner and cleanup panic, the GLOB_DAT memcmp slot and the PLT jump to
the JUMP_SLOT for _Unwind_Resume. The shared CIE at 0x103d604 names the
registered personality at 0x5cad7b0. The shared parser resolves the
personality and LSDA pointers before comparing the remaining CIE, CFA and
LSDA bytes, type references and all five call-site ranges. The group
removal landing at +0x974 drops the set. The cleanup landing at +0x98c
handles panic during cleanup.

Each fixed byte flip fails, and each of 104 relocation byte flips per
body fails the separate binding diagnostic. Removing a field, shifting a
destination, truncating a body and changing unwind bytes also fail.
Swapping the singleton equality operands keeps both lengths and field lists
but changes 11 fixed bytes at +0x86a..+0x875 per body. That rejected
build and its raw differences remain in the packet.

No application helper or dependent library receives credit. Callback
wrappers are six-byte boundaries. The compiled set drop, error drop and
remove wrapper are 155, 240 and 8 bytes against 730, 815 and 273 bytes.
The transitive calls, original source types, full action payloads, runtime
scheduling and end-to-end block results remain open. A next step is a
separate full-FDE comparison of the two outer tag-0xba helper interfaces.

## Reproduce

From the repository root on Linux x86-64 with the pinned node artifact,
Python 3.12, Capstone 5.0.7 and rustc 1.95.0 installed locally, choose
fresh work directories. [offline.log](offline.log) records the commands
and results. Only the synthetic test binary runs.

```sh
p=research/work-items/RE-005-i3912-592-neighbors
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/precheck592-a
bash "$p/build.sh" work/precheck592-b
python3 -B "$p/check.py" --build work/precheck592-a work/precheck592-b --candidate work/candidate-helper.json
python3 -B "$p/check.py"
python3 -B -m unittest -v tests.test_action_wire_592_neighbors_115
```

The initial capture used `--write` with both builds. The optional candidate
path writes an unregistered ABCI proposal and checks it in an isolated
registry. Replay alone needs neither Rust nor a registry edit.
