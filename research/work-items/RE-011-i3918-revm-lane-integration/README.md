# RE-011 #3918 · HyperEVM execution and read table

The target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which candidates add a complete comparison to this build, and
whether the reconstructed transaction driver and node readers work with those
same sources. Addresses below are ELF virtual addresses before load bias.

## Inputs and scope

The upstream reference is `3ec973d625a1aced38545d4d46000651ed099323`.
The transaction and router implementation at `6e14518a14f02bf117dd3d3fd3a2762ae4d9859e`
uses revm 41.0.0. The clean Cargo tests used the dependency closure at
`dd798a1a4baecfc0878c597ea5d699c7ff1020f1`. The reader tests used the
additional position, delegations and spot sources at
`12be891ec996f8beb24bf811b21c4c64b2d4ab6f`. [sources.sha256](sources.sha256)
identifies all EVM sources and tests, the six manifests and locks, and the
relevant node modules at that last revision. The only subsequent inputs to
this measurement are the [registry changes](registrations.sha256) and the
evidence in this packet. Use the commit adding this file for a single checkout
containing the reference, candidates, registrations and comparison results.

The reference lock is in [baseline/hl-node.Cargo.lock](baseline/hl-node.Cargo.lock).
The shlex packet's historic manifest used to pin the mutable node lock, blocking
`make verify` on the revm integration. The copy has the original SHA-256
`227678dc10e728e1b6de0ffbce6cb5d750189cc22bac5f11e1eb2d56d1104dd4`.
No earlier logs are attributed to the new graph. See the
[empty-cache failure and crate provenance](../RE-011-i3918-revm-offline-115/README.md).

## ELF observations

[verify.py](verify.py) reads the file as data. It checks the target digest,
decodes .eh_frame records and their .eh_frame_hdr index, then reads the
21 consecutive 32-byte records at `0x646e4e0` in .data.rel.ro. Each begins
with a 20-byte big-endian address followed by four zero bytes. At +24 there
is one symbol-free R_X86_64_RELATIVE in .rela.dyn. Its addend names the
callback. The on-disk keys are in the order used by READ_PRECOMPILE_SUFFIXES,
beginning with `0x0800`, `0x0813`, `0x0801`. The checker independently rejects
a changed key, relocation kind and shifted callback in each record.

The [78 rows](comparisons.tsv) cover the table and specific addresses in
#3918, across owners. The 277,224 target bytes are a selected work list.
52 bodies qualify, 12 have unequal extents and 14 have no registered body
beginning at that address. All 21 callbacks have a comparison. Ten qualify
(12,862 of 14,141 raw bytes, all 12,785 bytes outside the recorded fields).
The other eleven have different lengths. In particular the `0x0804` candidate
is 3,126 bytes against 3,125. No prefix, padding or mask is used for it.
All three stores qualify with 5,411 of 5,862 raw bytes. The fifteen CoreWriter
decoders are owned by l1-shared. Three of the six transaction entries are
library helpers. Neither group is reassigned to EVM.

The [19 accepted comparisons](used.tsv) exclude
[32 previously covered proposals](excluded.tsv). They include eight
first-party bodies (17,753 of 18,772 raw, 17,712 of 17,712 outside fields)
and eleven library bodies (11,540 of 12,108 raw, 11,512 of 11,512 outside
fields). The first-party EVM row grows from 608 bodies and 1,029,867 bytes
to 615 and 1,047,310. The pending guard at `0x4210fa0` retains its action-dispatch
identity. It replaces a 1,330-byte candidate with a qualified 1,329-byte
candidate. This and the two other replacements preserve prior_candidate.
The two new shards also record nine complete unequal extents with zero
aligned credit, including the environment at `0x433dc40`.

[relocations.py](relocations.py) joins three differently named original fields
to explicit source offsets and body digests. [relocations.json](relocations.json)
keeps every original displacement, type, addend and source-report reference.
The comparison uses the repository's checked ELF relocation rules with no
additional normalization. A duplicate relocation, a changed ordinary byte in
a qualifying body and an attempted equal-length comparison on unequal extents
are negative controls. This tests matching outside recorded fields. Callee
identity, vtable data, unwind encodings, final linking and the rest of the
image remain separate obligations.

## Behavioral observations

* [Transaction replay](../RE-011-i3918-revm-replay/README.md) and the
  [block driver](../RE-011-i3918-block-driver-115/README.md) establish the
  adapter, gas, receipt and deferred-effect paths. The current driver keeps
  decoded envelope type and chain information. Inconsistent fields are
  rejected. A missing nested read provider aborts before effects are delivered.
* [Positions](../RE-011-i3918-node-position-reads-115/README.md),
  [delegations](../RE-011-i3918-delegations-node-115/README.md) and
  [spot reads](../RE-011-i3918-engine-spot-reads-115/README.md) distinguish
  representable results, native input errors and missing ledger state.
  The node test checks the 224-byte supply tuple at 9,448 and 9,447 gas.
* The [CoreWriter comparison](../RE-011-i3918-parser-join-115/README.md)
  retains the original 17 disagreements in 1,350 cases. The corrected offsets
  and zero-subaccount handling removed all 17 on those cases.
* The [Hive audit](../RE-011-i3918-hive-state-audit/README.md) preserves
  two failed post-state commitments despite matching receipt and gas results.
  Its inputs and revision are independent of the node reader runs.

## Offline verification

On Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e), LLVM 22.1.2, from
the root with authenticated artifacts, submodules and LFS inputs available,
run the following commands. The script uses a new Cargo home and build target.

```sh
make doctor verify reproduce
make catalogue catalogue-check
sh research/work-items/RE-011-i3918-revm-lane-integration/check.sh
```

[Static results](logs/verify.log), [input verification](logs/manifest-check.log),
[reproduction](logs/reproduce.log), [catalogue](logs/catalogue.log) and
[its check](logs/catalogue-check.log) are separate from the Cargo logs.
The verification count is from the registration run before this packet was
sealed. [The empty-cache build](logs/empty-cache.log) passed
[291 EVM tests](logs/evm.log), [179 RPC tests](logs/evm-rpc.log) and
[41 node integration tests](logs/hl-node.log) with zero failures and ignores,
and collected 144 package paths. Then the updated reader inputs passed
[13 tests using local dependencies](logs/readers-offline.log) and
[13 with the earlier registry-based lock](logs/readers-registry.log).
An [intermediate cached run](logs/readers-stale.log) incorrectly reused the
previous executable after an archive preserved older timestamps. Its nine
tests cannot validate spot behavior. Both subsequent builds recompiled
hl-node and ran the four added tests. Test logs retain execution lines and
outcomes, omit repetitive compiler diagnostics and replace the scratch
directory with `<build>`.

These observations cover selected tests only. The broader repository run
is separate. No captured executable was run. No transaction was sent.
The next comparison priorities are the 11 unequal callbacks, the parser,
the six block builders and both execution loops. No independent review,
historical HyperEVM post-state replay or full identity gate is claimed.
