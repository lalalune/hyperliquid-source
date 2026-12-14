# RE-008 · Which writers implement the signed bundles, votes and adu fields?

Consensus call chains into serde on Linux x86-64 node #115.
The artifact is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local RE-008
work through [the signature readers](../RE-008-node115-consensus-signature-limbs/README.md).

## Evidence

Change types: non-ui

Test results: [Offline transcript](validation.txt) for two independent builds,
[boundary cases](cases.rs), related registry tests and catalogue checks.
No captured software was run. No keys, public networking or chain actions.

Proof of change: [Rust comparison](bundle.rs), [unlinked object sections](bodies.bin)
and [per-reference report](records.json). Each new interval spans a complete
STT_FUNC and a complete #115 FDE. All eight are library specializations under
foundation, vendored-crates. Existing first-party intervals retain their owners.

Runtime logs: [validation.txt](validation.txt). Run
`python3 -B research/work-items/RE-008-node115-consensus-bundle-fields/replay_bundle.py`
from the checkout with the offline archives for impl-serde 0.4.0 and itoa
1.0.11. The [replay](replay_bundle.py) uses the earlier digest checks for
both archives and the locked number-fields build. It compiles a temporary
copy of the vendored serde_json 1.0.154 source with one inline attribute on
invalid_raw_value, preserving line numbers. The unchanged comparison left a
call to the constructor out of line. No imported file is edited. This is a
code generation choice and does not establish the original build settings.

| VA | Field or helper | Raw equal / bytes | RELAs |
| --- | --- | ---: | ---: |
| 0x5075db0 | signed_action_bundles | 1,147 / 1,215 | 21 |
| 0x5090810 | signed_actions | 612 / 654 | 13 |
| 0x506d150 | broadcaster | 387 / 418 | 9 |
| 0x5079ee0 | broadcaster_nonce | 448 / 486 | 11 |
| 0x4dfe400 | nonce decimal | 294 / 322 | 7 |
| 0x2ec7bd0 | votes | 1,571 / 1,642 | 21 |
| 0x2ede1b0 | vote address hex | 235 / 260 | 7 |
| 0x282d550 | adu | 161 / 193 | 8 |

4,855 of 5,190 raw bytes agree. All 4,802 bytes outside the 97 four-byte
PC32, PLT32 and GOTPCREL relocations agree. The replay checks the decoded
operand and packs S + A - P for each field with A = -4. All 5,190 bytes
agree at the observed layout. A changed instruction, a shifted Location
path and a changed displacement are tested separately. The latter remains
invisible to a masked comparison. Only the three direct calls increase the
frozen sample, from 272 to 275 of 300 FDEs and 104,026 of 121,063 bytes.
These totals exclude nested and previously registered bodies.

## Observations and limits

* 0x4d6d639 calls the pair writer. Its entries advance by 40 bytes. It
  passes 32 bytes to 0x4e1c250 and follows the next pointer to offset 16.
  Arc is one model for that offset. Ownership is unknown. The destination
  0x53caf10 selects signed_actions at +0, broadcaster at +32 and
  broadcaster_nonce at +24. The three keys start at 0x9251f0, 0x9251fe
  and 0x925209. The first writer takes 360-byte steps and delegates to
  0x5923350. The second passes 20 bytes to the hex helper. The last uses
  the 486-byte [compact writer](../RE-008-node115-consensus-number-fields/numbers.rs)
  and the 322-byte decimal helper with digit pairs at 0x91721d. The
  bundle crate's local nonce specialization is 492 bytes and is excluded.
* The typed bundle parent differs at four instruction bytes, two tests of
  the raw-value state. Its nine RELAs have the same kinds, offsets and
  addends as the registered 326-byte parent. Applying the resolved targets
  to the older source reproduces that body. This adds no new interval.
* In the parent at 0x2ed6430, the votes call at +0xa6 takes the base
  pointer. The first discriminant selects null or an ordered collection.
  The latter walks B-tree keys at +8 with width 20 and writes an array of
  fixed-width hex strings. Tests distinguish null from an empty set and
  exercise duplicate insertion, multiple tree levels and all byte values.
  The neighboring action and quorumReached calls at +0x7d and +0xd2 agree
  with their Wave 20 owners. The action jumps to 0x2ee2f60. This and the
  signed action are opaque. Tx only supplies an independent call boundary.
  The expireTime call at +0x4f remains outside this result.
* Both 0x275f05c and 0x275f48c call the pretty field writer. It loads
  the three bytes at 0x5f6b4a and delegates to 0x2762880. That float
  helper has the same 230-byte extent and four resolved operands but
  differs at offsets 11 through 22 in load ordering. The report preserves
  the full negative source. The tests exercise finite values, negative
  zero, infinity and NaN without crediting this helper.

The replay resolves the literal pools, 24-byte Locations and path RELATIVE
records including serde_json at 641:42 and 664:42, itoa at 224:1 and
alloc B-tree navigation at 534:47 and 161:36. The memcpy import and local
panic, unwrap, hex, syntax-error and float slots retain separate bindings.
Full data layout, the action payloads and whole-module linkage remain open.
