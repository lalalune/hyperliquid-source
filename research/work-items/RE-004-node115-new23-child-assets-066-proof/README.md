# RE-004 #3908 · Assets · token_to_genesis caller on #115

Linux x86-64 ELF virtual addresses, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source and evidence base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.

## Question and result

Which value writer does the outer token map use, and when does it use the
owned Vec specialization in src/node115-assets-token-genesis-ser/l?
Two previously unresolved PLT32 fields in foundation row node115-l1seq-412eff0
bind a single map to two assets writers. The candidate for coordinator review
is **two operand bindings**, zero new FDEs. The registered comparison stays
unchanged. Only this README, verify.py, offline.log and MANIFEST.sha256 change.

## Observations

* In unregistered FDE 0x3c13960 the named branch at 0x3c140cb loads
  0x454320 with length 16 (token_to_genesis, excluding adjacent bytes).
  0x3c140eb addresses +0x570 from r15, loaded through the second argument
  at 0x3c139da. The next named field token_to_max_supply uses +0x590.
  Both iterator construction branches join at 0x3c14148 and pass rsp+8
  to 0x412eff0 at 0x3c14188. These offsets are relative to that loaded
  base. They are not standalone SpotClearinghouse offsets.
* The split helper 0x4561e80 scales three indices by 3 then 32.
  Tag 2 selects the two-slice path. The loop advances 96 bytes and
  takes r12 from row+8. The other path takes r12 from the second
  return register of 0x37c9e40. Both value sites pass r12 in rsi
  and the serializer in rdx. The owned child uses offsets 0, 32, 64
  within the value, hence ring row offsets 8, 40, 72.
* At 0x412f04f the high 32 bits of the count decide the branch at
  0x412f08e. Zero takes the array-length call and on success stores
  the high-bit sentinel in the buffer capacity slot. Nonzero takes
  the 128-byte allocation path. At 0x412f217 the sentinel selects
  the original writer, otherwise the tuple receives the local buffer
  at rsp+0x90. This is a first-row observation conditional on a
  nonempty iterator and successful preceding operations.

## Inferences and independent placement

The key, size and iterator paths support a token map of genesis values.
The two names SpotGenesis and TokenGenesis are reconstruction labels.
The borrowed writer loads user_balances, existing_token_balances and
blacklist_users in the child's field order. The direct path uses this
writer. The buffered path uses the owned child, even though the outer
serializer is borrowed. No large live map or runtime reachability is assumed.

Before comparing either value operand, select by registered assets family,
extent and a separate helper edge. Among 760-byte SpotGenesis candidates
only 0x3bfdf80 calls the outer key writer 0x41c6110 three times.
Among 1083-byte tokgen::TokenGenesis candidates only 0x3bfdb40 calls
the loop's buffer reserve helper 0x43bd910 seven times. The alternatives
0x2758bb0 and 0x2759150 fail the operand comparisons. This selection
is unique within the tested catalogue families, not a whole-node type proof.

The [sequence packet](../RE-002-i3929-l1map-rmp-sequences/) supplies
model 60 and the prior placement. Its VVt1 symbols identify value slots
only. Its aggregate one wrong, one ambiguous and three unpredicted fields
remain historical results. The [child](../RE-004-i3908-assets-token-genesis-ser/)
and [peer](../RE-004-i3908-assets-rmp-serializers-wave3/) have separate
source evidence. The child exercises serde 1.0.229 with rmp-serde 1.3.0
and rmp 0.8.14 through ser_owned. The serde_json 1.0.154 probes do not
establish this edge. No new compilation or target execution.

| Caller field | Key call destination | Predicted value destination | S + A - P, A = -4 |
|---|---|---|---|
| +0x383 | 0x41ce7d0 | 0x3bfdf80 | 09ecacff |
| +0x50c | 0x41cfc10 | 0x3bfdb40 | 40e6acff |

Both fields were 00000000. Raw compiler equality is 2019/2120 and
prior placed equality 2102/2120. Comparing predictions separately
accounts for 8 more bytes, leaving 10 differences in three fields
(+532, +708, +1061 decimal). No patching or new masks. Child replay
excludes only its eleven recorded four-byte ELF fields for the
1039/1039 comparison. Its raw result stays 1049/1083.

## Evidence and replay

Run from repository root with Python 3.12.3, Capstone 5.0.7 x86-64
detail mode, pyelftools 0.32 and the existing #115 FDE index.
The child record uses rustc 1.95.0 (59807616e), ThinLTO.

```sh
p=research/work-items/RE-004-node115-new23-child-assets-066-proof
python3 "$p/verify.py" >work/066-replay.log
cmp "$p/offline.log" work/066-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

The verifier checks actual .eh_frame PC-relative extents, direct CFG
paths with returning calls, body hashes and both predictions. In-memory
corruptions flip the last field-name byte and the child's blacklist
offset. Both must fail independently of ELF digest checks.
`make doctor` passed. `make verify` failed in verify_packets on
`../../../src/exchange/src/perp_trade_limits.rs` on the tested base.
Earlier auto-synced bases also reported frame-stream and evm-rpc packet
digest mismatches. No unrelated files were repaired.

CFG reachability alone does not establish all path conditions. No
complete outer reconstruction, helper equivalence, unwind behavior,
production crate identity or gate change is claimed. Next isolate
the key serializer pair and iterator placement independently.

## Rechecking the compact catalogue

The compact coverage file omits `raw_difference_offsets`. The original
vector is from `research/catalogue/byte-coverage.json` at the tested base
above, Git blob `4c7bcc7e5942dd567cef0df50bffb7dcf3c51af8`.
The verifier checks the current raw equality count and also checks the
catalogue vector whenever the field is present.

The verifier compares the original 2120 bytes of `placed.bin` at offset
53368 in `RE-002-i3929-l1map-rmp-sequences` against the pinned ELF. It
checks the section SHA-256 and all 18 original unequal offsets before
testing the two value predictions. The earlier 101 raw differences and
the ten remaining placed differences stay separate.

The replay on macOS arm64 with Python 3.12.14, Capstone 5.0.7 and
pyelftools 0.33 reproduced `offline.log` byte for byte. The original
verifier failed on the same catalogue with `KeyError: 'raw_difference_offsets'`.
