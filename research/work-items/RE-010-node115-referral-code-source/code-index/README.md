# RE-010 #3924 · RegisterReferrer rejection order across physical indexes

Component action-dispatch, Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a34c6b31e16fa5fe6396423c98206008c53a3963. Previously only the
address position and reward volume could be read physically. Independent
MIT Rust index::registration_reply now predicts the wrapper result from
the reward value and two sorted deque headers without decoded maps.

## Observations

offline.log retains readelf FDEs and Capstone bytes for the whole search
[0x4556ea0,0x4557162) and selected caller ranges (ELF VA, subtract
4096 for .text file offset). String keys use pointer +8 and length +16
in 48-byte rows. Wrapped reads partition at physical slot zero. Calls
through 0x64dfb50 resolve to memcmp over the shorter length. Equal
prefixes use the length difference. At 0x455714d RAX indicates vacancy
and RDX holds a logical slot. The call at 0x3cc9e6f feeds 0x3cc9f41.
Vacancy stores 1<<63 at 0x3cc9f63 for the non-converting path. A hit
increments the sentinel at 0x3cca059 before storing it.

Registration at 0x3c1961a rejects totals below one million (0xa9).
After the length gate it checks state+0xf8 first. An occupied entry
returns 0xa8 without reaching state+0x118. There the sentinel plus
one takes 0xa7 regardless of the owner bytes. Wrapper tags and the
overlength shortcut use the existing parent projection.

## Reproduce

From repo root on Linux x86-64, Python 3.12, versions in offline.log.
The pinned address replay supplies split search and calls the volume
harness for parent checks and rustc --edition=2021 -O. Existing lockfile.

```sh
d=research/work-items/RE-010-node115-referral-code-source
for k in code-index address-index volume-tree volume-deque; do python3 "$d/$k/replay.py" | diff - "$d/$k/offline.log"; done
cargo test --locked --offline --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c "$d/code-index/MANIFEST.sha256"
```

## Results and limitations

2,340/2,340 positions across all 13 heads and 12 lengths including
empty strings, embedded zeros, prefixes and multibyte keys. 9,360/9,360
tag/error pairs match the split-slice model using decoded immediates.
4,680 insufficient, 2,340 already registered, 858 taken and 1,482 admitted.
36 instruction perturbations rejected. Eleven tests passed (tests.log
strips checkout prefix), including a missing second header after an
address hit and corrupt key lengths. All three prior logs reproduced.

Valid sorted unique keys and a supplied same-user reward lookup assumed.
Capacity checks and snapshot errors are local. Read-only prediction
excludes allocations, index writes, representation conversions and tree
indexes. No captured execution, compiled identity comparison, masks,
window or gate requested. Next resolve the tree branch at 0x3ccba15.
