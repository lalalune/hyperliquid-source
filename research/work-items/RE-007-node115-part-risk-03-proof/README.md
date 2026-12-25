# RE-007 #3916 · risk · numeric borrowLend map keys

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Boat's automatic
fast-forward failed on missing Git object 4a0ae78878776c0e0cba2945bd3fdebedb1eb787.
Compared origin/main 668936e31c520e6c4940a0b963c5bbdc6ecee29a directly.
The two crates and RE-002 census packet were unchanged and the registered
row still had 301 raw differences. The catalogue seed list is empty.

## Question and change

Which unsigned Content keys reach each field's existing duplicate guard?
The prior RE-007-node115-borrow-lend-content-assembly packet covered decoded
names and sequence arity. The separate borrow-lend-identifier study covers
operation variants. Here the indices select fields of the enclosing struct.

In src/node115-borrow-lend-content-assembly/lib.rs, MapKey::field preserves
width and assemble_content_map shares the original presence state with
assemble_map. The sole Cargo dependency node115-borrow-lend-codec provides
Operation, BorrowLendField and exact name lookup. Sequence logic is unchanged.
Two new public Stop variants distinguish rejected type from rejected index.
Downstream exhaustive matches may need to handle these variants.
tests/indices.rs checks successful mixed assembly, three duplicate aliases
including explicit None, error precedence and high bits. Existing lib.rs and
tests/adversarial_115.rs tests exercise names, missing fields and sequences.

## Observations

The Action call at 0x2b83cab targets 0x2021f80. The zPLR CIE encoding 0x1b
and FDE 0x10d008c yield [0x2021f80,0x2022c4b). All 671 decoded instructions
fit and direct jump targets and 15 switch destinations are instruction starts.
Recomparing RE-002-node115-deps-wave-content/bodies.bin with no masks gives
2974/3275 equal. All 301 differences fall within 328 relocation bytes.
No new placement or registration credit. The switch at 0x5dc070 already
has a separate RE-001-node115-rust-vendor-switch-rodata comparison.

On map tag 21 the key tag at 0x2022081 is decremented before the unsigned
bound of 14. Signed dwords relative to 0x5dc070 select these paths.

* Tag 1 loads a byte at key +1 into eax at 0x2022105. Tag 4 tests the
  qword from key +8 in rsi at 0x20221d1. Both compare against 0, 1 and 2.
  Other indices store the widened value at rsp+0x38, call through 0x64e0910
  and converge on 0x20222b6 with an error flag set before the field switch.
* Tags 2 and 3 select 0x2022532, calling 0x21df140 and setting the error flag.
* Successful comparisons reach 0x202227c, 0x20222bf and 0x2022336. The same
  stores serve the text comparisons at 0x2022184, 0x202229d and 0x2022330.
  After cleanup via 0x21d8eb0, the selector at rsp+9 routes to duplicate
  guards. Their error blocks independently reference operation, token and
  amount at 0x5e531e, 0x5e5327 and 0x5e532c. Fresh values reach calls to
  0x1ff4ec0, 0x2120f20 and 0x2009c20 respectively.

## Interpretation and limits

U8/U16/U32/U64 follow the Content numbering inferred in
RE-007-borrow-lend-identifier-115. The two error categories describe
different paths. Native messages, indirect helper identity, ownership,
unwind paths, byte-string keys, raw JSON reachability, value decoding and
financial behavior remain open. The static comparison uses decoded branch
constants, stores and duplicate literals with normal helper returns assumed.
No captured code ran. The 203-byte release MapKey::field excerpt in offline.log
includes its own five-cell switch and six ELF PC32 records with decimal
offsets/addends. Name lookup is inline with no external calls in this excerpt.
This independent Rust projection has no claimed native ABI or byte identity.

## Replay from repository root

```sh
p=research/work-items/RE-007-node115-part-risk-03-proof
python3 "$p/verify.py" > work/risk03-replay.log
cmp "$p/offline.log" work/risk03-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor and make verify passed on the base. verify.py uses Capstone
5.0.7 and pyelftools, runs cargo +1.95.0 test --offline --locked -j2 in
debug and release (9 tests each), and cargo +1.95.0 rustc --release --lib
with the same constraints and --emit=obj. Temporary outputs stay under work/.
rustc +1.95.0 -O links probe.rs to this release library. UnclosedValue
exposes which decoder would be entered. All 1031 observations match for
0..255 at each width plus seven larger boundaries. Redirecting the second
cell of a private table copy to the first arm changes exactly the 257 tag-2
outcomes. No source, target instruction or ELF was patched. No gates changed.
