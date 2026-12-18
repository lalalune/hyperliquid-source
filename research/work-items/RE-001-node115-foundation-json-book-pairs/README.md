# RE-001 #3906 · JSON readers for books, proposals, votes and two vector forms

Foundation / vendored serde_json, static Linux x86-64 hl-node #115.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1ea4c907f5 and the [book map values](../RE-001-node115-foundation-json-book-values).
Can the same cleanup context account for the short sequence readers and
the previously opaque success types in the niche cleanups?

## Evidence

All addresses are ELF VAs. Full .eh_frame extents and corresponding
post-ThinLTO STT_FUNCs, in order of [census.json](census.json).

| Caller / call | Seed range | Value type model | Payload / Result drop | Raw bytes | Outside relocations |
|---|---|---|---|---:|---:|
| 0x37ad5a0 / 0x37ad681 | [0x3f5da90,0x3f5dfc4) | spot book | 0x3f1d1d0 / 0x3f2c070 | 1216/1332 | 1212/1212 |
| 0x376a720 / 0x376a7c5 | [0x3f66eb0,0x3f673d8) | Proposal | 0x3f3df20 / 0x3f283a0 | 1202/1320 | 1196/1196 |
| 0x379c0a0 / 0x379c181 | [0x3f75850,0x3f75d84) | perpetual book | 0x3f1d100 / 0x3f2bff0 | 1216/1332 | 1212/1212 |
| 0x376f630 / 0x376f6b7 | [0x3f76870,0x3f76c5f) | UniqueKeyState | 0x3f30760 / 0x3f366a0 | 877/1007 | 871/871 |
| 0x3743b70 / 0x3743cba | [0x3fbe210,0x3fbe4d7) | delayed-action vector | 0x3d8e910 / 0x3f25630 | 604/711 | 603/603 |
| 0x375d140 / 0x375d2bf | [0x3fc6850,0x3fc6b17) | timestamped transaction vector | 0x3d85960 / 0x3f2c9e0 | 604/711 | 603/603 |

Each tuple seed tests element availability through 0x3f4cb30, reads the pair
and calls 0x3ef3560. Short input paths pass an Expected vtable to
0x45a8f80. All four vtables have size zero, alignment one and a single
relocation at +24 to 0x38db600, whose formatter uses "a tuple of size 2"
at 0x7a0390. The unit-keyed visitor reaches 0x3fd2750 and 0x405be20,
with four memcpy sites. The other three tuple seeds call 0x3fd1e90 for the hex key.

The book seeds share the wire and conversion symbols with next_value_seed
in the same build. Their callers use 0x3cc39c0 and 0x3cb2d50 to collect
the rows, as in the corresponding map forms. Both book STT_FUNCs have
one body hash. Eight bindings differ, including the wire reader, conversion,
three Expected references, payload drop and two Result drops. The proposal
uses the 7955-byte reader at 0x4009ad0, which qualifies in this build
(7342 raw) and is already registered.

## Inference and controls

The [reader niche](../RE-001-i3906-reader-niche-drop) and
[vote tag](../RE-001-i3906-vote-reader-tags) models previously represented
success by an opaque hook. For these four pairs each actual Result drop qualifies and
references the same local payload destructor as its parent. All four
payload destructors qualify too. The book payloads have distinct unwind
targets 0x3f28d50 and 0x3f28ce0. The proposal drops its tree through
0x3908d80. The vote payload calls 0x3f3ee20 first. Each Result drop and
its parent also share the I/O cleanup at 0x3f38b20. These are supporting
comparisons only. They give no additional window credit.

The probes reuse the MIT [book](../RE-001-node115-foundation-book-user-rows),
[proposal](../RE-001-node115-foundation-json-signer-proposal) and
[vote](../RE-001-node115-foundation-json-unique-key-state) models.
Following [the optional fee reader](../RE-004-fees-optional-state),
an additional derived reader retains an optional skipped I/O error.
It supplies compilation context only. Removing its use with --cfg control
keeps ErrorCode drop out of line. Lengths fall to 1285 for both books,
1279 for proposal and 966 for vote. The already registered signer control
at 0x3f712c0 falls from a qualified 1160 to 1117. The proposal build
also retains the two directions of the ballot iterator and Proposal drop.
Original flags, market names and nested vote types remain inferred.

## Mempool vector

The [mempool visitor](../RE-001-node115-foundation-json-mempool-rows)
calls the last function at +0x17f. Its sequence vtable 0x647e538
reaches 0x38db620 and "a sequence" at 0x7a03c9. With the same auxiliary
I/O reader, the vector probe has the right length but fails at five
unmasked offsets. Retaining the bare transaction and its vector as
additional values lets the compiler share the transaction drop.
At +0x15f the target passes r15+16, the transaction within a 352-byte
element. The control passes r15 for the tuple. Both the ordinary and
unwind paths call 0x3d85960. The Result cleanup 0x3f2c9e0 qualifies
and references the same destructor twice. The destructor itself misses
at 1049/748 bytes. The 509-byte inner visitor 0x38afc60 also misses
outside relocations. Neither transaction behavior nor conversion is
claimed.

## Delayed-action vector

The [delayed-action reader](../RE-001-node115-foundation-json-delayed-action-rows)
calls 0x3fbe210. Its vtable at 0x647df38 reaches the same sequence
formatter. The two calls at +0x180 and +0x290 both reach 0x3d8e910.
The normal loop passes element +16 and advances by 328. The Result
drop at 0x3f25630 qualifies and calls that same destination twice.

Using the prior external Action model produces a 727-byte reader.
Following [the outer cleanup](../RE-001-node115-foundation-inner-vector-cleanup),
the local probe substitutes a 240-byte aligned-to-eight payload with a
non-inlined destructor that may unwind. Its artificial panic retains
that edge only. This reproduces the enclosing reader, including the
direct calls. The 45-byte hook does not reconstruct the 4365-byte
destructor. The 560-byte visitor at 0x38aeb70 differs outside relocation
fields. No Action representation or decoding semantics are claimed.

## Results and limitations

Two fresh builds per probe agree on all sixteen inspected units each.
Six qualified extents, five distinct body hashes, zero raw-identical
functions. 5719/6413 bytes raw and 5697/5697 outside 179 four-byte PC32,
PLT32 and GOTPCREL fields (addend -4). Replay rejects shifted starts,
opcode flips and mutations of every displacement. CFI comparison excludes
the personality, CIE reference, initial PC and LSDA displacement. Replay
checks the personality slot and exception table bytes separately.
[offline.log](offline.log) records the calls, helper checks and failures.

The probe still misses peek_error (207/102), the book wire readers
(7307/7422), conversions (736/317) and UniqueKeyState (3704/3669),
compiled/target lengths. The read.rs location differs at 597 versus
570, column 9. The de.rs location agrees at 1750, column 17. Both
paths differ in length. Direct bindings, selected nested edges and GOT
slots are checked. Recursive helper closure, indirect I/O destructors,
data placement and linked identity remain open. No gate change.
Next isolate the 35-byte vote reader difference at 0x405be20.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, GNU c++filt. The prior packet supplies
the locked dependencies. The build scripts use ThinLTO, 16 units, overflow
checks and v0 symbols. Neither binary nor probe is executed.

```bash
base=research/work-items/RE-001-node115-foundation-json-book-values
p=research/work-items/RE-001-node115-foundation-json-book-pairs
bash "$base/build.sh" work/test30
bash "$base/build.sh" work/repeat30
bash "$p/build.sh" work/rpairs30a work/test30
bash "$p/build.sh" work/rpairs30b work/repeat30
bash "$p/build.sh" work/rpairs30c work/test30 control
bash "$p/vote/build.sh" work/u30a work/test30
bash "$p/vote/build.sh" work/u30b work/repeat30
bash "$p/vote/build.sh" work/u30c work/test30 control
mem=research/work-items/RE-001-node115-foundation-json-mempool-rows
bash "$mem/build.sh" work/mempool-30
bash "$mem/build.sh" work/mempool-b30
bash "$p/mempool/build.sh" work/mvec30a work/mempool-30
bash "$p/mempool/build.sh" work/mvec30b work/mempool-b30
bash "$p/mempool/build.sh" work/mvec30c work/mempool-30 control
delay=research/work-items/RE-001-node115-foundation-json-delayed-action-rows
bash "$delay/build.sh" work/delayed-action-30
bash "$delay/build.sh" work/delayed-b30
bash "$p/delayed/build.sh" work/dv30a work/delayed-action-30
bash "$p/delayed/build.sh" work/dv30b work/delayed-b30
bash "$p/delayed/build.sh" work/dv30c work/delayed-action-30 control
python3 -B "$p/compare.py" work/rpairs30{a,b,c} work/u30{a,b,c} work/mvec30{a,b,c} work/dv30{a,b,c} >work/replay-pairs30.log
cmp "$p/offline.log" work/replay-pairs30.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

For a fresh capture use compare.py --write, then census.py --register
and make catalogue.
