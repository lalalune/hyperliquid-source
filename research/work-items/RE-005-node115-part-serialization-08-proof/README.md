# RE-005 #3907 — node #115 optional status caller

Serialization worker part-serialization-08. Tested base
5b43092ef2a0c940c8779189425159777cd00627 on Linux x86-64.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
New independent MIT unit src/node115-four-word-prefix/optional_status.rs
SHA-256 690b1c701de243fe4b2cd14bda09666517b44439aacfe9c760645d7c27fbc13b.

## Observations

The catalogue already registers 570/602 bytes at 0x2ce1730 in codec wave 5.
The seed list is empty. A focused E8/E9 rel32 search in .text found one
direct edge to this entry, call 0x2e46771. The replay validates that edge,
the indexed FDEs against their PC-relative .eh_frame records and CIE,
complete linear disassembly and local jump destinations for both ranges.
The search makes no indirect-call claim. See offline.log for raw instruction
bytes and operands on the selected paths. Addresses are ELF VAs.

In 0x2e466b0..0x2e469a9, after 0x2cd79c0 returns success byte 0x12,
the dword at rsp+4 selects arm 2 at 0x2e466e6. Start with its reader
already advanced. At 0x2e466ef mode 1 checks the old charge for MAX,
stores old+1 before refusing old >= limit, then checks remaining bytes.
The cursor advances before classification. Byte 0 reaches 0x2e46943
(result tag 2). Byte 1 calls 0x2ce1730..0x2ce198a with the same reader.
Nested tags 0/1 pass through with the four words, including +40.
Nested tag 2 instead takes 0x2e4697b, forwarding bytes 8..39 under
caller tag 5 and leaving +40 untouched. Other outer bytes reach 0x2e4696e
with error byte 5 and the offending value at +12.

RIP references 0x2e46971 and 0x2ce1926 distinguish the outer GossipStatus
option from the inner Round option. This supports interpreting caller
tag 2 as absence, versus nested tag 2 as failure. The corresponding
high-level arm already exists in src/net-utils/src/gossip.rs. This adds
the bounded post-discriminant reader relation and caller comparison to
the four-word work, with no new schema or compiler-byte credit.

## Evidence

Change types: non-ui

Test results: make doctor passed (analysis ready, exact rebuild unavailable).
Run from the root with Python 3, pyelftools, Capstone 5.0.7 and Rust 1.95.0.

```sh
p=research/work-items/RE-005-node115-part-serialization-08-proof
make doctor
make verify
cargo +1.95.0 test -j 2 --offline --locked --manifest-path src/node115-four-word-prefix/Cargo.toml --target-dir work/s08/cargo
python3 "$p/verify.py" >work/s08-replay.log
cmp "$p/offline.log" work/s08-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: lib.rs decodes four scalars and an optional fifth through
the path dependency node115-u64-reader-state. Its input_only_driver.rs
accepts only inner inputs. tests/adversarial_115.rs covers widths and
partial errors, tests/sealed_corpus.rs replays 4,293 rows. The new unit
links the unchanged decoder directly via rustc, separately from Cargo.
probe.rs receives inputs only. verify.py traces the actual caller instructions
from 0x2e466ef through the result pointer return setup, stopping before
stack teardown. It checks 71 visited instructions across 1,029 distinct
inputs against optimized Rust with overflow checks enabled.

The nested call uses 759 digest-pinned rows from RE-005-four-word-prefix-115
with unlimited mode or a reachable post-marker charge (0 < charge <= limit).
The earlier packet supplies inner logical results and reader deltas. Forwarding
is checked with synthetic distinct bytes for opaque nested errors. This does
not independently recover their native layouts. The other 270 rows exercise
absence, all 254 invalid markers, EOF, limit and overflow. Mutation of
0x2e46762 from cmp edi,1 to cmp edi,2 in a private decoded copy changes
01111d2b3d0100 from success consuming seven bytes to rejection consuming one.

Runtime logs: offline.log and cargo.log. An initial edit of pinned lib.rs
failed make verify with a packet digest mismatch and was fully restored.
The first interpreter run failed its error-copy assertion because r8d lacked
the r8 alias. Correcting the verifier preserved the full 32-byte check.

Only disjoint storage, canonical reader modes, little endian and this arm
are modeled. No captured execution, full response parsing, field semantics,
unwind behavior, integrated Cargo export, gate change or new registerable
byte window. The caller FDE is a candidate for later full compiler comparison.
