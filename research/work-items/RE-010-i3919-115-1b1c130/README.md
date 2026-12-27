# RE-010 #3919 · BolePool MessagePack uobc at 0x1b1c130

Exchange, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3a2ab957b183a2955a8848616ff36a956d078d9c. Does the branch at
+0x2116 change the counter payload compared with the sequence path?

## Reproduce

From repo root, offline on macOS arm64 with Python 3.12.14, Capstone 5.0.7,
pyelftools 0.33 and installed rustup 1.95.0 with Linux x86-64 target.
Only the local no_std model and generated constant fixtures are compiled
to a temporary object. Neither object nor capture is executed.

```sh
p=research/work-items/RE-010-i3919-115-1b1c130
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
sed -n '75,76p' research/work-items/RE-005-node115-serialization-unit-partitions/README.md | cmp - "$p/prior.log"
python3 -B "$p/replay.py" | cmp - "$p/offline.log"
```

## Observations

ELF VAs, offsets from 0x1b1c130 (file 0x1b1b130). Header entry 11177
and FDE 0x109f408 give exclusive end 0x1b2024e. offline.log contains the
body hash, raw selected instructions and data. The owned inventory lists
this reader as uncompared. prior.log preserves the earlier reported
16,698 vs 16,670 failure. No prior failed object is assumed available.

* The byte at rsp+0x41 indexes the signed relative table at 0x56dcd4.
  Entry 16 leads to +0x461. Nonzero rsp+0x2f0 takes +0x2eb4 with
  four bytes `uobc` and the duplicate-field format. Otherwise +0x47c
  calls 0x19e4e10. Tag 9 stages 8/4/8/4 bytes from rsp+0x118,
  including the second lane into that same presence slot, initially zero.
* Map +0x2116 skips three stores if present. Absence sets lanes to
  0, 0xf6401a, 0 and leaves rsp+0x3fc untouched by the default.
  +0x25e2 copies all four lanes into rsp+0x528.
* Sequence +0x2bc3 calls 0x18bc160. After tag 9, +0x2bd8 tests
  rsp+0x88 and selects the same first three lanes with conditional moves.
  The fourth comes unconditionally from rsp+0x94. +0x3b88 assembles
  the same destination. On the +0x3cbf taken edge, +0x3e21 copies
  0x150 bytes from rsp+0x430 via rsp+0x110. Map +0x26e7 taken
  uses rsp+0x430 directly. Both reach +0x19c6 with counter offset
  0xf8 in the copy to rbx. Both copy calls resolve to memcpy.

## Interpretation and limits

Field order and counter interpretation agree with RE-008-fam-a-order-decoders
state/l/src/{locus,exch,lib}.rs and the padding interpretation in
RE-010-node115-abci-bole-pool-json. Infer a nonzero packed date niche,
epoch default and four trailing padding bytes. No claim about the actual
contents of untouched stack bytes. The branch and selects agree on all
20 value bytes in 20 checks (five synthetic post-reader states, two tail
patterns, two paths). Zero date models absence. Extreme bit patterns
test lane handling only. The replay evaluates selected scalar instructions
with staged inputs, assumes intervening successful field processing and
compares Rust constant data. It separately checks the tail, rejects a
mutated dispatch displacement and detects reversed branch polarity 5/5.
Two builds gave identical logs. No object code comparison or relocation masks.

No full wire validation, helper closure, whole-visitor equivalence, other
copies, registry or gate credit. The 28-byte gap remains. Next test whether
the JSON packet's default inlining experiment changes the map branch while
preserving the sequence selects in the full MessagePack harness.
