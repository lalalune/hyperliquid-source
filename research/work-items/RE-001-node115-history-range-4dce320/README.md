# RE-001 #3906 · Three unsigned range constructors and two tree searches

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 8fd44d014f and the [cursor range packet](../RE-001-node115-range-2dbd7c0).
Can the same generic L1Map method explain the two history lookups and
the cache range? All addresses are ELF VAs. Static analysis only.

## Evidence

| FDE | Caller site | Row stride | Raw | Outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x4dce320..0x4dce480 | 0x5a5e1a7 | 24 | 331/352 | 328 |
| 0x4dce480..0x4dce577 | 0x595e796 | 64 | 232/247 | 231 |
| 0x4dce7b0..0x4dce8a7 | 0x595c57f | 32 | 232/247 | 231 |
| 0x4d391b0..0x4d39388 | 0x4dce4b3 | 64 | 468/472 | 468 |
| 0x4d38fd0..0x4d391a8 | 0x4dce7e3 | 32 | 468/472 | 468 |

The [gossip caller](../RE-012-node115-gossip-range-bounds) supplies
two words and clears a byte. The unsigned comparison at 0x4dce334
rejects reversed bounds. 0x4dce3a4 counts keys strictly below the
lower endpoint. The end search uses 0x57f2c40 for the clear flag and
0x57f2fb0 for the set flag. This agrees with RangeInclusive, where
an exhausted iterator exposes an excluded end. The two
[history callers](../RE-008-node115-whole-consensus-proof) pass one
upper endpoint. Both compact paths count keys at most that endpoint.
Shifts by six at 0x4dce52b and five at 0x4dce85b distinguish their rows.

The [earlier tree probe](../RE-008-staking-history-tree-35c1a40)
reported 18 differences for each history peer. Here the compiler
symbols reached through the range constructors yield distinct
specializations. At +157 each has one PC32 reference. The four signed
slots at 0x912fe4 and 0x912fd4 resolve to instruction offsets 224,
320, 404 and 432 in the respective functions. Swapping tables fails.

## Implementation and comparison

probe.rs uses the existing MIT range method with u64 keys and opaque
word arrays. history.py follows exported wrapper jumps to the actual
functions. The wrappers earn no credit. Two fresh five-unit builds
agree. Four units in exploration inlined the constructors into exports
of 392, 288 and 288 bytes. Five distinct FDEs, zero whole raw matches,
1,731/1,790 raw and all 1,726 bytes outside 16 four-byte fields.
Only the 846 constructor bytes count as first-party. Two searches are
rust-alloc. The checker validates compiler fields, observed bindings,
slice Location at 0x64bb250, failure slot 0x64df570, CIE, CFI and
absence of LSDA. Reject shifted bodies and single-byte mutations
including changes inside fields via the placed comparison.

All four compact partition FDEs are raw equal controls. See
[history partitions](../RE-001-i3906-foundation-rebuild-history-partition),
[strict](../RE-006-i3915-range-partition) and
[inclusive](../RE-001-i11359-w11n9-inclusive-range) for prior results.
No new registration for them. The 1,356-byte tree at 0x4d39ef0 has
82 differences outside fields starting at +11 in this build. It is
already registered elsewhere. No full closure, nominal payload,
vtable or whole-ELF claim. Next compare the gossip tree entry block
with that registration. No gate change.

## Reproduce

From the repository root with work/ available, Python 3.12, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. The flags and input hashes
are in offline.log. Only std is needed. No linking or execution.

```sh
x=research/work-items/RE-001-node115-history-range-4dce320
python3 -B "$x/history.py" >work/history-replay.log
cmp "$x/offline.log" work/history-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$x" --verify
(cd "$x" && sha256sum -c MANIFEST.sha256)
```

Initial generation adds --write to history.py and --register to
census.py, followed by make catalogue.
