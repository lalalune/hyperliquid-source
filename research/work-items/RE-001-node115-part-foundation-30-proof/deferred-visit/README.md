# RE-001 #3906 Foundation arena work before interval selection

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cd02edb0c5c12fec352006e3871865e18e697813 left the scan visit opaque.
src/node115-billion-remainder/lib.rs adds a Rust projection of lock state
and ordered work requests usable from scan_interval.

## Evidence

offline.log has ELF VAs, bytes and PC-relative FDE headers (CIE 0xca6ed8).
Both 0x636829d and 0x63689ee call [0x6361170,0x63612a6). See interval-scan
for the surrounding context and arena arguments. Names follow the existing
RE-002-node115-jemalloc-source-link comparison. The PLT names here are
resolved independently via JUMP_SLOT. Failure writes one at +0x10f30
and bypasses all work except the tail jump to 0x63c0430 with arena+0x2998.
Success increments +0x10f00 and counts context changes at +0x10ef0,
calls 0x63c19a0 before clearing the byte, then unlocks. The global
0x6711ab8 load has no observed decision effect.

The two 0x63b0510 calls add 0x25a8 to offsets 0x7648 and 0x9c00.
Only a zero wrapping sum takes 0x6361290. Selector 2 at 0x63c1c40
loads +0x29b0+0xec10+0x78. Signed positive rejoins the nonzero-sum
decay path. The seventh argument at 0x635fb50 is zero. The fixture
initially expected 518 for argument four and failed. The actual LEA
adds 0x18 to 500, giving 524.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0. The sibling script uses locked offline
Cargo and compiles the probe with edition 2021 and -O. Only new Rust runs.
tests.log removes checkout prefixes and records the tested source hash.

```sh
export PYTHONPATH=work/i39libs
p=research/work-items/RE-001-node115-part-foundation-30-proof
bash "$p/interval-pair/check.sh" deferred-visit
python3 -B "$p/interval-scan/replay.py" | diff "$p/interval-scan/offline.log" -
(cd "$p/deferred-visit" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Static decoded operands drive synthetic registers and memory, including
both getters. Ordinary call returns assumed. External events validate
arguments and expose state at each callback. Saved register restores
are dead for the modeled outputs. Rust agreed on 432/432 traces across
three try results, equal/different contexts, two counter seeds, nine
page pairs and four signed decay words. Four inverted branches diverged.
Eleven Rust tests, ten Python tests and five earlier replays passed.

No concurrent updates, native mutex implementation, global read effects,
purge or decay internals modeled. No binary comparison, normalization,
two-build, data or relocation closure claimed. These jemalloc windows
already have catalogue entries. No registration or gate requested.
Next resolve the enabled shard path through 0x63b9440 on contention.
