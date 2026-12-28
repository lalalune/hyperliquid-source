# RE-001 #3914 · Shared vote threshold at 0x14cf1d0

L1-shared, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8294511e1f plus independent MIT Rust in probe.rs.
Can one rule account for the second test in both vote quorum checks?

## Evidence

All coordinates are ELF VAs. In [0x28a9b70,0x28a9da1) the call to
[the voter collector](../RE-001-round-22bc500/) precedes an indirect
call at 0x28a9d54. In [0x5373ab0,0x5373e34) the call to
[the other collector](../RE-001-round-5348cf0/) precedes an indirect
call at 0x5373d80. The replay checks both pairs in the complete FDEs.
The calls share slot 0x64e0160 with a RELATIVE relocation to
[0x14cf1d0,0x14cf6e6). Functional attribution to l1-shared follows
both quorum paths, including [the registered caller](../RE-008-node115-vote-quorum-variants/).
The original module and crate are unknown. This extends the
[threshold observation](../RE-010-node115-exchange-global-vote/)
with a compiled comparison of the whole predicate.

At entry RDX supplies the tree to iterate, RSI the tree to search
and the threshold. The low byte of RDI is overwritten at 0x14cf1e8.
At 0x14cf40c the index scales by 20. A 4-byte tail and a 16-byte
prefix go to the stack. At 0x14cf463 memcmp compares that temporary
against a key in the other tree, over 20 bytes. Equality reaches
0x14cf220 with an increment of one. An unsuccessful search reaches
0x14cf4d2 with zero. Addition at 0x14cf232 has a carry branch to the
overflow path. After iteration the unsigned comparison at 0x14cf4de
and setae accept equality to the word at RSI+24. Empty input gives a
count of zero. A missing search root takes 0x14cf4f4, also giving zero.

## Interpretation and comparison

The reconstructed operation counts copied elements of the voter
BTreeSet that occur in the allowed BTreeSet. The result must be at
least the minimum. This is a count of distinct matching keys for
valid sets. The Rust u64 reference models an unused argument slot.
The code establishes neither its nominal type nor any field at +32.
The probe omits the preceding stake rule and enclosing vote transition.

| Target | Linked | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x14cf1d0 | 0x1a640 | 1274/1302 | 1274/1274 | 7 |
| 0x1680c10 | 0x13b20 | 17/25 | 17/17 | 2 |
| 0x1681da0 | 0x14a30 | 17/25 | 17/17 | 2 |

Both builds give three relocation-qualified bodies, zero raw-equal
and no extent mismatch in this selection. Only the predicate receives
credit. census.json retains the linked bytes, hashes, both frames and
all four-byte PC32 and GOTPCREL fields. offline.log lists their offsets,
types and destinations. The checker verifies both memcmp imports,
local GOT targets, two panic messages and three source Locations
including accum.rs line 204. It compares the resolved CIE and FDE
programs with trailing zero padding allowed, plus 11 bytes of LSDA
call sites. Transitive panic and libc implementations, whole-image
layout, vtables and component identity remain open.

The control removes copied() and borrows each key. Despite the same
1,302-byte extent it needs a 0x48 stack adjustment instead of 0x58
and moves the memcmp field from +0x295 to +0x293. There are 231 byte
differences outside the target fields. Each positive link rejects
1,375 byte, destination and extent mutations plus each field omission.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42 run

```sh
D=research/work-items/RE-001-round-14cf1d0
(cd "$D" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$D/build.sh")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay"
cmp "$tmp/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x14cf1d0 --stop-address=0x14cf6e6 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/probe"
```

Only the pinned Rust standard library is needed. build.sh uses
opt-level 3, checked overflow, two codegen units, ThinLTO and
--emit-relocs. Neither probe nor captured ELF runs. To regenerate
use --write on the census command, then `python3 -B "$D/register.py"`
and `make catalogue`. No gate change. Next compare the calling
0x5373ab0 against a build retaining this rule in another crate.

## Both callers with the #115 stake projection

RE-001 #3914, baseline 71a2b909fa2, same target digest as above.
Does the descriptor's second word after the set participate in the decision?
The two builders 0x14c4570 and 0x14c4020 produce lists of two and five
addresses. Both trailing words start at 1, so a test using just the
original values cannot distinguish them.

`both.py` uses the [exchange trace](../RE-010-node115-exchange-global-vote/)
to build these two lists, then removes the direct-call models. For each
caller above it interprets the actual 32-byte and 20-byte collectors,
the 0x36c7f70 stake check and 0x14cf1d0. At entry to each check it walks
the collected tree and compares every key. At 0x422e0f0 it compares
each 40-byte projected row. The path through 0x3bcb550, 0x3dd9480 and
0x4351de0 reduces contributions at +24 in 32-byte rows to one saturating
u64 per 104-byte validator. The aggregate across validators rejects
overflow. Selected weight must strictly exceed two thirds. Only then
does the list check count distinct matching addresses and accept equality
at the minimum. The comparison at 0x14cf4de and setae read that minimum
from +24. The observed descriptor reads covered bytes 0..15 and 24..31,
with no reads on the stake rejection path.

`rules.rs` uses the reconstructed staking crate on pre-aggregated weights
and the existing probe on the address set. Each of 227 synthetic inputs
runs through both callers four ways. Starting flat with +32 zero, change
+32 to u64::MAX, move nonempty queues' heads to the final slot, then
change the argument forwarded in RDI from a scratch address to 1.
All four agree. This includes every subset of each list, zero and extreme
minima, exact two thirds, zero weights, saturation, overflowing totals,
tree splits up to 19 keys and malformed duplicate controls. The duplicate
rows only test collection. They do not establish valid upstream inputs.
Of 1,816 trials, 128 stopped at stake, 720 failed at the list and 968
passed. The two paths released the same temporary blocks in order.
`decisions.json` records the SHA-256 of each input line without newline,
Rust stake and final bits, observed match count or null, and release
offsets from the first temporary allocation paired with requested sizes.
Changing the displacement to +32 or setae to seta rejects a one-of-one
witness. The unit test inverts cmovb at 0x4351e47 to catch a corrupted
projection before comparing the result.

The harness models successful allocation, in-place shrink, release,
byte copies and byte comparisons. Only the synthetic Rust driver runs
natively. These cases do not identify the incoming argument's nominal
type, define uses of +32 by other code, cover allocator failure, or
resolve the original owner. No registration or gate change.

Replayed with Python 3.14.10 and Rust 1.95.0 on Linux x86-64.

```sh
p=research/work-items/RE-001-round-14cf1d0
d=$(mktemp -d work/quorum-both.XXXXXXXX)
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build \
  --manifest-path src/node115-staking/Cargo.toml --offline --locked --target-dir "$d" -j3
rustc +1.95.0 --edition=2024 -C overflow-checks=yes -O "$p/rules.rs" \
  --extern node115_staking="$d/debug/libnode115_staking.rlib" -L dependency="$d/debug/deps" -o "$d/rules"
python3 -B "$p/both.py" "$d/rules" >"$d/report"
cmp "$d/report" "$p/both.log"
python3 -B -m unittest discover -s tests -p test_l1_shared_vote_threshold_115.py
```
