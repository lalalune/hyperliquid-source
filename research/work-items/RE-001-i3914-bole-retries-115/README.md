# RE-001 #3914 · Uncapped BOLE retry selection

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. No execution of the capture.

Does the withdrawal simulation at `0x2bb52a0..0x2bb68d6` reuse a single
maximum? The previous [operand relations](../RE-001-node115-bole-three-attempt-selection/)
showed a fresh call on each attempt. The exchange withdrawal implementation
previously evaluated the maximum once, including when computation itself
failed. [The Rust helper](../../../src/l1-shared/src/state_guards.rs) now
calls the maximum again before each retry, and
[the withdrawal caller](../../../src/exchange/src/backstop_withdrawal.rs)
distinguishes status refusals from terminal faults. A fixed snapshot with a
pure, successful maximum lookup can give the same amounts under both
implementations. The varying inputs below test the call contract.

## Independent replay

[verify.py](verify.py) uses the repository's offline x86 interpreter to follow
the prologue, descriptors, selection, scaling, retry branches, publication
and epilogue. The input is a synthetic zeroed capture with a canonical
Option flag and quantity, plus a synthetic user. Three substitutions bound it.

* The call to `0x2bba100` at `0x2bb54ab` receives a supplied result. Negative
  base entries in [vectors.tsv](vectors.tsv) encode an error byte. These
  errors follow the actual branch at `0x2bb54b9` without an attempt.
* At `0x2bb55d4`, record R14 and skip the inner accounting to the join
  `0x2bb598a`, supplying R15 and CL. Tags 0 and 2 stop, tag 3 retries for
  an absent amount. CL marks the attempt ordinal starting at 21, so the
  final saved result can be distinguished. No other payload byte is asserted.
* At `0x2bb59b0` and `0x2bb680c`, model the 255- and 272-byte copies in
  fixture memory. No native calls run.

In the absent case, the three successful maximums 10000, 20000 and 30000
give quantities 10000, 19800 and 27000 after two refusals. The unscaled
attempt preserves u64 values above binary64's exact integer range. The
two retries use binary64 multiplication with truncation. The factor limit
loaded at `0x2bb54f5` from `0x4590b8` is **1.01**, correcting the earlier
packet's upper bound of 1.0. Only 0.99 and 0.9 occur in these retry descriptors.
The Rust interface takes no user-supplied factors.

The [Rust tests](../../../src/l1-shared/tests/bole_retries_115.rs) compare
the lookup count, sequence of amounts and final marker for all 75 cases.
Four altered instruction operands change 35, 49, 32 and 28 cases respectively.
The distinction between a terminal fault and a returned status follows
the exchange adapter. It is not an additional wire tag. Raw tag 4 and
noncanonical Option words are outside the typed interface.

## Limits and replay

The interpretation does not verify the reserve mutation or prove that the
maximum can change between retries in a live node. The complete 5,686-byte
function remains unmatched. No byte window or acceptance gate changes.

```sh
d=research/work-items/RE-001-i3914-bole-retries-115
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/verify.py"
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --target-dir work/target
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/target --test backstop_withdrawal --test backstop_repayment --test backstop_trading
```

[Offline results](offline.log) include the interpreted mutations and the
Rust test output. The withdrawal suite reads 940 fixture rows.

## Compiled closure and reserve lookup

The independent [sibling simulation](../RE-001-i3914-bole-three-attempt-5491190/)
inlines its retry closure. [The source patch](attempts.patch) nests the single
attempt inside the loop closure, orders its captures, outlines the loop and
marks the direction error path cold. [build.py](build.py) applies this only
in a fresh copy and uses the sibling's object reader. The additional LLVM
dead-store elimination limits are probe settings. The production settings
are unknown. Two fresh builds reproduced [the three bodies](attempts.bin)
and [all 55 caller relocation records](relocations.json).

The 5,686-byte caller still differs. At offset `+0x98` the target stores
3 at `rsp+0x538`. Rust starts the descriptor at `rsp+0x540` with 0. The
first differing byte at `+0x9c` precedes the first compiler relocation
at `+0x20c`. The save point also moved from `+0x6ea` (CL) to `+0x4ba` (AL).
Both searches match their entire target FDEs without masks. These are
existing Foundation windows. This comparison adds no coverage.

[compare.py](compare.py) interprets the two images separately. For Rust it
resolves five direct calls and seven RIP-relative operands from the object,
checking the literals against the node. It intercepts the maximum, copies
and equity result. The remaining relocations are outside the evaluated
behavior, including a location pointer passed to the equity stub. There is
no comparison of exception paths or successful balance mutation.

The original 75 cases agree on lookup count, quantities, final tag and
marker. Another 416 cases follow the actual reserve lookups through an
empty map, a tree with an internal key and two leaves, and a contiguous
or wrapped deque. Keys 0 through 24 and u64::MAX cover all 11 stored keys,
gaps and extremes. Inputs are absent, zero, one and u64::MAX.

* A missing reserve returns error 9 even for zero. A present reserve with
  zero returns tag 2 after one search. Its payload is unspecified.
* For positive amounts the first lookup supplies the sum at reserve offsets
  24 and 32. The second supplies the same reserve address to equity.
  A supplied equity failure identifies the last attempted result.
* Tree values have stride 176 and keys start at node offset 0x798. Deque
  records have stride 184 with the reserve at offset 8. The interpreter
  detected a separate eight-byte stride change at each of the four sites.
  Four retry mutations affected the same case counts in both images.

Run from the repository root with a fresh build directory. The
[paired log](paired.log) includes the build digests and interpreted checks.

```sh
d=research/work-items/RE-001-i3914-bole-retries-115
python3 -B "$d/build.py" --check work/retry-rebuild
python3 tools/run_tests.py tests --only tests/test_l1_shared_bole_retries_115.py
```
