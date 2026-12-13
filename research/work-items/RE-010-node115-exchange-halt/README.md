# RE-010 · HIP-3 halt and resume

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which address is charged, when can the action change the halted set and
when does settlement move the clock? The implementation is in
`src/exchange/src/halt.rs`, `orchestrator.rs`, `clock.rs` and `lib.rs`.
The stateful regressions are in `src/exchange/tests/stake_gate.rs`.
The new Rust methods are analysis boundaries inside a shared dispatcher.

## Observed routes

The [outer action evidence](../RE-007-node115-hip3-disabled-state-writer/)
connects perpDeploy to the shared dispatcher. At writer 0x28c5160 the
signed offset at 0x5fbecc[3] selects 0x28c58b4. The referenced strings at
0x5fee86, 0x459ec0 and 0x459ad8 are haltTrading, coin and isHalted.
The writer takes the name at +8 and flag at +1. See the
[wire replay](../RE-005-node115-perp-wire/). Inside the dispatcher
0x2c47660..0x2c4d2e9, index 3 selects these paths.

| Table | Destination | Effect |
| --- | --- | --- |
| 0x60a7a8 | 0x2c478c3 | Validate coin, return its clearinghouse row through 0x2c66560 |
| 0x60a800 | 0x2c48305 | Set permission selector 12, enter the disabled and caller checks |
| 0x60a848 | 0x2c48f3c | Resolve the global asset via 0x2c4faf0 and dispatch the flag |

Both resolvers reject names longer than 100 bytes with 0x158. The first
colon search at 0x43cd290 selects the prefix or the empty name for no
separator. The empty name selects row zero. Otherwise 0x446af70 skips
the minimum signed marker at +0x378, reads schema names through +0x4a0
and returns 0x156 on a miss. Then 0x421a8b0 scans 32-byte entries of
the selected row for the **full** name. The first match gives
`10000 * row.pdi + local` and a miss carries the original string under
0x68. The row owns its universe and PDI at +0..+0x50. This is why
`perp_meta` moved from the exchange onto each registered clearinghouse.
The caller populating a row must supply its corresponding PDI.

For a valid name, +0x468 nonzero on HIP-3 yields 0x178 before checking
permission. Main yields 0xf4. On an enabled HIP-3 row, 0x2c48393 compares
all 20 caller bytes to schema +0x70. A mismatch calls 0x469e170 on
schema +0x50 and refuses with 0xf4 unless the address belongs to the
selector's set. See [permission membership](../RE-008-node115-hip3-permission-membership/).
This order differs from the generic registry helper's order of checks.
The single-name validation loop repeats 0x2c66560 at 0x2c485e7 and
compares the row PDI. Its 0xf8 mismatch requires different results for
the same name in this arm. Rust relies on a stable registry between
lookups. At 0x2c48732 the dispatcher copies the **schema deployer**
to stack +0x2bc even for a sub-deployer.

## After admission

The flag-zero path calls the [HIP-3 stake guard](../RE-010-node115-exchange-hip3-stake/)
at 0x2c4aa37. The zero address bypasses the stake computation. For every
other address the guard checks the existing requirement without adding
a unit. Only success reaches 0x2bee530. Both helpers divide the global
asset by 10,000 and select the 0x510-byte row again. Resume refuses a
nonzero disabled tag on HIP-3 and removes the global key from the set
at +0x4c8 otherwise. An absent key also succeeds. A failing stake check
precedes this second disabled test. The early disabled check normally
prevents that combination.

Flag one calls 0x2bf2c70 directly. The HIP-3 delay table at 0x455190
contains double values 3600 and 300. Chain bytes 1 and 2 select the
shorter delay. The clock at +0x450 is last settlement, distinct from
the deployment clock at +0x45c used in the [stake gate](../RE-010-node115-exchange-stake-gate/).
At 0x2bf2dfb..0x2bf2e53 a strictly earlier owner clock at +0x60
returns 0x7d, including the nanosecond comparison. Equality passes.
Main skips that comparison in this helper.

0x2bee760 checks membership **after** the timing test. A duplicate
jumps to 0x2beea93. A fresh key is inserted via 0x26dbd40 before
the following calls, whose order is checked on each replay.

1. 0x23e8000 takes a 0x120-byte market row, 0x2d31e50 takes the DEX
   subobject at +0x188, and 0x2419810 drains their shared vector.
2. Slot 0x64e7990 resolves to 0x4473440, which walks clearinghouse
   accounts. Even with an empty walk, 0x4473b06..0x4473b35 copies all
   three owner time words into the HIP-3 row at +0x450. Main skips it.
3. 0x276d4d0 receives the returned record slice of stride 0x278,
   R8D zero and R9D 0x30003. 0x2419810 drains the second vector.

Rust's collect and process callbacks straddle the observed clock write.
The write makes an immediate second request too early even for an
already halted key. Success maps to 0x1a2 inside the handler and 0x0e
outside. The Rust distinction between halted, resumed and unchanged
reflects the observed set delta. Failures use outer 0x0f, with the
inner result at +0x10. The replay checks the late 112-byte copy and
the unknown-name allocation. Rust exposes status and the owned name.

## Reproduction and limits

From the repository root with the locked Cargo dependencies available
offline and Rust 1.95.0 installed, run

```sh
python3 -B research/work-items/RE-010-node115-exchange-halt/verify.py
(cd research/work-items/RE-010-node115-exchange-halt && sha256sum -c MANIFEST.sha256)
```

[Records](records.json) bind 62 FDE extents and SHA-256 values. The writer
is a static binding. Visited instruction counts are unions over decoded
paths. The decoder uses a local SHLD operation at 0x15eda7e guarded by
its opcode and the following flag overwrite. Synthetic allocations,
release, memory comparison and move operations, the unwinding boundary
and zero diagnostic flags use offline contracts. The raw comparison
streams are regenerated under `work/exchange115/halt/`. The executable
under test is [rebuilt Rust](compare.rs). No captured binary runs.

- 480 inputs enter 0x2c47660 and return through its actual epilogue.
  Cases include deployer, unlisted caller, matching sub-deployer,
  wrong selector and wrong key. The second set of 1,084 inputs starts
  at 0x2c48732 to isolate states the earlier checks can exclude.
- Two account layouts give 3,128 comparisons with zero differences.
  Results include both sets, callback asset, HIP-3 time, error status
  and unknown name. 244 fresh keys reached both passes, 232 updated
  the HIP-3 clock. The 16 missing-row panics are synthetic inconsistent
  PDI cases projected to checked registry errors in Rust.
- 18 byte changes independently altered results. The first timing grid
  missed a branch affecting comparisons across seconds. Whole-second
  and adjacent-day cases now distinguish that mutation.

[Validation log](validation.txt) records the commands. This scope excludes
outer identity selection, populated market and settlement callbacks,
conditional context generation at 0x421dc00, set node splits and merges,
diagnostic side effects, allocator failures and general panic unwinding.
No compiled-byte match or full exchange identity is claimed.
