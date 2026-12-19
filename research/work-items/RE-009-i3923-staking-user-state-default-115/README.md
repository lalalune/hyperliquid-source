# RE-009 3923: staking per-user state Default behind a LazyLock (0x3d1ea50)

Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Component: staking.

## Result

The complete .eh_frame FDE 0x3d1ea50..0x3d1ea6d (29 bytes) is raw-equal (29/29, no relocations) to
<UserState as Default>::default compiled from probe/ with Rust 1.95.0 and chrono 0.4.38 (vendored, offline). The replay
scans every 29-byte FDE; only this one matches. This packet closes no gate.

## Observations

- The body writes 0 to a byte at +0x1c, zeros 16 bytes at +0, 0xf6401a at +0x10 and 0 at +0x18. 0xf6401a is chrono
  NaiveDate 1970-01-01 (year 1970 << 13, ordinal 1, flags); with the two zero words after it, a NaiveDateTime default.
- Its only reference is .data 0x64fd9f8, laid out as std LazyLock<T, fn() -> T>: the init fn pointer 0x3d1ea50 in the
  32-byte value slot and the futex Once state 3 (INCOMPLETE) at +0x20 (offline.log).
- The static is reached through GOT 0x64e77d8 by deleg_get_user_state 0x2c68e80 (staking, RE-001-i3928-core-logic-wave1,
  where it is the unwrap_or(&EMPTY_USER_STATE) default) and by 0x2b91990 (fees, open-order rate budget).

## Inference

The type is a 32-byte derived-Default struct with two 8-byte zero fields, a NaiveDateTime and a bool, and the static
is LazyLock::new(UserState::default). The bool is declared before the other fields: declared last it is stored last
(negative control in offline.log). The two zero words could be other 8-byte types with zero defaults; their names and
the struct name are not in the binary. The wave1 packet models this static as [u64; 4]; that stub is not changed here.

## Reproduction

    bash research/work-items/RE-009-i3923-staking-user-state-default-115/build.sh "$TMPDIR"/us1
    bash research/work-items/RE-009-i3923-staking-user-state-default-115/build.sh "$TMPDIR"/us2
    python3 -B research/work-items/RE-009-i3923-staking-user-state-default-115/replay.py "$TMPDIR"/us1 "$TMPDIR"/us2
    python3 -B research/work-items/RE-009-i3923-staking-user-state-default-115/replay.py
    python3 -B tools/run_tests.py --only tests/test_i3923_staking_user_state_default_115.py

Nothing is executed; the node is read as bytes.
