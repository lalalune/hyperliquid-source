# RE-007-node115-exchange-mark-negative: mark_negative twins 0x55a1de0 / 0x55a2050 (matched)

Task: exchange issue #3919, priority 2 (twin sweep over unmatched `exchange` FDEs).
Target: `artifacts/node/115/hl-node`, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only. The captured binary was never run.

Status: **matched, relocation-qualified**. There are two node #115 functions, each 612 B. They are complete .eh_frame
FDEs 0x55a1de0..0x55a2043 and 0x55a2050..0x55a22b3, identical apart from call displacements and one field
displacement (+0x16e8 / +0xb78). One stand-in source rebuilds both at the same length with the same 12 relocation
fields, and **0 bytes differ** outside those fields. Per window: 570 B are raw equal and 48 B are relocation fields,
and every one of the 564 single-byte changes outside the fields is rejected. Both are registered under component
exchange in `research/byte-windows/exchange-3919-dec24.json`. The numbers are in [offline.log](offline.log).

## Observations (from node #115)
- Arguments: rdi = exchange state, rsi = user (20 bytes, by pointer), rdx = a moved L1Map (4 words), rcx = i64 limit.
  The return value is a u8 in al: 0x11 is Ok, and otherwise it is the error byte from bole_value.
- The user is copied to the stack and passed to users.get, through GOT slot 0x64e6498 (0x369a210, 434 B), with
  state+0x670. Then a direct call to bole_value 0x5494720 (2387 B) with (sret, record, state+0x6c8, state+0x90,
  false). Then `cmp byte [out],0; je` to the Ok path. On Err the error byte at out+1 is returned after the map is
  dropped.
- Ok path: the 48-byte value at out+8 is copied to its own slot, and net_balance is called through GOT 0x64e71a0
  (0x4215880, 190 B) with (&value, user). If `net < 0 && net < limit`, the user is compared with the 20-byte
  constant [0xbb; 20] (rodata 0x4518f0 / 0x455800). Equal: return 0x11 through the drop block shared with the Err
  path. Otherwise the user is copied again, right before the call, and passed to 0x51d3200 with
  state+0x16e8 (0x55a1de0) or state+0xb78 (0x55a2050). 0x51d3200 is registered elsewhere as
  `BTreeMap<[u8; 20], ()>::insert` (547 B, dep-rust-alloc-01). The return value is ignored.
- The drop of the moved map: i64::MIN in word 0 selects the BTreeMap form, which goes through an IntoIter loop
  over dying_next 0x51e06d0 (938 B). Otherwise it is a VecDeque of 40-byte elements freed through sdallocx
  (GOT 0x64df4a0, flags 0). The unwind pad calls drop_in_place 0x5636db0 (171 B) and _Unwind_Resume, and has a
  panic_in_cleanup terminate entry.
- Callers are listed in RE-007-node115-exchange-user-state-snapshot. Each caller of the snapshot twin 0x55a22c0 /
  0x55a2550 also calls this twin 0x55a1de0 / 0x55a2050. The 0xb70 gap between +0x16e8 and +0xb78 is the
  ExL/ExM exchange layout split seen in other exchange packets (366 words).

## Inferences (probe/l1/src/lib.rs, stand-in names and types)
- `fn mark_negative<X: Exchange>(st: &mut X, user: User, moves: L1Map<u64, Move>, limit: i64) -> Result<(), E>`,
  one monomorph per layout (StA at +0x16e8, StB at +0xb78). `user` is **by value**. With `&User`, MIR GVN shares
  one entry-time copy of `*user` between users.get and insert, so the frame is 0xe0 instead of 0xc0.
- The negative set is `BTreeMap<User, ()>`, the type named by the registered insert window. A `BTreeSet<User>`
  instantiates a different insert (`SetValZST`) and changes the inlining.
- The `user == SENTINEL` test is an **early `return Ok(())` inside `if net < 0 && net < limit`**. That gives the
  separate drop copy shared with the Err return. Control `--cfg and_sentinel` uses `&& user != SENTINEL` instead.
- bole_value and net_balance are reached through a **shared non-generic helper**
  `net_of(b, state, user) -> Result<i64, E>` (`bole_value(..)?` and then `Ok(net_balance(..))`). It is local and
  not cross-crate-inlinable, so rustc's MIR inliner leaves it as a call. LLVM inlines it later. With the `?`
  written directly in mark_negative (control `--cfg inline_net`), MIR keeps a `[0: ok, 1: err]` switch.
  codegen_ssa lowers that switch to `trunc nuw` and requests the Err block first, which gives `cmp byte
  [rsp],1; jne`. Node #115 has `cmp byte [rsp],0; je`. The pre-ISel IR of the two builds differs only in that
  block order. A diagnostic build with `-Zinline-mir=no` (RUSTC_BOOTSTRAP, not used for the evidence) gave the same
  bytes as the committed probe. The helper is the stable-source form of that observation. Its real name and
  signature are unknown.
- Codegen units: `[profile.release.package.l1] codegen-units = 4`. With 16, the small stand-in crate keeps
  BTreeMap insert, search_tree and insert_entry in separate CGUs. ThinLTO then imports the 322 B insert and inlines
  it (851 B, control `-C codegen-units=16`). With 4, insert is built as one 547 B body, the same extent as
  0x51d3200, and stays out of line. mark_negative sees only its declaration, which keeps the second user copy,
  as in node #115. This override is a property of the stand-in crate size. It is not a claim about the #115 build
  settings, which use 16 CGUs for a far larger crate.
- Stand-ins carried over unchanged from RE-007-node115-exchange-user-state-snapshot: Users::get, bole_value,
  net_balance, L1Map, the jemalloc build (vendored tikv-jemallocator) and the dying_next "sinks".

## Unknowns
- Real names and types of the exchange state, the user state record, the bole value, the error enum (17 u8 variants
  are assumed from the 0x11 Ok niche) and the negative-user map.
- Whether the real code has a helper equivalent to `net_of`. The binary only shows that the bole_value result test
  was not MIR-inlined into this function.
- The snapshot twins (0x55a22c0 / 0x55a2550) are **not** re-registered here. In this probe they use `net_of` too,
  which also removes their Ok-test difference (11 to 9 bytes differ). Their 0x110 frame is still open: the target
  keeps the 24-byte tail in a slot shared with the BTreeMap IntoIter. They stay as registered by the snapshot
  packet.

## Reproduce

    d=research/work-items/RE-007-node115-exchange-mark-negative
    CARGO_HOME=$(mktemp -d) python3 -B "$d"/verify.py --rebuild
    python3 -m unittest tests.test_exchange_mark_negative_115
    (cd "$d" && sha256sum -c MANIFEST.sha256)

verify.py is the generic verifier of RE-007-node115-hip3-order-check (as copied into the snapshot packet), with `--offline` added to the cargo
command. It builds the probe with rustc 1.95.0 (release, ThinLTO, overflow checks, opt-level 3) and requires
the committed bodies and relocation lists. It checks every operand's target and size, and rejects every single-byte
change outside relocation fields. It also runs the three negative controls (`--cfg inline_net`,
`--cfg and_sentinel`, `-C codegen-units=16`), each of which must be further from the target. The Cargo graph
has only path dependencies (vendored tikv-jemallocator, tikv-jemalloc-sys, libc, cc, find-msvc-tools, shlex),
with no `registry+` entries. The test also flips one non-relocation bit in the source and in the target and
requires relocation qualification to fail.

The code is MIT. `unsafe` appears only in the vendored allocator crates. The stand-in crate has no `unsafe`.
