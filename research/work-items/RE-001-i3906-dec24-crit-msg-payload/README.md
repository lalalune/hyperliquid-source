# RE-001 #3906: crit_msg_state configuration payload 0x15444d0 (1,211 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- One complete `.eh_frame` FDE, `0x15444d0..0x154498b`: the payload that writes `crit_msg_state` when the
  configure body `0x150ad00` runs. Every hl-node subcommand calls that configure body before dispatch
  (RE-012-i3929-send-slack-alert), so this payload runs on every non-Local start.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly and only std is used. No Cargo.lock, no registry crate.

## Question

[RE-001-node115-crit-msg-state-configure](../RE-001-node115-crit-msg-state-configure/README.md) mapped what this
payload writes and left its byte identity open. Which source gives the exact body?

## Observations

- All 1,079 bytes outside 33 relocation fields are equal. Every call and GOT destination is read from #115 and
  pinned in `verify.py`: parking_lot lock_slow `0x5bb59d0` (timeout `None` = nanoseconds 1,000,000,000) and
  unlock_slow `0x5bb5650`, Chain Display `0x1778c60`, `format_inner` `0x141e3a0`, `panic` `0x1680e60`,
  `handle_error` `0x141e264`, jemalloc `0x6355830`/`0x635de30`, `memcpy`, `panic_in_cleanup` and the closure drop
  `0x154f890`. The compiled closure drop is also 89 bytes, and that window is already registered.
- These read-only operands are byte-equal in #115: the 24-byte format template `0x43566f`
  (`{} chain={} ips=[{} {}]`), the 61-byte message `0x465b3f`
  (`assertion failed: !(self.is_production && self.crash_on_crit)`), and the four SIMD constants of the
  `' '` to `'_'` map.
- The arguments of `format!` are the captured places themselves: the role `&str`, `&Chain` and two `&String`
  (env `+0x30..+0x48`). The two `Option<String>` (`+0x00`/`+0x18`) are moved straight out of the environment.
- The role tag is std's single-ASCII-byte fast path of `str::replace` (`replace_ascii`) applied to
  `role.to_string()`. That accounts for the clone, the second allocation and the freeing of the clone.

## Inferences from the build controls

Each choice is needed by this model; other spellings may give the same code.

- The function is `Tracked<State, F>::call` for the configure closure. It locks, calls
  `get_or_insert_with(init)` through a generic `LazyMutex::with`, and runs the closure there. The lock is
  parking_lot-shaped, with a `repr(C)` lock byte before the value and `#[cold]` slow paths.
- The body sets `is_production`, formats the label, moves both strings, runs the assertion and builds the tag,
  in that order. Moving the assertion after the tag gives 1,191 B.
- The drop glue of `Option<String>` must have its address taken in the codegen unit of `Tracked::call`. Here a
  `Box<dyn Any>` constructor in the `lazy_mutex` module does that. Without it LLVM promotes the glue's argument
  before ThinLTO, and the `!range` on the promoted load folds the cleanup's None and empty tests into one `jg`.
  That gives 1,240 B with a duplicated unlock tail. In #115 the large unit presumably has such a user. The
  constructor is a build device and is not claimed as recovered code.

## Limits

- `harness/crit.rs` holds stand-ins. The state value types only the fields this payload writes. The mutex, the
  lazy object and `Tracked` model offsets and call shapes only, and `harness/chain.rs` only the Display boundary.
  All names are inferred.
- `0x15ebba0`/`0x15433a0` (the `&str` and `String` Display functions) and the panic Location `0x63fc1e8` are
  listed as `unchecked_data`. Bodies are unlinked: destinations are checked, not placed. Unwind tables are not
  compared. `src/node115-base` is unchanged. No gate changes. `0x1544b00`, the configure body `0x150ad00`
  (1,541 B), the handler `0x1509b70`, the sink `0x150b310` and the lookup `0x1562670` remain unmatched.

## Reproduce

    p=research/work-items/RE-001-i3906-dec24-crit-msg-payload
    python3 -B $p/verify.py --self-test --rebuild        (about 10 seconds)
    python3 -m unittest tests/test_foundation_i3906_dec24_crit_msg_payload_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE extent.
`--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output. The four
source controls must not match. `offline.log` is one run. `verify.py` reuses the shared checks of
RE-005-node115-serialization-vec-writer-twins/fde_packet.py and the structure of RE-009-i3910-storage-dec24-range-scan.
