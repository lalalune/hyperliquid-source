# RE-007-node115-exchange-user-state-snapshot: user state snapshot twins 0x55a22c0 / 0x55a2550 (partial, unmatched same-extent candidates)

Status: **partial**. Two node 115 functions, 655 B each (complete .eh_frame FDEs 0x55a22c0..0x55a254f and
0x55a2550..0x55a27df, identical apart from rip-relative and call displacements), are rebuilt from one source at the
same length with the same 12 relocation fields. Outside relocations **11 bytes differ** in each, at offsets
12, 300, 301, 422, 430, 438, 439, 446, 564, 591 and 601: the frame is 0x130 B in the rebuild against 0x110 B in node
115 (so four stack offsets move), and the Ok test after `bole_value` is `cmp byte [rsp+0x20],1; jne` where node
115 has `cmp byte [rsp+0x20],0; je` (same branch, other predicate). Both are registered as unmatched same-extent
candidates under component exchange, not as matches. All numbers are in [offline.log](offline.log).

Target: `artifacts/node/115/hl-node`, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static
analysis only; the captured binary was never run.

## Observations (from node 115)
- Arguments: out (rdi), state (rsi), user (rdx, &[u8; 20]). The user is copied to the stack (16 + 4 bytes) and passed
  to GOT slot 0x64e6498 = 0x369a210 (users.get, 434 B) with state+0x670; the result is a reference.
- The referenced record is 0x38 bytes: an L1Map at +0 (i64::MIN in word 0 selects the BTreeMap form; else a VecDeque
  of 40-byte pairs) and 24 bytes at +0x20..+0x38, read before the map is cloned. BTreeMap form: len 0 gives an empty
  map, else `root.unwrap()` (unwrap_failed through GOT 0x64df830) and clone_subtree 0x522eeb0 (971 B); VecDeque form:
  VecDeque::clone 0x5853850 (920 B).
- Then direct call 0x5494720 (bole_value, 2387 B) with (&clone, state+0x6c8, state+0x90, false). Err: out word 0 =
  0x8000000000000001 (niche after the BTreeMap form), error byte at +8, then the clone is dropped (VecDeque buffer
  through sdallocx with cap*40, or the BTreeMap IntoIter loop over dying_next 0x51e06d0, a shared body with 172 call
  sites). Ok: GOT 0x64e71a0 = 0x4215880 (net_balance, 190 B) with (&48-byte value, user); out = (clone, i64 at +0x38).
- The LSDA has one cleanup range over both the bole_value and net_balance calls, landing on drop_in_place of the
  record (0x5636db0, 171 B) and _Unwind_Resume, plus a panic_in_cleanup terminate entry: both callees can unwind.
- Callers: 0x55a22c0 from 0x54b2616 (FDE 0x54a9c70, 51,762 B), 0x55749b5 and 0x55a0641; 0x55a2550 from 0x54bec28
  (FDE 0x54b66b0, 50,232 B), 0x5574015 and 0x55a0431. Each caller also calls the matching mark_negative twin
  (0x55a1de0 resp. 0x55a2050) and passes &[0xbb; 20] as the user at the first site.
- Owner: owners.tsv.gz (RE-001-node115-function-owners) gives lead sysroot:alloc from the BTreeMap unwrap Location
  only. The two large callers are component:exchange there, and the callees are first-party (users.get,
  bole_value, net_balance), so the windows are filed under exchange. This attribution is an inference from callers.

## Inferences (probe/l1/src/lib.rs, stand-in names and types)
- `fn snapshot<X: Exchange>(st: &X, user: &User) -> Result<(UserState, i64), E>`, one monomorph per state
  layout (StA, StB); the two node functions are the two instances. Assigning 0x55a22c0 to the StA instance follows
  the caller pairing with 0x55a1de0 only; the bodies are identical, so the comparison does not depend on it.
- The record is built field by field inside a block (`let tail = s.tail; let moves = s.moves.clone();`). With
  `s.clone()` (derive Clone, control `--cfg derive_clone`) the stack slots are laid out differently and only 161
  of 655 bytes are raw equal (sweep.py, offline.log); the block form gives 605.
- bole_value must be crate-internal with its address taken (direct call, no argument promotion), and both stubs
  must be able to unwind (else no cleanup pad: 628 B). Extra BTreeMap IntoIter users (`sinks`) keep dying_next out of
  line as in node 115; without them (control `--cfg no_sinks`) the body is 517 B. Without unwinding stubs (control
  `--cfg nounwind`) it is 628 B. All three controls are rebuilt by sweep.py (offline.log).

## Unknowns
- What gives node 115 the 0x110-byte frame and the `cmp 0; je` form. Tried without effect: match / if-let / let-else /
  map / map_err forms of the `?`, a 256-variant error, bole_value in its own module, other tail field shapes and
  scopes. These lab attempts are not reproduced by a committed script and carry no numbers here.
- Real names and types of the record, the map values and the error.

## Reproduce

    d=research/work-items/RE-007-node115-exchange-user-state-snapshot
    python3 -B "$d"/verify.py --rebuild
    python3 -B "$d"/sweep.py
    python3 tests/test_exchange_user_state_snapshot_115.py
    (cd "$d" && sha256sum -c MANIFEST.sha256)

verify.py is the generic verifier of RE-007-node115-hip3-order-check (unchanged); it builds the probe with
rustc 1.95.0 (release, codegen-units 16, ThinLTO, jemalloc from vendored sources), requires the same bodies, checks
that each window differs outside relocations at exactly the listed offsets, rejects every single-byte change at the
other offsets and runs the negative control.
