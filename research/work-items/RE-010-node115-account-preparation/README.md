# RE-010 · Account preparation for vault, stake and split requests

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested working tree over `043140db1f03cf49f10d462436a5f385ad28abb3`.
Independent MIT implementation in src/action-dispatch/src/{account_preparation,
account_preparation/tests,account_windows,lib,outcome,outcome/user}.rs and
tests/outcome_handlers.rs. The question is what happens between the two
keyed windows and the saved handler result in arms 7, 44, 62, 79 and 91.

## Calls and values

* At 0x2bdd8c9, 0x283c6c1 and 0x2c6bc32 the descriptor starts with
  zero. At 0x283bea7 it starts with two. The calls at 0x2c3c8e7
  and 0x2c39bcb select DEX 0, reading its token at row +0x58.
  0x2c6bcf0 and 0x2c391cb use spot with the staking token and
  split quote respectively. In all five cases the last argument
  is one exactly for class four. These are the inputs to the new
  Admission::resume_account continuation. Call it once for a wrapped
  request on the same state that produced the HandlerCall.
* 0x2a88b92 calls 0x2a84e60 with ecx zero. Class four expands the
  token set only on a hit at +0x6c8. The first collection at 0x22b2120
  filters on the value's +0x48 word (ring row +0x50). 0x22b2450
  collects **all** keys. 0x2a85070 and 0x2a850d0 snapshot DEX +0x50
  in order. Each index selects a live +0x58 at 0x2a85174. A match
  calls 0x2a83ef0 toward spot. The all-token route then restores
  every second-collection key through 0x2a88380.
* At 0x2a857c0 all indices go to group two for these callers.
  0x2a85d60 computes signed availability again for each matching
  DEX. Positive shortfall or a nonempty position row triggers an
  attempt, including a possible zero limit. On the expanded path
  the first such attempt per token calls 0x2a84990 with descriptor
  two and flags 2, 3. After the group, 0x2a85fb1..0x2a86c71 performs
  the corresponding restoration inline. Failed or partial moves
  affect the vector returned to 0x2a88b97, which drops it.
* 0x2a84990 with descriptor zero requests mode 3 for a present BLP
  token. With descriptor two it additionally requests mode 0 when
  the second half's +8 is zero. 0x2a88380 first moves toward spot,
  then requests mode 2 and, if the first half's +8 is zero, mode 1.
  0x369b360 looks those words up after the first operation and treats
  absence as zero. The numeric modes and BLP name follow the observed
  arguments and RE-008-blp-mode-call-115. Both operations can fail
  independently. Their error values are dropped.
* 0x2a83ef0 increments exchange +0xab0 and the keyed +0x38 at
  +0x9b0 with saturation **before** same-endpoint and vault exits.
  The latter probes exchange +0xa18. A spot source gives
  floor(saturating_sub(total, hold) / 100). A named destination
  limits it to positive signed headroom at +0x488 less +0x4a8.
  The optional shortfall limit applies last. A DEX source uses
  positive availability. 0x447c3b0 calls 0x3beb980 in mode 4 with
  the DEX +0x509 byte. It subtracts the nonnegative second word,
  then the truncating binary64 product of the +0xa8 row baseline
  (+0x48) and 1.01. Both subtractions saturate. The eight users at
  0x421a520 bypass the product. The +0x20 position count determines
  the additional flag. The emitted transfers have one DEX leg only.
* The saved result survives restoration even after inner rejection.
  0x2c3959c and 0x2c39664 decrement the +0x58 depth on both direct
  and wrapped splits. The earlier user-outcome projection retained
  the increment. Saturating increment then decrement at the maximum
  leaves MAX-1. This corrects the old persistent count expectation.

## Checks and limits

Python 3.14.10, Capstone 5.0.7 and rustc 1.95.0 on Linux x86-64.
From repository root, with the local crate cache and target directories
under ignored work/ for the dispatch checks, run

```sh
e=research/work-items/RE-010-node115-account-preparation
python3 -B "$e/verify.py"
python3 -B "$e/moves.py"
for prior in vault-dispatch staking-deposits user-outcome; do
    python3 -B "research/work-items/RE-010-node115-$prior/verify.py"
done
m=src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
cargo test --offline --locked --manifest-path "$m" --lib account_preparation
cargo test --offline --locked --manifest-path "$m"
cargo test --offline --locked --release --manifest-path "$m"
for c in vaults node115-quantity-source clearinghouse node115-modify-window-admission node115-staking l1-shared action-wire exchange; do
    cargo test --offline --locked --manifest-path "src/$c/Cargo.toml"
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

verify.log records complete decode and digests for 56 FDEs and detection
of 2,790 instruction, five switch, 12 relative slot and 20 data changes.
moves.log records 1,897,084 steps in the repository's offline Python
instruction interpreter. The TSV contains 768 inputs and observed traces
of risk reads, BLP modes, transfer direction and amount, an inner marker
and both final counters. Changing any of 20 selected operations changed
at least one trace or counter. The harness substitutes map entries,
allocation, external margin values, leg and BLP effects, drops and
diagnostics. Its DEX and balance inputs stay fixed across calls. It
checks the memcpy import separately. No captured code runs.

An initial 384-case check passed. Expanding to token 1 exposed a fixture
mistake in case 466. The detached nested balances only have keys 0 and
1 while the outer table can include key 2. Restricting the Rust input
to the same keys preserved the observed extra mode 1 on a miss. An
in-flight release build still expected the earlier 21 columns. The
attached debug and release runs both use all 22 columns, 211 tests
each. The integration test covers all five arms, including a fresh
stake credit from a live transfer, restoration on rejection and a
balance change during split. Also passed 12 vault, 9 quantity, 11
clearinghouse, 4 window, 46 staking, 8 shared, 66 wire, 92 exchange
and 10 local reconstructed node tests. Dependency cfg warnings remain
in the redacted logs.

Book supplies coherent, live DEX and BLP rows, margin inputs and the
effects of 0x2a82ea0 and 0x2a8bc40. The wrapped split or pending vault
withdrawal is finished inside the caller's callback. The Rust route
does not reconstruct the underlying exchange accounting, diagnostics,
allocator behavior, unrelated descriptors, DEX-to-DEX compensation or
the ecx-nonzero sweep. Missing state and invalid signed fields are
explicit input errors. This evidence adds no compiled-byte windows
and changes no acceptance gate.
