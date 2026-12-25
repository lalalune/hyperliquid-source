# RE-001 #3925: withdraw3 handler `0x5597a60` and `0x2c3edb0`

- Target: node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `vaults` (issue #3925) for `0x5597a60`, which is on its list of uncovered FDEs. `0x2c3edb0` is the same
  handler for the other state layout, called from `0x2c3bd50`, and is registered under `bridge`.
- Windows: two complete `.eh_frame` FDEs (1,498 B each) in `research/byte-windows/vaults-3925-dec24.json`.
- Result: each rebuilt post-ThinLTO function has the FDE length and is **equal outside its relocation fields**
  (raw-equal 1,439 and 1,427 of 1,498 B; 312 instructions each, all in sequence).

## Prior work

`RE-011-node115-withdraw3` established the order of the checks, the error tags and the callees of `0x2c3edb0` by
emulation. This packet takes that as its specification and adds the compiled match, and the second instance.

## Reconstruction (`harness/l/src/body.rs`)

```rust
counted(ex, |ex| {                                                          // counter at +0x58
    check_len(&req.destination, 100)?;                                      // 0x158
    check_len(&req.amount, 100)?;
    process(user, req, ex)
})
// process:
ex.limits.gate(&ex.context)?;                                               // 0x79 + flag
if ex.paused && !ex.paused_override { return Err(L1Err::WithdrawalsPaused) } // 0x28
let Some(nonce) = time.checked_mul(1000) else { return Err(L1Err::NonceOverflow) };       // 0xca
if nonce <= last_nonce(ex, user) { return Err(L1Err::NonceTooLow) }                       // 0x5d
let amount = checked_amount(&req.amount, ex)?;                              // parser error, 0x31, 0x28, 0x29
let Ok(destination) = parse_user(destination) else { return Err(L1Err::BadDestination) }; // 0xbb
execute(user, destination, &amount, nonce, ex)                              // 0x3a, then the state changes
```

`l` and `l2` compile the same body for two state layouts.

| Finding | #115 evidence (`0x5597a60`) |
| --- | --- |
| The two instances differ only in state offsets and call targets | one source body matches both |
| The amount part is a function of its own: its error is copied to registers and a stack slot before it is returned | `0x5597c6c..0x5597d40`, merged at `0x5597d50` |
| The amount or the nonce is passed on by reference. By value, two registers of that copy are swapped | `0x5597c75` `r8`, `0x5597c7a` `r9d` |
| The error of the destination parser is dropped and replaced by 0xbb | call at +0x55a, error drop glue `0x5630000` |

### Inferred, not observed

- All names, and the split into `process`, `checked_amount` and `execute`.
- Which value is passed by reference: `&amount`, `&nonce` and both give the same bytes (control 4).
- Codegen-unit placement: `i3925wv` and `i3925ww` use one codegen unit. `boundary0`, `boundary`, `boundary1`, `bulk!`
  and `other` give stand-ins their size, linkage and callers. They are harness devices, not recovered code.

### Not reconstructed

- Every callee is a stand-in and only its call shape is compared: the row lookups, `0x43099f0`, `0x46aa250`,
  `0x4524e40`, `0x446b2f0`, `0x446b3f0`, `0x1560a40`, `0x4302190`, `0x4482830`, `0x44d83f0`, the user totals and the
  error drop glue. `census.json` lists each one with its size in #115.
- The panic location (`l1/src/qtys/impl_ntl.rs:6:1`) names the original source. The harness has its own path there.

## Reproduce

From the repository root, rustc 1.95.0, offline, 0 registry packages, std only. No jemalloc is linked and nothing is run.

```sh
P=research/work-items/RE-001-i3925-vaults-withdraw3
sh $P/rebuild.sh work/wd-target          # new empty directory
python3 -B $P/packet.py --packet $P --verify
(cd $P && sha256sum -c MANIFEST.sha256)
```

`packet.py` is unchanged from `RE-001-i3925-vaults-create-vault`. `offline.log` has the output of these commands and
five controls: four break the match, one does not and is kept as a negative result. No runtime behaviour is claimed.
