# RE-008 #3928: TokenDelegate ABI probe and unmatched codegen result

- Component: `staking` (issue #3928, unchecked `TokenDelegate` identity item)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source base: `140e77fef82b2e5fb66f01757be27e9db3b998ef`
- Bounded question: can an isolated, independently authored Rust front end reproduce the complete `0x2c68bb0..0x2c68e80` FDE (720 B)?
- Claim status: binary observations and a deterministic **extent mismatch**. No identity match, byte-window registration, or gate change is requested.
- Scope excluded: callee bodies, the timed twin `0x55f3d50`, whole-component ownership, data/vtable/unwind equivalence, and captured execution.

## New target-grounded observations

The target returns a 112-byte, 16-byte-aligned result with a two-byte tag and `0x1a2` success niche. Its inner call receives one 80-byte stack allocation containing the action fields at these offsets: mode 0, mode payload 8, amount 16, timestamp 24, user 36, validator 56, and chain 76. In particular, `0x2c68c61` loads the chain and `0x2c68c80` stores it at stack argument offset `0x4c`; the chain is not a separate register argument.

`verify.py` rechecks the complete FDE, these field anchors, the two direct calls, four `R_X86_64_RELATIVE` slots, and the `31557600.0` binary64 constant. The slots resolve as follows:

| Slot | Target | Role |
| --- | --- | --- |
| `0x64e7e70` | `0x3c34fd0` | delegate/undelegate ledger |
| `0x64e7e78` | `0x3c3a0b0` | validator registration time |
| `0x64e7e80` | `0x46f40b0` | per-chain exemption set |
| `0x64e7e88` | `0x3d66200` | shared cooldown deadline |

## Reproduce

From the repository root on Linux with rustc 1.95.0 and GNU binutils:

```sh
python3 -B research/work-items/RE-008-i3928-token-delegate-codegen/verify.py
(cd research/work-items/RE-008-i3928-token-delegate-codegen && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test token_delegate_deadline
```

`verify.py` compiles `candidate.rs` twice in fresh temporary directories using `--edition=2024`, `-C opt-level=3`, and `-C overflow-checks=yes`. It extracts only `.text.token_delegate`, requires identical bytes and relocation output from both builds, checks the recorded files are current, and rejects a corrupted target anchor. It never executes the captured binary or the candidate.

## Implementation and comparison

`candidate.rs` uses explicit layout stand-ins and independently authored ordinary Rust. The compile-time assertions fix the result, mode, action, and exchange offsets above. Local helpers retain the two direct calls; mutable slots retain indirect calls without assembly or machine-code transplantation.

The best measured candidate is **705 B**, 15 B shorter than the 720-B target. `records.json`, `candidate.hex`, and `candidate.disasm.txt` preserve the exact output. This is an `extent-mismatch`, not an aligned-byte comparison and not a registered candidate.

Remaining divergences are explicit:

1. The target prebuilds the native-token error before the guard; the candidate's explicit cleanup temporary is constructed after it.
2. The target widens the raw kind byte before its zero test; the candidate emits `testb` before the widening load.
3. The candidate retains GOT-plus-register indirect slot calls rather than the target's direct RIP-relative memory calls.
4. Register allocation and stack-frame size consequently remain different.

Tested alternatives that did not establish a match are not promoted as evidence of identity: `black_box` introduced a stack round-trip; consuming an `ok_or` temporary after `is_err` optimized cleanup away; private mutable slots were constant-folded; and preconstructing a named error caused a full-record error return.

## Results and limitations

- Two Linux rebuilds: byte- and relocation-identical.
- Target anchors and all four slot destinations: passed.
- Corrupted chain-packing anchor: rejected; altered source body: rejected by digest; unequal extent: excluded from registration.
- Existing `token_delegate_deadline` behavior tests remain the behavioral check; this packet does not modify that model.
- No new compared-window count and no progress-gate change.

Next question: reproduce the preconstructed guard result and direct slot-call linkage in ordinary Rust, then recheck the complete 720-B body. Only after a full relocation-qualified match should the timed twin be considered for copy registration, with every differing callee and data referent checked independently.
