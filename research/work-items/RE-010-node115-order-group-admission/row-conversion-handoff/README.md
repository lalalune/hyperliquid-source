# RE-006 #3915 · Conversion, failure forwarding and singleton return

Orderbook, node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `995e1fd02d7897b2e3bcf67dd0df4e82ba047d32`. See the parent for
prepared group rules and ../prepared-result for successful result stores.

## Evidence

Change types: non-ui

Proof of change: The base accepts already converted rows and retains only
status on failure. The Rust conversion module now traverses the input,
stops on the first terminator or conversion failure, and passes only
successful rows to finish. A failed second conversion discards the prefix
and returns one full failure record before the bid cap is considered.
The three later checks can also supply the failure body. Local statuses
never pick up an earlier helper's payload.

Observed half-open ELF VA ranges within the two readelf FDEs in offline.log

* 0x59316ff..0x593174c selects the parameter at +84 as a
  u32 only for mode 3, otherwise zero. The end pointer uses the entire
  56-byte-stride slice, including rows beyond any terminator.
* 0x59317e0..0x593192c advances output by 72 and input by 56. Input +54
  equal to 2 branches to 0x59319c3 before conversion. The 56-byte temporary
  and 20-byte key go to 0x517b760. Status 0x1a2 selects result [8,80).
* 0x593192c..0x5931993 forwards the precheck error. 0x5931b38..0x5931bdb
  routes conversion errors via overlapping temporary stores. The final
  two bytes of the +0x120 store duplicate the start of the +0x12e store.
* 0x5931ec7, 0x593209d and 0x593219c save the 110 following bytes across
  different cleanup edges. The common 0x5932220..0x593228d writes BX,
  six bytes, three qwords and five vectors. This does not give meanings
  to inactive bytes of locally constructed errors.
* 0x5565181 calls this consumer of raw rows. On failure 0x556555e copies
  the result to scratch and requests 112 bytes. 0x55659cf..0x5565a38 reads
  from the original result and stores seven vectors, returning descriptor
  [1, pointer, 1]. The singleton in Rust models the logical ownership.

Test results: [offline.log](offline.log) records tool versions, source
hashes, ten tests per profile, Clippy, raw instructions and controls.
replay.py follows static byte labels through selected moves including the
low eight bytes of scalar MOVSD. All five paths preserve 112/112 labels.
560 dropped labels and six re-decoded store displacement mutations fail
comparison. The earlier success replay still passes all 32 images.

Runtime logs: [offline.log](offline.log). Run from repository root

```sh
p=research/work-items/RE-010-node115-order-group-admission
c=src/node115-order-group-admission
readelf -wf artifacts/node/115/hl-node | grep -E 'pc=0*(59316a0|55650b0)'
python3 "$p/row-conversion-handoff/replay.py"
python3 "$p/prepared-result/replay.py"
cargo test --offline --locked --manifest-path "$c/Cargo.toml"
cargo test --offline --locked --release --manifest-path "$c/Cargo.toml"
cargo clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
```

## Limits

The trace assumes valid register bases, SysV callee saves across cleanup
and successful allocation. Static dataflow and synthetic Rust fixtures
only. No native execution. Full initialized helper images are fixture
inputs. Local errors and checks without payloads project status only.
The original Cargo.lock remains unchanged. No two-build or compiled
identity comparison, masks, relocation closure, registration or gate.
Next resolve the 0x517b760 success fields that feed +25, +40 and +48
in prepared rows against the existing exchange-perp-orders evidence.
