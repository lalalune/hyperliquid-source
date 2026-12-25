# RE-012 #11358: #115's `multi_sig_tracker` (Exchange field 35) in more detail, and loaded into `MultiSigUsers`

- Component ID: ABCI state (`src/node115-abci/src/state/state_trackers.rs`)
  and node runtime (`src/hl-node/src/abci_state_file.rs`,
  `src/hl-node/src/multi_sig_users.rs`), issue #11358, remaining-work step
  "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: field 35 values that
  [`RE-012-i11358-state-file-trackers`](../RE-012-i11358-state-file-trackers/README.md)
  does not interpret: address text (prefix, case, whitespace, bad digits,
  UTF-8), the second member name `authorized_users`, repeated keys, and maps
  of 2 to 100 rows on both sides of the 64-row switch. Excluded: the Exchange
  sequence (array record) readers, the `expected ...` text of errors, the
  rmp_serde depth budget, and byte identity of any function.

Independent of that packet's harness: [`emulate.py`](emulate.py) builds on the
guards packet's one-entry-map reader. Its records use the trackers packet's
result format, so both are checked against the same Rust reader. Static only:
the target was not executed. No #115 state file was used (a real one needs a
paid dataset sync, which is not authorized).

## Observed in the target

1. Jump table `0x655820` sends index 35 to arm `0x2fd7d0a`. The arm tests the
   field's presence qword (`rsp+0x240` against `rsp+0xb0`), then calls the
   `MultiSigTracker` reader `0x33c1930` with `rdi = rsp+0xb38`, `rsi = r13`,
   `edx = 0` (`0x2fd7d2d`). The result's dword at `rsp+0xb38` is 1 for an
   error; the 32-byte value is copied to `rsp+0x240` (and `rsp+0x980`).
   `0x33c1930` is `struct MultiSigTracker with 1 element`
   (`RE-001-node115-decoder-type-names`).
2. Its one field is read by the map visitor `0x374c9f0`: each key by
   `0x2f660a0` with the 4-byte type name `User` (`0x45a0ec`, `mov ecx, 4` at
   `0x374cac8`), each value by `0x33a5080` (`struct MultiSigSigners with 2
   elements`). The rows (0x38 bytes: key at +0, `MultiSigSigners` at +0x18)
   are collected and passed to `0x3cb99e0` (`0x374ccd2`).
3. `0x3cb99e0` sorts the rows by key (insertion sort `0x4371a50` below 0x15
   rows, through `memcmp` of 20 bytes; otherwise the slot `0x64e8438`), and
   a key equal to its neighbour returns the error that `0x374c9f0` turns into
   `duplicate key` (`0x79dce8`, `0x374ced0`). 64 rows or fewer
   (`cmp r15, 0x40` at `0x3cb9b6a`) stay a sorted vector `{cap, ptr, 0, len}`
   (`0x4566d50`); more are built into a B-tree (`0x3881a80`), tagged
   `0x8000000000000000` in the first qword. Both were decoded for every
   accepted value and hold the same rows.
4. Interpreting `0x2fd7260` on 276 encodings (93 accepted):
   - `MultiSigTracker` and `MultiSigSigners` follow the guards packet's struct
     rules (map, array, or bin whose bytes are the elements; names or
     unsigned indices as keys; unknown keys skipped; `duplicate field`,
     `missing field`, `invalid length n`, rmp_serde tag 4 for a longer array).
     `MultiSigSigners` also takes the key `authorized_users` for
     `authorizedUsers`: its field visitor in `0x33a5080` compares a 16-byte
     key with that text (`pcmpeqb` at `0x33a58f8`, text `0x453fa0`) and
     gives field 0 (`0x33a590f`), as for `authorizedUsers`. Both keys
     together are `duplicate field authorizedUsers`.
     Missing fields are reported `authorizedUsers` first.
   - `user_to_multi_sig_signers`: a map, or a sequence of 2-element arrays
     (`[]`, `[key]` are `invalid length 0/1`, a third element is tag 4 with 2),
     or a bin whose bytes are such elements (an empty bin is an empty map).
   - `User`: a str is UTF-8 checked first, then an optional lower-case `0x`
     is dropped and exactly 40 bytes must remain (`invalid length n` with the
     byte count left). In those 40 bytes, space, tab, LF and CR are passed
     over; every other byte must be a hex digit of either case, else
     `invalid hex character: c, at i` (`0x439e23`, `c` the byte as a char,
     `i` its index in the whole text). Digits fill the 20 bytes in pairs; an
     unpaired last digit is dropped and bytes not reached stay 0. A bin must
     have 20 bytes. An array is read element by element as u8 (all of them),
     then must have 20. An ext is `invalid type` Bytes.
   - `authorizedUsers`: a sequence of `User` (repeats collapse into the set)
     or a bin whose bytes are elements.
   - `threshold`: the unsigned rule of the scalars packet.
   - Nothing else is checked: an empty set, a threshold of 0 or above the
     member count, and 12 members are accepted.

## Inferred

- `MultiSigSigners` is serde-derived with `#[serde(rename = "authorizedUsers",
  alias = "authorized_users")]`. The whitespace rule matches a hex decoder
  that skips ASCII whitespace; which crate was not identified.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence readers, the
depth budget of nested values, the B-tree node layout beyond what decoding the
interpreted result needed, and the other Exchange child codecs.

## Implementation

- Correction to `node115_abci::state::state_trackers`: `MultiSigSigners` takes
  the alias `authorized_users`. Before it, main refused a map with only that
  name (`missing field authorizedUsers`) and accepted one with both names. Main's
  reader gave the same result as #115 for the other 274 records. No new dependency,
  no lockfile change.
- `src/node115-abci/tests/state_multi_sig_tracker.rs` reads every row of
  `records.tsv` with `Trackers::set(35, ..)`.
- `hl_node::multi_sig_users::MultiSigUsers::from_state` loads the tracker
  without the checks of `convertToMultiSigUser`, as #115 reads it.
  `hl-node check-reachability <file>.rmp` now ends its summary with
  `multi_sig_users=N`, `absent`, or `unread` (a tracker field refused). It
  still exits 4, because the other codecs are not reconstructed.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the
  jump-table entry, the arm's bytes up to its call, eight call sites of the
  reader chain, the `User` name, the `duplicate key` text and the size switch;
  reruns all 276 interpretations and requires [records.tsv](records.tsv) to
  equal them. Five controls are each caught: the arm's call moved by one byte,
  the duplicate branch `jne` -> `je`, the key `multi_sig_trackeR`, the size
  switch 0x40 -> 0x01 (a 2-row value then comes back as a B-tree), and an
  edited records row. Removing the alias from `state_trackers.rs` makes the Rust
  test fail on exactly the two `authorized_users` rows.
- Interpreter changes in [`emulate.py`](emulate.py): `0x33c1930` marked as an
  own-result reader, a bump allocator for the jemalloc slots, memcpy/memmove
  and the register-loaded memcmp, and `psllq xmm, imm8` at `0x374cbe6`.
- Test results: see [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-multi-sig-tracker
python3 -B $p/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_multi_sig_tracker --test state_trackers
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib multi_sig
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change.
