# RE-001 / #3906: foundation lower half, wave 9

Four functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Every rebuilt
function has the size of the whole FDE and equals it in all 2,705 bytes outside 112 operands (2,713 of 3,153 bytes are
raw-equal).

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x1506840` | 434 | 362 | `enable_log` of `base/src/log/state.rs` |
| `0x2ad5280` | 890 | 774 | starts the "gossip connection listener" worker |
| `0x2ad5600` | 883 | 767 | starts the "validator connection listener" worker |
| `0x15ebfa0` | 946 | 810 | watcher in `base/src/lu.rs`: reports the end of a supervised worker, waits 20 s, exits |

## What the matches show

- `enable_log` takes an optional options record and fills in defaults (period 10, one flag from the cell `0x64f01b0`).
  It changes the state behind `LOG_STATE` and reports "enable_log not applied" at most as often as the occurrence
  counter allows.
- The two listener starts are one generic function with the node kind as its last parameter. The shared handles are
  cloned with struct-update syntax (`..*self`): the two plain fields are copied after the four `Arc` pointers are
  stored. `derive(Clone)` loads them earlier.
- The two starts differ only in where the compiler keeps the state handle during unwinding. The gossip one matches when
  the crate has several codegen units and the validator one when it has a single unit, so the harness builds the same
  file as `conn` and `conn_one`. That is a build device, not a claim about the node's crates.
- The watcher copies the program name from a `LazyLock<String>` at `0x64f0190`. The timestamp is a named local.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is executed or linked.
- 85 of 112 operands are proven. The panic locations are the node's (`lu.rs:215:36`, `lu.rs:260:46`); blank lines in
  `lu.rs` keep them there.
- 27 are not. Most lead to code that depends on types the harness only models: the drops of the connection worker, its
  request, stream and handles, and the vtables. The others are stand-ins (`launch` for `0x15d6730`, `stop` for
  `0x15d6070`, the lock wrapper, the occurrence counter and two one-time initializers) or library functions whose
  compiled size differs from the node's (`Utc::now`, the one-shot receiver, the date formatter).
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

## Not matched

The thread monitor `0x15ec360` is still unequal (889 against 890 bytes). The node tests `is_finished` at the bottom of
the loop, this build at the top, and it reaches `panic_message` through the GOT where the node calls it directly. No
window is claimed.

Names are inferred. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.
