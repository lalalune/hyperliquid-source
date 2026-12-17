# RE-005 · Node #115 action error argument rendering

The component is `action-wire`. Linux x86-64 `artifacts/node/115/hl-node`
has SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The working tree is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## What reaches the writer?

The [first packet](../RE-005-node115-action-signing/README.md) established
the literals, argument provenance and 97 formatter slots. Its 12,540
instruction-model comparisons stop at the calls. Here [probes.py](probes.py)
continues from Display 0x46ef710 through the template interpreter 0x1680500
and the formatters, collecting actual UTF-8 at two successful synthetic
writer methods. The methods at vtable +0x18 and +0x20 accept slices and
individual characters respectively. In particular 0x167edce writes zero
padding one character at a time. No captured executable is launched.

[rendered.tsv](rendered.tsv) retains 112-byte synthetic records and output
bytes in hex. Each top-level tag has one case, followed by 132 additional
selector and field variations. Data at synthetic address 0x600000100 is the
eight-byte UTF-8 string `Asset-Δ`. No real pointers, user state, keys, or
network actions are involved. The standard CPU model stopped on PINSRW in
six integer formatting loops. A local adapter checks the seven instruction
bytes at each site, reads the addressed word and replaces just lane one of
xmm0. The existing shared decoder is unchanged.

| Entry or slot | Observed behavior |
| --- | --- |
| 0x4228d20, 0x4228da0 | Fixed 20 bytes, lowercase 0x-prefixed hex through 0x5bb78a0, 0x5bb7fe0 and 0x5bb92e0 |
| 0x38db4d0, 0x3c4cda0 | Perp u64 and Cross or Isolated with the nested Perp at +8 |
| 0x4228de0 to 0x4304280 | u32 digits, synthetic zero jumps from 0x4304331 to 0x4304342 with no digits |
| 0x46dd820, 0x46dd620 | Unsigned byte and u64 respectively |
| 0x44dbf70, 0x4228d60 | String pointer and byte length at +8 and +16 |
| 0x46dd7f0 | Copied pointer and byte length at +0 and +8 |
| 0x3d81950 | Vector debug list of unsigned bytes |
| 0x3d526f0 | Packed date word, seconds and nanoseconds, joined by a space |
| 0x44dbec0 to 0x44e5f40 | Six bridge events at 0x7d0160 |
| 0x41c68e0 | Twelve borrow/lend entries at 0x7c639c plus selector 12 |
| 0x41c6910 to 0x41cad80 | Ten outcome entries at 0x7c6450 |
| 0x41c6930 | Two cancellation messages, selected by the first byte |
| 0x41c6920 to 0x41c9b70 | Table 0x7c63cc. Nonnegative first word selects index 2, otherwise the high bit is cleared |
| 0x44dbf20 to 0x5bd7df0 | Selected simple string arms of the Ethereum error table at 0x940e64 |

Order index 1 reads an f64 at +8. Index 2 uses a String followed by an
f64 at +24. Index 6 reads two f64 values at +8 and +16. The other 24
tested arms have constant output. Index 13 formats a static 0.01.
[The nested literals](../../../src/action-wire/src/error_display/nested.rs)
come directly from the observed messages after removing the outer literal
and suffix. Date display uses the independent `node115-date-time-display`
crate. Its safe field constructors reject invalid dates and times. Controls
include milliseconds, microseconds, nanoseconds, a leap second and year end.

## Evidence

Change types: non-ui

Proof of change: Previously tag 0 required a caller-supplied formatter.
It now renders the 20 inline bytes directly. A missing final byte is
rejected. The default renderer uses opaque addresses only as keys for a
caller-supplied resolver. No input is cast to a native pointer.

Test results: [Offline log](validation.txt) records all 550 comparisons,
including each top-level tag and 20 resolved fields, and the locked Rust
suite and Clippy. The controls cover missing data, wrong lengths, invalid
UTF-8, address overflow, truncated records and unknown nested selectors.
Reproduce from the repository root on Linux x86-64 with Python 3.14 and
Rust 1.95.0.

```sh
d=research/work-items/RE-005-node115-action-error-arguments
python3 -B "$d/probes.py"
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [validation.txt](validation.txt) contains the offline model
and Rust test outcomes. The earlier scalar test found the synthetic
zero-leverage discrepancy. The retained case checks the observed blank
field without assuming that a valid runtime record can carry zero.

## Limits

These are successful default-format examples. The 21 Ethereum arms retained
here have simple writer paths. Nested Ethereum records with payloads are
unresolved. The safe wrapper can return `None` for unsupported nested data
or malformed inputs. Other formatting flags, custom writers, failure
unwinding, every possible numeric value and the machine-code identity
of the full Display implementation remain open. No gate is requested.
