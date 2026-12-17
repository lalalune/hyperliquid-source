# RE-010 #3919 · Exchange size before the first perpetual fill

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which equality cases preserve the maker status and the live taker size?
The [parent](../README.md) reaches an opposing order. Main lacked this
decision between entry and an approved fill. Reviewed the proposed sizing
logic at `7adac285933c50483f273e3400e0e67514ae64f7` via git show only.
[tests.log](tests.log) identifies the base revisions and Rust inputs.

## Observations in static.log

ELF VAs, selected instructions with original bytes and relocations.
The call at 0x23ecf75 enters 0x23f5460 with R9 from rsp+0x1d8.
The caller reads the byte at result +0x2a0 immediately on return.
The callee initializes that byte to 3, +0x298 to R9 and +0x278 to
2^63 + 27 relative to rsp+0x890. The no-fill exit copies 0x2a8 bytes
with tag 2. Zero R9 takes precedence over the 16+4 byte equality
check. Equality or two positive 0x421a520 results select byte 2.

Maker +0xc0 gates the 0x44895f0 lookup. At 0x23f55ff the zero flag
and signed <= 0 predicate XOR taker +0x74 allow only positive with
side 0 or negative with side 1. Other cases select byte 1. NEG/CMOVS
at 0x23f5839 preserves the high bit for INT64_MIN. For magnitude P,
maker +0xe0 M and remaining R, both unsigned tests must pass to set
byte 1 on the continuing path. min(P,M) < R and P < M reduce to
P < min(M,R). Equality leaves byte 3. The zero test at 0x23f5640
precedes the first fee call.

Role bytes 0 then 1 and inverted then original side accompany the fee
and [trade limit](../../RE-010-node115-exchange-perp-trade-limits/README.md)
queries. At 0x23f571a JAE keeps the candidate. A smaller RAX sets
byte 0 even after byte 1, and zero skips the taker. At 0x23f57fc
JAE preserves +0x298 even when the maker bound was smaller than R.
Otherwise +0x298 becomes RAX. CMP RDX,RCX and SBB subtract the borrow
from -23 before adding 2^63 + 27. Thus for a maker bound of 7 and
taker RAX of 4, RDX of 6 gives reason 3 and 7 gives reason 4.
Both reach 0x23f5882 with RCX equal to 4. Zero RAX retains the
reason on the no-fill exit.

## Interpretation and limits

`src/exchange/src/perp_match_size.rs` models one already eligible
pair. The signed lookup result and both limit pairs are inputs.
Zero fill denotes the early exit. The high-bit case tests arithmetic
only, with no claim of reachability from a valid order. The adjacent
integration test uses the exported Rust module. Only the mutation
controls include a temporary copy of the source by path. No live fee computation, timed copies, diagnostics,
settlement, complete function comparison, normalization or gate claim.
Next connect the limits to the caller's fee and account state.

## Offline reproduction from repository root

The default rustup selection of 1.95.0 attempted synchronization and
failed creating a temporary file under /usr/local/rustup/tmp. The
installed stable 1.97.1 worked with the locked dependencies. No
toolchain installation or captured execution. Use a clean target
directory for unambiguous dependency selection.

```sh
p=research/work-items/RE-010-node115-exchange-perp-match-entry/match-size-3919
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$PWD/work/match3919/target"
make index fde-index
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/static.sh" | diff - "$p/static.log"
rustfmt --edition 2021 --check src/exchange/{src,tests}/perp_match_size.rs
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test perp_match_size
bash "$p/negative.sh"
```

The same Cargo selection was absent before. Four tests passed after.
Each of four independent changes from strict to inclusive comparison
in ignored copies failed exactly one test. negative.log retains the
actual and expected values. Test timing and thread order can vary.
