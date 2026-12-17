# RE-001 #3929 — raw MessagePack keys in three configuration readers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e32cc41f15. The three empty-attribution ledger FDEs are independent
first-party field selectors. keys.rs reconstructs the application field
names and order. It uses rmp-serde's real error type. No generic decoder
or calling function receives credit here.

## Evidence

All coordinates are ELF VAs in hex. census.json records the direct calls,
RIP-relative key literals and Location resolutions. The final two calls
listed per case are alternative inputs from the same decoder.

| Component | Extent | Raw bytes | Caller sites | Key slots in order |
| --- | --- | ---: | --- | --- |
| transport | 47614a0..4761569 | 201 | 47621e9, 476239c | bucket_limit_mult_threshold |
| node-runtime | 4811c40..4811d1f | 223 | 49ef174, 49ef284 | enabled, ip_to_override_index |
| consensus | 483c4a0..483c5b7 | 279 | 4aef324, 4aef456 | dry_run, latency_ema_jail_threshold |

* The previously reconstructed IP limiter AlertConfig reader 47735e0
  calls 4761d30 at 477387a. That decoder references 7e13ab twice in
  missing/duplicate field handling. See RE-012-node115-ip-config-reader.
* 4fbb6ff loads 649f950 (node/src/connections.rs line 169 column 45)
  before calling 57d2c90. That tracker calls 50db930, which calls 49eea80.
  Its key diagnostics reference 90fd23 and 90fd2a.
* 5a71e3d loads 64b8cf0 (node/src/consensus/heartbeat_tracker.rs line
  208 column 39) before calling 57d37c0. That tracker calls 50dce20,
  which calls 4aeedc0. Its key diagnostics reference 911311 and 911318.

The observed byte ABI writes tag 9 at output +0 and the selected index at
+1. The last index is the unknown-key slot (1 or 2). The role and module
names are inferred from keys and caller chains. Unknown-key handling
after selection and all field values remain outside this comparison.

## Implementation and comparison

The length producer matters. At 476219e, 49ef138 and 4aef2e1, the first
path copies a length through r13d or ebp. The other paths write edx at
476237c, 49ef268 and 4aef436. This bounds the incoming length to 32 bits.
The model's visit wrapper supplies that bound. The wrapper is excluded.
Without the bound, the two multi-key functions compare the short length
using rdx instead of edx and grow to 224 and 280 bytes. To repeat this
negative control after building the dependency as below, use

```sh
sed 's/if raw.len() > u32::MAX as usize/if false/' "$D/keys.rs" >work/unbounded.rs
rustc +1.95.0 --edition=2021 -O -C overflow-checks=on --crate-type=lib --emit=obj \
  --extern rmp_serde="$(ls work/keydeps/release/deps/librmp_serde-*.rlib)" \
  -L dependency=work/keydeps/release/deps work/unbounded.rs -o work/unbounded.o
nm -S --radix=d work/unbounded.o | grep 6decode
```

Two fresh builds reproduce all three complete compiler symbols and
703/703 raw bytes, zero relocations, normalization or shared extents.
The leaf bodies contain no calls or vtable loads. The verifier checks
.eh_frame extents, ledger membership, direct caller edges and diagnostics.
A changed first byte and a truncated body both fail. Rust tests exercise
every key, all single-byte 0xff substitutions, empty, short and overlong
inputs. Only independently compiled tests run. No node or visor execution.

## Reproduce

Python 3.12.3, pyelftools 0.33, rustc 1.95.0 (59807616e, LLVM 22.1.2).
Run from the repository root. The existing locked manifest supplies
vendored rmp-serde 1.3.0. Only its package and dependencies are built.

```sh
D=research/work-items/RE-001-node115-config-byte-keys
mkdir -p work
CARGO_TARGET_DIR=$PWD/work/keydeps cargo +1.95.0 build --locked --release --offline -j 4 \
  --manifest-path src/node115-risk-question-rmp/Cargo.toml -p rmp-serde
python3 "$D/census.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

census.py uses the same rustc flags as the control on keys.rs. It compares
two isolated builds against bodies.bin and census.json. Regeneration uses
--write. This packet adds caller chains and key evidence without new byte credit.
The transport reader 47614a0 was independently registered via
node115-xcopy-47614a0 in 166a594cb0. Its key and caller evidence is
retained here without duplicate registration. The consensus reader 483c4a0
is also covered by node115-fp-i3908-p02a-483c4a0. Main also registered
4811c40 as node115-xcopy-4811c40 from the 1839920 selector. Its two
call sites here establish the use of that copy in the connections path. The outer readers, error handling, provenance of the original derive,
unwind programs and whole-component identity remain open. No gate
requested. Next compare the two byte-input paths in 49eea80 and 4aeedc0.
