# RE-002 #3929 · REVM RETURN and SELFBALANCE

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope

Five complete FDEs agree on all 429 bytes outside five unresolved
four-byte compiler relocation fields, or 429 of 449 raw bytes.
No complete FDE is byte-exact. The [compiler bytes](bodies.bin)
remain unchanged, including each zero field. The [records](records.json)
bind offsets, lengths, hashes, relocation lists and comparison results.
The [local record](local.json) retains object, library and section identity.

| Opcode | Node entry | Compiler inputs | Raw | Unresolved |
| --- | --- | --- | --- | --- |
| RETURN | `0x2999560` | CacheDB, boxed | 13/17 | PLT32 at +13 |
| RETURN | `0x4335960` | EmptyDB, boxed | 13/17 | PLT32 at +13 |
| RETURN | `0x546c1b0` | EmptyDB, borrowed | 13/17 | PLT32 at +13 |
| SELFBALANCE | `0x432ed00` | EmptyDB, boxed | 195/199 | GOTPCREL at +72 |
| SELFBALANCE | `0x4f026b0` | EmptyDB, borrowed | 195/199 | GOTPCREL at +72 |

The [probe](probe.rs) uses the public revm-interpreter 41.0.0
instruction table with revm-context 41.0.0. Each of the five compiler
symbols is distinct. The EmptyDB probes parameterize a forwarding
LocalContextTr implementation over Box or a mutable reference.
The CacheDB probe uses a Box and changes the database type.
Assignment of otherwise identical compiler copies to tables is
interchangeable. The private database and host types remain unknown.

## Evidence and limits

The [checker](compare.py) uses the [control table reader](../RE-002-node115-tokio-revm-control-raw/compare.py)
to locate all five 256-entry tables via 64 complete PUSH, DUP and
SWAP opcodes each. Each table has four independent source-position
matches and complete ORIGIN, GASPRICE and CHAINID matches.
The selected opcode points to a unique FDE within each table.

The stock inline local context puts gas parameters at host offset
`0x270`. Both indirections move them to `0x250`, in agreement
with the [earlier configuration layout](../RE-002-node115-revm-chainid-layout/).
Compiler-emitted layout constants record offsets. The probe supplies no
padding, numeric displacements, linker operands or node data. The
stock inline RETURN misses literal byte 3. The three
[previous REVERT comparisons](../RE-002-i11389-revm-lazy-opcodes/)
reproduce with either indirection. RETURN and REVERT converge on
the same destination per table group. The observed helpers at
`0x29990c0`, `0x43354c0` and `0x546bd10` have lengths 1057, 1058
and 1058 against the compiler's 565-byte return_inner.

With EmptyDB and the indirect local state, enabling the public
revm-context memory_limit feature moves the journal from `0x268`
to `0x270`. The full dev feature set moves it to `0x278`.
Both alternate builds miss SELFBALANCE bytes 48 and 55.
CacheDB produces 196 bytes against 199. The two new observations
use slots `0x64ea6d0` and `0x64e6d58`, both pointing to
`0x4323870` of length 1696 against the compiler's 1477-byte
load_account_mut_optional. The earlier same-extent candidates
`0x2990f10` and `0x2990e40` also agree outside the field with
the EmptyDB layout, but the former uses another callee at
`0x5463980` of length 1546. Those two candidates and the
three REVERT rows are reference checks only. No helper, slot,
previous owner, private build, feature choice or exact dependency
version receives credit from these comparisons.

## Offline replay

Use rustc 1.95.0, GNU readelf, Python 3.11+, pyelftools 0.33,
Capstone 5.0.7 and the offline Cargo cache. The two independent
build directories in the [run log](offline.log) share prebuilt
Wave 6 library inputs. To regenerate those inputs first, run
the following command or supply the existing release/deps path
as d. Published [REVM](REVM-LICENSE-MIT) and [Rust](RUST-LICENSE-MIT)
code retains its upstream terms.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-host-dispatch
h=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep
b=$(mktemp -d "$PWD/work/revm-host.XXXXXXXX")
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --release --offline \
  --manifest-path "$h/Cargo.toml" --target-dir "$b/wave6"
d=$b/wave6/release/deps
c=${CARGO_HOME:-"$HOME/.cargo"}/registry/cache/index.crates.io-1949cf8c6b5b557f
for k in first second; do
  python3 -B "$p/build.py" --deps "$d" --archive "$c/revm-context-41.0.0.crate" \
    --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The build checks the Wave 6 lock, archive and Cargo fingerprints.
Each ordinary replay reconstructs and checks every body, control
and comparison. Add `--strict-local` to compare.py with the same
Wave 6 artifacts to require identical local build hashes as well.
