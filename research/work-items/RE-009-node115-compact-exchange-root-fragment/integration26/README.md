# RE-009 #3923 · Row 26 in the compact Exchange fragment

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At `9d47a27d8c659bb2397dcff940dcbfe58876e2c4` the ABCI API returned 12 rows,
skipping from 25 to 27. The [offline results](results.log) include the failing
order assertion and the same test after integration. The fast-forward to
`867a7af1a360764c8f41d28cfc56eeb52e8ea415` left this crate and packet unchanged.

The [static extraction](../additional-row/offline.log) reproduced byte for
byte. ELF VAs 0x4e34f66 and 0x544267f bind +0x10f8 to row 26 via pointer 41.
At 0x4d3f3b3 the visitor compares `83 3f 01` (low 32 bits) with one.
The writer's wider test at 0x5677509 does not govern this projection.
On equality the fresh quantity hashes eight bytes at +0x1100 and empty
input (0x4d3f7f0). Otherwise child 0 is omitted. Child 1 always hashes
the eight-byte marker from 0x459348 or 0x459280.

## Reproduce from repository root

Rust 1.95.0 was absent and rustup could not write its temporary directory.
Used installed stable 1.97.1 offline. No toolchain or infrastructure changes.
Use the following variables on both revisions.

```bash
p=research/work-items/RE-009-node115-compact-exchange-root-fragment
c=src/node115-abci
s=$c/src/abci_hash/compact_exchange.rs
t=$c/tests/compact_exchange_fragment.rs
a=$p/additional-row
i=$p/integration26
export RUSTUP_TOOLCHAIN=stable
w=work/integration26
mkdir -p "$w"
```

On the original base run the following. The historical probe asserts row 26
is missing, so it belongs on the base. To reproduce the failing test append
the new test block (from `#[path` onward) to the base test and rerun Cargo.

```bash
cargo test --locked --offline --manifest-path $c/Cargo.toml --target-dir work/row26 --test compact_exchange_fragment -- --test-threads=1
python3 -B "$a/replay.py" > "$w/standalone.log"
```

On the integrated revision select row 26 from the public API in a temporary
copy of the probe. Keep the Python oracle, target checks and all 390 inputs.
The two standalone mutant builds run only in the base step.

```bash
set -e
(cd "$a" && sha256sum -c MANIFEST.sha256)
bash "$a/static.sh" > "$w/offline.log"
cmp "$a/offline.log" "$w/offline.log"
mkdir -p "$w"
sed -e "s|^PACKET = .*|PACKET = Path('$w')|" \
    -e "s|^REFERENCE = .*|REFERENCE = Path('research/work-items/RE-009-node115-hash-signature-tracker-root/reference.py')|" \
    -e 's/before", before, "after isolated row 26/integrated", before, "row 26/' \
    -e '/^    source = (PACKET/,$d' "$a/replay.py" > "$w/replay.py"
echo 'main()' >> "$w/replay.py"
sed -e '/^mod row;/d' -e '/assert!(before.iter/d' \
    -e 's/let rows = .*/let rows = [before.into_iter().find(|r| r.index == 26).unwrap()];/' \
    "$a/check.rs" > "$w/check.rs"
cp "$a/row.rs" "$w/row.rs"
python3 -B "$w/replay.py" > "$w/integrated.log"
cargo test --locked --offline --manifest-path $c/Cargo.toml --target-dir work/row26 --test compact_exchange_fragment -- --test-threads=1 > "$w/after.log" 2>&1
cargo test --locked --offline --manifest-path "$c/Cargo.toml" --target-dir work/row26 > "$w/crate.log" 2>&1
rustfmt --edition 2024 --check "$s" "$t"
git diff --check
```

All 390 row structures matched the standalone Rust projection. All 390
isolated MessagePack encodings and BLAKE3 digests matched Python without
masks. The original ten-row vectors, clock, row 27 and error controls pass.
The crate had one ignored host LZ4 test. No captured code ran. Full root,
helper closure and compiled identity remain open. Next trace whether the
restore producer initializes the upper tag bits before imposing any
canonicality rule. No gate changes.

## Replay the original standalone controls after integration

The assertion in `additional-row/check.rs:12` deliberately rejects an API
that already exposes row 26. The archived log used the 11-row projection
at `915642e096846e6e41e6891b1e8e2e335051412e`, before row 27. The packet
itself was added later. To replay the two compiled negative controls from
an integrated checkout, use the current crate and packet with that single
historical projection in a temporary directory. This preserves the original
assertion, source, logs and both mutant builds.

Run from the repository root with the pinned Rust 1.95.0 toolchain. Use
the variables above and unset the stable override. The [replay excerpt](historical.log)
shows the 11-row result. The 12-row base gives the same digests. The
13-row API is checked separately above.

```bash
set -euo pipefail
unset RUSTUP_TOOLCHAIN
export RUSTUP_AUTO_INSTALL=0
h=915642e096846e6e41e6891b1e8e2e335051412e
r=$(mktemp -d "$PWD/work/row26-history.XXXXXXXX")
ref=research/work-items/RE-009-node115-hash-signature-tracker-root/reference.py
git archive HEAD "$c" "$a" "$ref" | tar -xf - -C "$r"
for dep in src/*; do
    if [[ -d $dep && $dep != "$c" ]]; then ln -s "$PWD/$dep" "$r/$dep"; fi
done
mkdir -p "$r/artifacts/node/115"
ln -s "$PWD/artifacts/node/115/hl-node" "$r/artifacts/node/115/hl-node"
git show "$h:$s" > "$r/$s"
(cd "$r" && python3 -B "$a/replay.py" > historical.log)
diff -u -I '^Linux x86_64 [0-9.]\+$' "$a/tests.log" "$r/historical.log"
```

Only the Python version banner differed in this comparison. Static replay
with GNU binutils 2.47 differed from the 2.42 log only in the two version
lines. No target bytes, operands, hashes or tree encodings were masked.
