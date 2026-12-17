# RE-010 #3925 vaults packed base stores

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 26dd5e08aec3c1a92f14868f26dd0b97db829d93. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log shows the missing packed entry point. Previously
callers had to flatten both stores and decode every row. In
src/vaults/src/amount.rs convert_base_store now streams the existing
BaseFallback tree or ring in logical order and indexes 12-word value records.
The slice entry still uses the same accumulation rules.

Runtime logs: target.log records tool and source identities, ELF VA FDEs,
RELATIVE slots and disassembly. See ../slot-callers.tsv for 0x44a949d.
The caller sets both flags to one. 0x3beba23 reads start at +72.
Ring stride 72 includes an eight-byte key. Tree traversal at 0x37c5ba0
keeps keys separate from the 64-byte payloads. 0x3bebb89 reads +32 after
scaling the reduced key by 96. 0x448b800 consumes the low and high dwords
of payload word zero as tag and divisor, signed offset at +8 and signed
multiplier at +16. Precision at +56 does not affect this mode.

Test results: after.log compares four accumulators and two event counts
on 862 returns and the stop classes on 228 failures including 100 pairs
of bounds arguments. Both builds agree on 1090/1090. Flipping the low
divisor bit in the first payload changed 381 results per build. The replay
reads words back from synthetic target memory including unused poison.
suite.log records 21 vault tests per profile and action-dispatch passing.
Exchange rejected its lockfile before compilation. The initial make verify
passed and make catalogue-check reported stale shared README.md.

## Reproduce

Root commands with packet present. Run the standalone probe compile on
base for before.log. Default linker and profiles.

~~~bash
d=research/work-items/vaults-base-conversion-115/packed-store
args=(--locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
cargo build "${args[@]}"
rustc --edition=2021 "$d/probe.rs" --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/packed
cargo build --release "${args[@]}"
PYTHONPATH=tools python3 -B "$d/replay.py"
cargo test "${args[@]}"
cargo test --release "${args[@]}"
for m in exchange action-dispatch; do cargo check --offline --locked --manifest-path src/$m/Cargo.toml --target-dir work/vdeps; done
make verify catalogue-check
b=artifacts/node/115/hl-node
readelf -wf "$b"|grep -E 'pc=000000000(3beb980|448b800|37c5ba0|44a9430)'
readelf -rW "$b"|grep -E '^000000000(64e6d20|64e95d8)'
for range in '44a948b 44a94a3' '3beb980 3bebd62' '448b800 448b967' '37c5ba0 37c5dc4'; do set -- $range; objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$b"; done
~~~

Static evaluator only. Panic and overflow services are hooks. Bounds
partial output, physical Rust layout, other modes, relocations beyond the
two slots and compiled identity are outside comparison. No masks,
registration or gate requested. Next connect both lazy address indices.
