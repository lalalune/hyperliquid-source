# RE-009 #3910 · Auxiliary writer selection of the core DB home

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which auxiliary input selects the core open at 0x51d04c0, and what
spelling reaches owner registration and parent preparation?

## Evidence

Change types: non-ui

Proof of change: [Static trace](offline.log) follows both incoming edges
to the owner builder. The earlier RE-015-db-root-open-115 trace started
at the call pair. RE-008-output-flags-115 left input +0x23 unassigned.
The parent unwind packet covers cleanup once preparation has started.

Addresses below are linked ELF VAs. [Probe](probe.py) disassembles eight
complete unwind extents and prints selected instructions with bytes.
For the caller [0x51cf360,0x51d0f70), it walks normal predecessors back
to the nearest definitions. It includes both branch outcomes, assumes
SysV callee saves and a private stack spill, and excludes exceptional
transfers. The register scan is specific to the printed instructions.

* 0x51cf3d5 reads RSI+0x23 into R14D. The two saves to RSP+7 at
  0x51cf40d and 0x51cf4bc both use that byte. All four reloads that
  can reach either test use the same slot. Other R14 writes are killed.
* At 0x51d0490 a zero byte jumps to 0x51d06e4. At 0x51d06db a
  nonzero byte jumps back to 0x51d0499. These are the only two normal
  edges into 0x51d0499 and both require a nonzero byte.
* The only reaching RBP assignments are 0x51cf728 and 0x51cfde6.
  Both load 1 << 63. The store at 0x51d0499 passes this first word at
  RSP+0x288 to 0x57c4420. The output at +0x620 goes directly to
  0x4e33ef0 with ESI cleared. The builder copies the original three
  words to output +0 and the collected owner map to +0x18.
* Subtracting that first word from zero overflows. Both JNOs at
  0x57c444f and 0x4e33f3f therefore fall through to the default arm.
  On the initialized path both use slot 0x64e0918 → 0x64f06c0,
  field +0x18 and callback 0x1692890. The builder hands its rendered
  string and tags 00 01 to 0x5168300. The hub renders again and passes
  the pointer and length through 0x64e0028 → 0x15020f0.

The format record at 0x443e39 is C0 18 followed by the 24 bytes
`/hyperliquid_data/db_hub` and zero. The aligned argument arm at
0x1680500 dispatches C0 through the argument callback with flags
0x60000020. Mask 0x18000000 is clear at 0x167fa88, so the pointer
and length go through vtable +0x18. The next positive byte supplies
the literal length at 0x1680575. The two distinct vtable slots resolve
to 0x57b96f0 and 0x4e185f0. Each appends via memcpy at the old length
and updates the length. Neither removes a separator.

## Implementation and results

`src/node115-db/src/db_hub.rs` now selects the optional auxiliary home
and appends the separator unconditionally. This preserves the byte key
even when filesystem paths compare equal. Empty input renders an absolute
path. Tests only render that case. [Before](before.log) on published
388bcf04f912deda0e7d9377082bec4303dd917f used the first new test in
`src/node115-db/tests/shard_guards.rs` alone and exited 101. The same
base helper remained on 6db0590d1e0349cead3be882449011d09258651d.

Test results: [After](tests.log) includes the same regression, all six
shard guards and an [independent Rust check](check.rs) using the ELF
branch opcodes and literal. It checks 2 × 256 × 5 outputs and holds
two differently spelled owners per core shard simultaneously. Six
post-digest bit flips are rejected. The full locked DB crate passed
106 tests on the latter base with these changes.

Runtime logs: [Raw static output](offline.log), [offline tests](tests.log).
From the repository root after `make index fde-index`, run

```sh
set -eu
p=research/work-items/RE-009-node115-db-parent-unwind/open-options
s=src/node115-db
t=work/db3910
mkdir -p "$t"
python3 "$p/probe.py" > "$t/replay"
cmp "$p/offline.log" "$t/replay"
if python3 -O "$p/probe.py"; then exit 1; fi
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 --version
cargo +1.95.0 test -q --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$t" --test shard_guards default_hub_spelling
cargo +1.95.0 test -q --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$t" --test shard_guards -- --format=pretty
cargo +1.95.0 build -q --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$t"
rustc +1.95.0 --edition=2024 --extern node115_db="$t/debug/libnode115_db.rlib" -L dependency="$t/debug/deps" "$p/check.rs" -o "$t/check"
"$t/check"
cargo +1.95.0 test -q --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$t"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The isolated native crate was unavailable. `cargo +1.95.0 metadata
--manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --offline
--locked --format-version 1` exited 101 because the cache lacked
`rocksdb`. No dependencies were fetched. The integration test opens
synthetic core stores in a temporary directory. Production startup,
actual configuration values, validity of noncanonical flag bytes,
native database execution and compiled identity remain unverified.
No capture execution, masks or gate changes. Next trace the producer
of +0x23 before assigning a CLI name.
