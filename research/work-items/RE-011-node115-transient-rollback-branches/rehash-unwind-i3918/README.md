# RE-011 #3918 · transient rehash cleanup

Linux x86-64 node #115, evm,
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae28715a1e0a94843820ee1b9d6870b499a798c7. MIT. Offline only.

## Reproduce

Repository root, work/ present, Python 3.12.3, binutils 2.42,
rustc 1.95.0 x86_64-unknown-linux-gnu, cached physical Cargo.lock inputs.
Only independent Rust runs. The captured ELF is read as data.

```sh
p=research/work-items/RE-011-node115-transient-rollback-branches
d=$p/rehash-unwind-i3918
m=src/node115-transient-rollback-branches/Cargo.toml
python3 "$d/replay.py" >work/guard.log
cmp work/guard.log "$d/offline.log"
tail -1 work/guard.log | cmp - "$d/body.json"
cargo test --release --offline --locked --manifest-path "$m" -- --test-threads=1
cargo fmt --manifest-path "$m" --check
cargo clippy --locked --offline --manifest-path "$m" --all-targets -- -D warnings
python3 "$p/record-restore-i3918/replay.py"
```

## Evidence

offline.log contains raw FDEs, disassembly, exception data, compiler results
and controls. ELF text file offset = VA minus 4096. The slot caller clears
ECX at 0x5be1336. The outer caller selects 0x5be0fe0 via RCX at 0x5be1771.
Both enter [0x5be0cb0,0x5be0fd7). RCX travels via R12 to rsp+24, alongside
table and stride 64. LSDA 0x3fcfc8 maps [0x5be0db0,0x5be0dbd), including
the indirect hash call, to cleanup at 0x5be0fbc with action zero. It passes
rsp+16 at 0x5be0fc4 to [0x5be1020,0x5be10d6). Landing +1 fails validation.

The guard skips scanning for a null destructor. Otherwise signed overflow
of zero minus the tag selects 0x80 alone. The two empty stores precede
the destructor at 0x5be1096. Count decreases only after it returns.
Growth space is recomputed in either case. The outer destructor reads mask
at +32 and control pointer at +24 and can tail-call via 0x64df4a0 to
0x635de30. Allocation ownership and deallocator identity remain separate.

## Implementation and comparison

Previously no unwind operation existed in the journal model. New rehash.rs
models valid control buffers and reports reverse bucket distances without
raw pointer access. Its callback observes both stores and pre-drop count.
tests.log includes all 256 tag encodings, both destructor cases, small
and wide mirror indices and the existing 4096-transition replay. The
record-restore manifest updates only the live lib.rs digest after replay.
Previous digest 7bcac830911ed42382da596f2aa8e6d7cfa4cb22d17b5f83a6fc75542bb192d1.

The independent differential.rs uses a colliding sysroot map with 64-byte
rows. Synthetic panics during reserve after 0 through 12 successful hashes
give 13/13 agreements on counts, drops and capacity. Each remaining key
is checked. This exercises cleanup without asserting real foldhash panics.

probe.rs uses the same toolchain's standard library to expose the hashbrown
scope guard. Following the compiler guard symbol and PLT32 reference gives
164/182 raw in the ordinary object and 182/182 in two independent ThinLTO
objects. No masks or body relocations. All 182 single-bit changes and two
wrong lengths fail. body.json records compiler hex and hashes. The match
belongs to the sysroot dependency. The safe model has no byte claim.

## Limits and handoff

Controller candidate 0x5be1020 length 182, rust-std hashbrown guard,
deduplicate against any existing dependency registration. No gate. The
physical crate's hashbrown 0.17.2 raw.rs rehash_in_place checks drop inside
the loop and clears pending tags even without a destructor. This model
preserves the observed target branch separately. No physical map changes,
full parent identity, actual free, second panic or whole-ELF claim.
Next compare the outer bucket's deallocation arguments at 0x5be0fe0
against the concrete inner table layout across capacity classes.
