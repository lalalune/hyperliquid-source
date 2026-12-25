# RE-010 #3920 DEX name lookup to user switch

Component dex-registry, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e34e06e9ad9ac4749d3e3cadcfc6e8cda10c2e8e.
Static observation and independent Rust integration projection for selector zero.

## Evidence

Previously selector-dispatch took a preselected row. The linked VAs in
target.log connect three 4040-byte FDEs at 0x2c4d2f0, 0x55b8420 and
0x55b93f0 to both existing registry lookups. Full helper disassembly and
selected caller blocks are retained, with all five FDE hashes. No masks.

* State byte 3 at registry offset +0x3da yields error 0x91 before lookup.
  Registry bases relative to RSI are 0x7c0, 0x7c0 and 0x1330 respectively.
  +0x8c calls 0x446af70 with name pointer and length from RCX+8 and +16.
* For nonempty names, the 254-byte helper walks 0x510-byte rows. Comparing
  zero against the +0x378 word and branching on overflow skips exactly
  i64::MIN. Length then bcmp on the descriptor behind +0x4a0 decide first
  match. Slot 0x64df9f8 is GLOB_DAT bcmp. Miss returns 0x156. Empty name
  takes row zero directly with a separate failure path for zero rows.
* Tag 0x1a2 exposes a row pointer. Main or missing users (+0x408 equals
  2^63+1) gives 0x19e. At +0xc5 RSI receives the matched row's +0x50
  word. Empty and singleton membership paths retain RSI. For multiple
  entries +0x42b and +0x47b save and restore it across two calls.
* +0x57b invokes the 113-byte 0x446b3f0 with that index and the saved
  registry. Unsigned index below length returns data + 0x510 times index.
  +0x594 passes this second pointer to 0x448cd50. No equality check
  between the two rows appears here.

## Implementation and comparison

src/node115-dex-registry-user-switch/tests/named.rs exercises the existing
Rust set_user after both selections. Two release tests pass. Synthetic
inconsistent indices distinguish the routes and check isolation. Such states
may be unreachable in a valid registry. MissingFirst and InvalidIndex denote
divergent paths, never reply tags. Reply(14, 0x1a2) retains the inner tag
for testing. Membership completion is assumed. No authorization, panic
payload, cleanup, compiled identity or whole-node claim. The 24 bit flips
cover helper predicates, comparison binding, stride, state, index and calls.
No gate or registration requested. Next distinguish membership outcomes
for singleton entries and their consumption by the selector branches.

## Reproduce

From root using Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 and the crate lockfile. Offline, no captured execution.

~~~sh
p=research/work-items/RE-007-i3916-dex-user-switch/name-to-user
c=src/node115-dex-registry-user-switch
mkdir -p work/i3920
python3 -B "$p/trace.py" >work/i3920/name.log
cmp work/i3920/name.log "$p/target.log"
CARGO_TARGET_DIR="$PWD/work/i3920/sw" CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps" cargo +1.95.0 test --release --offline --locked --manifest-path $c/Cargo.toml --test named -- --test-threads=1
sha256sum -c "$p/MANIFEST.sha256"
~~~
