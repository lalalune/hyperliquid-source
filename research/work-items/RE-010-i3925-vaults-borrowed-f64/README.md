# RE-010 #3925 Borrowed Vault f64 fields

Vaults, static Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ae3bb706cf with RE-010-i3925-vaults-records. New evidence MIT.
The question is whether two specialized key writers can be distinguished
and linked without using either one's target displacements.

## Evidence

ELF VAs, exclusive ends. Both FDEs are called by the borrowed Vault
serializer at 0x44a66f0. The earlier vaults-struct-serializers-115 packet
identified the first key. This experiment uses serde and rmp-serde and
also resolves the second key, its type and both tail destinations.

| Call | FDE | Key | Adjacent key reference |
|---|---|---|---|
| 0x44a68ea | 0x44f9110..0x44f9173 | leader_commission | 0x44a6900 is_closed |
| 0x44a692d | 0x44faec0..0x44faf23 | lockup_duration | 0x44a6944 allow_deposits |

Each compares byte [rsi+11] with zero. The first je at +4 skips the key,
tailing into 0x4199450. Otherwise the body saves xmm0, calls 0x41c6110,
restores xmm0 and tests rax against 2. The second je at +71 tails to
the same f64 writer on that tag. Fallthrough writes the error into the
return buffer. The field types are inferred from this calling convention
and the matching derived Vault with f64 and Secs(f64).

The previously matched 707-byte borrowed record 0x44a7470 supplies the
unique 486-byte and 1270-byte direct call destinations. Parent RIP-relative
references to the following keys supply the ends of these two literals.
Subtract the compiler's key size and check the exact bytes. Resolve
four-byte PLT32 at +6, +44, +73 and PC32 at +17 by S - 4 - P. Both
unplaced objects match 83/83 outside slots. After placement both match
99/99 with no masks and exactly one raw .text occurrence each. No shared
interval or additional helper credit. Each 24-byte CIE and 44-byte FDE
matches after recomputing only the CIE distance and PC-relative start.
No LSDA or indirect call here. records.json retains object bytes,
relocations, destination witnesses, raw comparisons, controls and frames.
Reject a low-bit flip at each unmasked byte, every +8 mask shift, every
+1 destination change and one-byte truncation. The unmodified bni control
produces two 126-byte fields, excluding it on extent alone.

## Reproduce

From the root on Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.33, rustc 1.95.0 (59807616e, LLVM 22.1.2), release ThinLTO, opt-level 3
with overflow checks. First build bni1 as in RE-010-i3925-vaults-records.
Use the repository's MIT rmp-serde 1.3.0 source with a single inlining
control as in RE-001-i3917-bridge-vote-tracker-serializers. The lockfile
only changes the source of that same crate to a path.

```sh
dir=work/outline41
mkdir -p "$dir"
cp -r work/bni1/harness "$dir/"
cp -r src/node-runtime/vendor/rmp-serde-1.3.0 "$dir/rmps"
sed -i '/fn serialize_f64(self, v: f64)/i\    #[inline(never)]' "$dir/rmps/src/encode.rs"
printf '\n[patch.crates-io]\nrmp-serde = { path = "../rmps" }\n' >>"$dir/harness/Cargo.toml"
sed -i '/^name = "rmp-serde"$/,/^$/ { /^source = /d; /^checksum = /d; }' "$dir/harness/Cargo.lock"
for build in outline41 outline43; do
  CARGO_TARGET_DIR=$PWD/work/$build/out RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline -j3 --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$dir/harness/Cargo.toml"
done
d=research/work-items/RE-010-i3925-vaults-borrowed-f64
python3 "$d/check.py" work/outline41/out work/outline43/out work/bni1/out
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two fresh builds from the same path must agree in full. Moving the source
tree changed Rust symbol hashes and linked addresses in a separate trial.
On replay against the saved JSON only, ignore those symbol suffixes and
unplaced source frame coordinates. Compare all object code, slots, CIE,
placed FDE and linked code. Use --write to regenerate, --register for the
vaults shard and make catalogue to regenerate coverage.

## Limitations

No captured or rebuilt executable run. The f64 helper is 59 versus 486
bytes here and the string helper 1307 versus 1270. Their destinations
agree, their implementations remain unmatched by this harness. Next
test whether changing reserve inlining accounts for the short f64
helper. Global data, vtables, layout and identity remain open.
