# RE-002 #3929 · Hyper TLS normal poll at 0x16d82c0

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / vendored-crates. Does a dependency version account for the
five fixed-byte differences in the [normal poll](../RE-002-node115-dep-forks-hyper-tls-fork-proof/)?

## Observations

The entire FDE at [0x16d82c0,0x16d8ad1) is the destination of the
RELA relative pointer at 0x640a638 in the future vtable at 0x640a620.
Fields +1585 and +1598 point to 0x640a6d8, a Location for
z_forks/hyper-tls-fork/src/client.rs at 127:19. Both builds use
hyper-tls 0.5.0, tokio-native-tls 0.3.1, openssl 0.10.82 and Hyper
0.14.16. With native-tls 0.2.14 the complete ThinLTO STT_FUNC agrees
on 1881/2065 raw bytes and all 1853 bytes outside the 53 four-byte
object relocations (PC32, PLT32 and GOTPCREL). CFI matches after
trailing zero padding and all 144 object LSDA bytes match at the FDE's
LSDA pointer. A one-byte boundary shift and a bit flip both fail.

The 0.2.18 control changes exactly +567, +578, +1112, +1216 and +1311.
Three immediate low bytes change from 6 to 7. The paired displacements
change from -2 to -3 and -3 to -4. At +561 the call field leads to
0x16fcf20, followed by a load of 0x8000000000000006 and a check for
that value minus two. Both builds test the same value here. The
0.2.18 OpenSSL Error enum has an additional AlpnTooLong case in
src/imp/openssl.rs. Two older error strings occur once each in #115
and the new message is absent. This supports a change in reserved enum
values. The lock also changes openssl-probe and two Apple dependencies.
This experiment identifies a sufficient dependency set, without proving
the precise private fork or a unique version.

All four directly referenced tokio-native-tls drops checked in records.json
match outside relocations. The two poll helpers at 0x16fcf20 and
0x1706070 compile to 746 and 1000 bytes here versus 311 and 371 bytes
in #115. Wave 6 already has separate comparisons for those extents.
No helper registration or twin credit. Joint codegen, remaining call
and data identities, vtable methods, CIE, LSDA extent and personality
remain open. This replaces only the original HSE candidate and preserves
its comparison. No gate change.

## Reproduce

Use empty target directories on Linux x86-64 with Python 3.12 and
pyelftools 0.33. The two locked fetches populate the Cargo cache before
the offline resolution. Only compiler objects are read.

```sh
p=research/work-items/RE-002-tls-native-error
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
l=research/work-items/RE-002-i3929-http-h2-hyper-tls-census/harness
for dir in "$h" "$l"; do
  cargo +1.95.0 fetch --locked --manifest-path "$dir/Cargo.toml" --target x86_64-unknown-linux-gnu
done
cp -R "$h" work/tls14
cargo +1.95.0 update --offline --manifest-path work/tls14/Cargo.toml -p native-tls --precise 0.2.14
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for n in 14 18; do
  dir="$h"
  if test "$n" = 14; then dir=work/tls14; fi
  for repeat in a b; do
    cargo +1.95.0 build --locked --offline --release --manifest-path "$dir/Cargo.toml" --features hyper/stream --target-dir work/t$n$repeat --config 'profile.release.package.hl_hf_probe.codegen-units=8'
  done
done
rustc +1.95.0 -Vv
python3 "$p/verify.py"
python3 "$p/register.py"
make verify catalogue-check
```

The original builds reused dependency caches in work/ha and work/hb,
separating the emitted root objects by build hash before verification.
Regenerate with verify.py --write and register.py --apply followed by
make catalogue. See offline.log for lock digests and records.json for
the complete control, relocation destinations and unwind comparison.
