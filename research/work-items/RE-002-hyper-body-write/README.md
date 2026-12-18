# RE-002 #3929 · Hyper BodyWrite discriminant

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates, reference 2fd223c305.
Does the server feature account for the [Wave 2](../RE-002-i3929-harness-same-extent-wave2/)
mismatch in a Hyper client error constructor? Static comparison only.

## Observations

The complete .text FDE 0x1741830..0x17419bc matches a complete
396-byte Hyper 0.14.16 Error::new_body_write STT_FUNC in both
independent object sets. Two shorter instances (74 and 101 bytes)
do not have this extent. The selected method has 336 raw equal bytes,
336/336 equal outside 15 four-byte PC32, PLT32 or GOTPCREL fields.
No operand is placed. The CFI agrees after trailing zero padding and
all 52 emitted LSDA bytes match at the target pointer.

With hyper/server the instruction at +46 stores 12 to [rax+16]
(`c6 40 10 0c`). Without that feature it stores 9 (`c6 40 10 09`).
The latter object exactly reproduces the prior candidate SHA-256.
The only fixed difference is at +49. Both variants use an identical
TLS client probe with no server entry point. Under the other enabled
features, Listen, Accept and HeaderTimeout precede BodyWrite only in
the server build (hyper-fork/src/error.rs). This explains the tag
difference for these sources. The value alone cannot determine a
unique private fork revision or prove runtime server use.

The PC32 fields at +212 and +324 point to 0x640e738. The 88-byte
h2 error vtable agrees before relocation, including size 40 and
alignment 8. Its nine object relocations map to eight target function
starts and a nested table at 0x640e718. The destructor in slot zero
also occurs in direct calls at fields +343 and +378. The compiled
definitions referenced by the constructor qualify at both cleanup
targets. The h2 drop 0x1740d30 gives 50/52 raw and 48/48 fixed, the
Hyper drop 0x1740f20 gives 159/179 raw and 159/159 fixed. No helper
registration. The otherwise qualifying copy at 0x2cc9fe0 uses table
0x644e8e8 and calls 0x2c94ec0 and 0x2c95c80. It stays excluded.
Shifting the interval, flipping the first bit or omitting the first
field each fails. See records.json for the decoded operands and
unwind bytes. Remaining method and nested table identity, transitive
calls, independent LSDA end, CIE, personality and final placement
remain open. No gate change.

## Reproduce

Prepare work/i11tls as in [the ClientTask packet](../RE-002-h2-client-eos/)
using its locked sources and unchanged fork patches. With fresh
work/i11client and the two target directories, run from repository root.
Release uses ThinLTO, overflow checks and strip=symbols. See offline.log
for the tool versions and hashes. Neither client nor node is run.

```sh
p=research/work-items/RE-002-hyper-body-write
cp -R work/i11tls work/i11client
sed -i 's/"server", //' work/i11client/Cargo.toml
sed -i -e 's/, Response, Server//' -e '/use hyper::service/d' -e '/^pub async fn serve(/,/^}/d' work/i11client/src/lib.rs
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for out in i11forkbuild i11repeatbuild; do
  for variant in off on; do
    args=()
    if test "$variant" = on; then args=(--features hyper/server); fi
    cargo +1.95.0 build --offline --locked --release --manifest-path work/i11client/Cargo.toml --target-dir work/$out --config "profile.release.package.hl_hf_probe.codegen-units=9" --config "profile.release.package.h2.codegen-units=8" "${args[@]}"
  done
done
python3 "$p/write_error.py"
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_wave2_115
make verify catalogue-check
```

Regenerate with write_error.py --write and register.py --apply then
make catalogue. Next compare the h2 Debug and Display methods reached
via 0x640e738 against this specialization.
