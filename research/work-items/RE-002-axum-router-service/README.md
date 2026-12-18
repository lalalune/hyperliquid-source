# RE-002 #3929 · Axum service constructors at 0x2d4c6d0

Foundation, vendored-crates. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 80bae9739a. Can the compiler reproduce both load pairs in
the router constructor, and does this identify the service type?

## Evidence

At ELF VA 0x2ae14f1 the caller in the 801-byte FDE starting at
0x2ae1360 selects 160 bytes for a copy. At 0x2ae150d the instruction
e8 be b1 26 00 enters [0x2d4c6d0, 0x2d4ca36). The next call, at
0x2ae152a, passes the constructor's output address as the third
argument to 0x29f8780. records.json preserves the caller bytes,
decoded references, object and node hashes, FDEs and helper comparisons.

The full ThinLTO STT_FUNC from Axum 0.6.20 agrees on 826/870 raw bytes
and all 822 positions outside 12 four-byte PC32, GOTPCREL or PLT32
fields. router.bin retains the original unlinked bytes. The emitted
64 LSDA bytes and CFI instructions after trailing zero padding agree.
A one-byte shift, bit flip or deletion of the first field fails.

| hl_i3929_h2_lib CGUs | Plain Router | With SocketAddr connection info |
| --- | --- | --- |
| default | 804/822 fixed | 804/822 fixed |
| 6 | untested | 822/822 fixed |
| 8 | 822/822 fixed | 822/822 fixed |

The default builds reproduce the [earlier digest](../RE-002-i3929-harness-same-extent-census/).
Their loads at +71 and +352 start with movdqa xmm0,[rcx] followed by
mov rax,[rsp+0x78]. The matching builds load rax first. These two
nine-byte spans account for every changed byte. Each connection-info
build repeats in a second output tree. At eight units, both constructors
produce identical object code even though [the Hyper receive path](../RE-002-h1-server-connect-info/)
distinguishes their service layouts. Only one FDE is registered.

At six and eight units the references to 0x2dd8b30 and 0x2e02a70
reach PathRouter and Fallback cleanup bodies with 70/70 and 161/161
fixed bytes equal. The HashMap helpers at 0x23bb270 and 0x23bb180
are 288 vs 238 bytes each, with GOTTPOFF fields left unresolved.
No extra cleanup, helper or twin credit. Production flags, exact
constructor spelling, recursive closure, GOT placement, CIE,
personality and independent LSDA ends remain open. No gate change.
Next test whether another library partition retains both load orders
and the two 238-byte helper extents in one build.

## Reproduce

Follow the [server build](../RE-002-h1-server-connect-info/#reproduce)
from the repository root, including the plain and both connection-info
output trees. Reuse that lock, MIT Axum 0.6.20, Hyper 0.14.29, release
ThinLTO and overflow checks. Then build the eight-unit cases.

```sh
p=research/work-items/RE-002-axum-router-service
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for copy in plain a b; do
  h=work/i14ax
  if test "$copy" = plain; then h=research/work-items/RE-002-i3929-http-h2-hyper-tls-census/harness; fi
  cargo +1.95.0 build --release --locked --offline --manifest-path "$h/Cargo.toml" --target-dir "work/i14ax-$copy" --config profile.release.package.hl_i3929_h2_lib.codegen-units=8
done
python3 "$p/router.py"
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_census_115
make verify catalogue-check
```

No probe or captured executable is run. See offline.log for tool versions
and digests. Regenerate with router.py --write, register.py --apply
and make catalogue. The registration preserves the earlier failure.
