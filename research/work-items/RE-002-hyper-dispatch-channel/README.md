# RE-002 #3929 · Hyper request channel from 0x2b4356b

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates. Base 8d6bd11c85. Can the locked
TLS client probe reproduce the allocation size missed by the
[same-extent census](../RE-002-i3929-harness-same-extent-census/)
and the cleanup targets in that same build? Static comparison only.

## Evidence

The call e8 f0 a2 18 00 at ELF VA 0x2b4356b in the 0x2b43290 FDE
targets 0x2ccd860. The full [0x2ccd860, 0x2ccda3e) FDE compares to
a 478-byte ThinLTO STT_FUNC for hyper::client::dispatch::channel.
The four-CGU build agrees at 427 raw bytes and all 426 bytes outside
13 four-byte compiler PLT32/GOTPCREL fields. bodies.bin is unlinked.
records.json retains raw offsets, symbol names, destinations, CFI
and LSDA. No target placement.

The older Hyper 0.14.29 probe (record 1254) has 423 raw equal bytes.
The four fixed differences at +23, +48, +55 and +387 correspond to
0x2520, 0x2510, 0x2500 and 0x2520. The new object and node have
0x2420, 0x2410, 0x2400 and 0x2420. This accounts for the allocation
size, two tail stores and the allocation failure size. It does not
isolate a version change since the probes also differ in features and
consumer. At five probe CGUs the new candidate remains 478 bytes with
87 fixed differences and 340 raw equal bytes. Both builds per setting
agree. Flipping the first bit, shifting the target and dropping the
first relocation each reject every qualifying comparison.

Fields +28 and +290 resolve to 0x6355830, +226 to 0x63577f0, consistent
with the registered jemalloc malloc and mallocx bodies. The dynamic
GLOB_DAT at 0x64df508 names memcpy. Three error fields resolve to
0x141e251, two cleanup panic fields to 0x1680cab and the resume call
to 0x63f0a50. The other three edges name these actual probe drops.

| Field | Node VA | Probe type | Raw | Fixed | LSDA bytes |
| ---: | --- | --- | ---: | ---: | ---: |
| 426 | 0x2c92f60 | UnboundedReceiver | 61/80 | 60/60 | 28 |
| 436 | 0x2c92d70 | UnboundedSender | 194/213 | 193/193 | 32 |
| 460 | 0x2c94570 | ArcInner | 178/197 | 177/177 | 32 |

The first two each call through 0x64dfde8 to 0x2e8a390 twice. The
third references 0x2ccf590 and 0x2c8fcf0. All three have five RELA
fields apiece. Their CFI and the channel CFI agree after trailing zero
padding. All emitted LSDAs match at the FDE pointers including the
channel's 52 bytes. The existing 0x2c92f60 label names a bounded
receiver. These bodies do not uniquely identify generic types. No
other registration, ownership change, twin credit or gate change.

## Reproduce

From the root, prepare work/i11tls and work/i12mix as documented in
[the reader packet](../RE-002-h1-reader-import/#reproduce). Use only
the boxed error change in this probe, omitting the blocking wrapper.
The locked MIT Hyper 0.14.16 probe has the existing inferred fork
patches, hyper-tls 0.5.0, h2 0.3.26, Tokio 1.53.1 and http 0.2.12.
ThinLTO, overflow checks and strip=symbols are in the manifest.
Use separate fresh directories. No executable is run.

```sh
p=research/work-items/RE-002-hyper-dispatch-channel
cp -R work/i11tls work/i12onlyboxed
head -n 22 work/i12mix/src/lib.rs >work/i12onlyboxed/src/lib.rs
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for out in i12outboxed i12repeatboxed; do
  for n in 4 5; do
    cargo +1.95.0 build --offline --locked --release --manifest-path work/i12onlyboxed/Cargo.toml --target-dir work/$out --config profile.release.package.hl_hf_probe.codegen-units=$n --config profile.release.package.h2.codegen-units=8
  done
done
python3 "$p/channel.py"
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_census_115
make verify catalogue-check
```

The first directory also had a three-CGU build before these two.
Tool versions, digests and comparison output are in offline.log.
Regenerate with channel.py --write and register.py --apply followed
by make catalogue. The earlier candidate remains under prior_candidate.

## Limits

A request/response Envelope over Hyper Body is consistent with these
four windows. Exact generic arguments, private fork revision, production
CGUs, nested helper identity, final relocation placement, independent
LSDA ends, CIE and personality remain open. Next compare the channel's
consumer at 0x2b43290 and test its message layout against the same build.
