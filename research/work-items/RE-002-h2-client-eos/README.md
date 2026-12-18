# RE-002 #3929 · Hyper HTTP/2 client end-of-stream call

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates. Reference 70906ff33a.
The [P01 comparison](../RE-002-i3929-p01-hyper-fork-near/) left a
direct versus indirect call at +0x37c in ClientTask::poll. Can the
same fork probe reproduce both the caller and its real callee?
Static analysis only. No executable under study runs.

## Observations

Complete ELF VA .text FDEs versus whole ThinLTO STT_FUNC sections.
The two build directories agree on both methods and the negative
control, including their relocation records and exception tables.

| Method | Interval | Raw | Equal outside fields | Fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| Hyper ClientTask::poll | 0x15cd520..0x15ce87f | 4444/4959 | 4435/4435 | 131 | 308 |
| h2 OpaqueStreamRef::is_end_stream | 0x1799030..0x1799218 | 420/488 | 416/416 | 18 | 52 |

With nine probe codegen units and eight for h2, the compiler emits
`e8 00 00 00 00` at +892. PLT32 field +893 names the actual 488-byte
OpaqueStreamRef definition. The target call at 0x15cd89c has bytes
`e8 8f b7 1c 00` and reaches 0x1799030. The Location at 0x6417b88
identifies z_vendor/h2/src/proto/streams/streams.rs at 1310:40.

Changing only h2 to four units gives `ff 15 00 00 00 00`, GOTPCREL
at +894 calling RecvStream::is_end_stream. The 488-byte callee body
is byte-identical to the positive object's callee. The caller now
has 4,147 raw equal bytes and 297 differences outside fields. Its
SHA-256 exactly reproduces the original P01 negative, including the
shift until the alignment padding. Callee bytes alone cannot resolve
the call form.

Only four-byte PC32, PLT32 and GOTPCREL fields are excluded. Objects
remain unplaced. records.json retains both builds' field maps, the
decoded positive destinations, raw difference offsets, CFI and LSDA.
Both CFI streams agree after trimming trailing zero padding. Each
LSDA agrees for its full emitted length at the node pointer. A shifted
window, a flipped first bit and removal of the first relocation each
fail per method. All eight PC32 jump destinations in the two tables at
0x469044 and 0x469054 agree with compiler addends. The poll compares
six client.rs Location line/column pairs, message literals and the
32-byte table at 0x6400370 before dynamic relocation. Its target
method pointer leads to an FDE. The Location paths in #115 use
z_forks/hyper-fork/src/proto/h2/client.rs.

Only the poll supersedes a failed row. The helper is already covered.
The original test required the old negative digest on the active row
(failure at test_registered, 89235283 versus 34929703). The added
case pins this exact replacement, then runs the existing assertions
against its preserved prior_candidate. The original census and its
negative result are unchanged.

## Reproduce

From the repository root with fresh work directories. The upstream
MIT Hyper 0.14.16 and hyper-tls 0.5.0 sources come from the existing
locked probe. Apply the existing inferred fork patches and TLS-only
driver. Use the recorded paths for Cargo metadata and symbol hashes.
The release profile uses ThinLTO, overflow checks and strip=symbols.
The locked h2 is 0.3.26. Input hashes and tool versions are in offline.log.

```sh
p=research/work-items/RE-002-h2-client-eos
parent=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness
near=$PWD/research/work-items/RE-002-i3929-p01-hyper-fork-near
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
cargo +1.95.0 fetch --locked --manifest-path "$h/Cargo.toml" --target x86_64-unknown-linux-gnu
cp -R "$parent" work/i11tls
src=$(ls -d ~/.cargo/registry/src/*/hyper-0.14.16 | head -1)/..
(cd work/i11tls
 for n in hyper-0.14.16 hyper-tls-0.5.0; do
   d=${n%-*}-fork
   mkdir "$d"
   (cd "$src/$n"; tar --exclude=Cargo.lock --exclude=.cargo-ok --exclude=Cargo.toml.orig --exclude=.cargo_vcs_info.json -cf - .) | tar xf - -C "$d"
   chmod -R u+w "$d"
 done
 (cd hyper-fork; patch -p1 <../hyper-fork.patch; patch -p1 <"$near/field-order.patch")
 patch -p1 <"$near/tls-only-probe.patch")
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for out in i11forkbuild i11repeatbuild; do
  for n in 4 8; do
    cargo +1.95.0 build --offline --locked --release --manifest-path work/i11tls/Cargo.toml --target-dir work/$out --config "profile.release.package.hl_hf_probe.codegen-units=9" --config "profile.release.package.h2.codegen-units=$n"
  done
done
python3 "$p/poll.py"
python3 "$p/register.py"
python3 -m unittest tests.test_i3929_p01_hyper_fork_near_115
make verify catalogue-check
```

The second build used reverse order. Regenerate with poll.py --write
and register.py --apply followed by make catalogue.

## Limits

These settings suffice for this probe. They do not determine the
node CGU counts, exact dependency revision or necessity of the fork
edits. Remaining helper identities, cross-object data, vtable method
identity, imported slots, placement, CIE/personality and independent
LSDA end bounds remain open. No twin or gate credit. Next test the
same h2 partition against the connected HTTP/2 dispatch path.
