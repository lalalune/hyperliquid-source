# RE-002 #3929 · Hyper HTTP/1 cleanup paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates dependency, reference 5d731a5aa6.
Can codegen context account for a one-byte difference on each unwind path
in the [original census](../RE-002-i3929-harness-same-extent-census/)?

## Observations

Each ELF VA interval is an entire .text FDE and each comparison uses
a complete executable STT_FUNC from an unlinked ThinLTO object. The
two builds agree on the callers, relocation records, CFI, exception
tables and extracted drop functions.

| Function | Start | Exclusive end | Raw | Outside relocations | Fields | LSDA bytes |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Conn::maybe_notify | 0x172a140 | 0x172a5c1 | 978/1153 | 977/977 | 44 | 80 |
| Conn::poll_read_body | 0x172aad0 | 0x172b2a9 | 1781/2009 | 1777/1777 | 58 | 92 |

Only four-byte PC32, PLT32 and GOTPCREL fields from the objects are
excluded. No target-derived values were written to the source bytes.
CFI instructions agree after dropping trailing zero padding. Full
compiler LSDA bytes match at the target pointers. Independent LSDA
end bounds, CIE and personality identity remain open.

With the same lock and features, changing the probe package from eight
codegen units to four changes only the opcode at +1130 and +1958,
respectively. The target and eight-unit build take the stack address
with LEA (rsp+0x10 and rsp+0x78). The four-unit builds load the value
with MOV. Shifting each target one byte or flipping its first bit fails.

Both target calls at fields +1135 and +1963 reach 0x17263b0. The
compiler symbols identify std::io::Error drop glue. The referenced
eight-unit helper has 173 bytes against 209 at the node FDE, an open
extent difference. No helper credit. Both functions have Location
references to z_forks/hyper-fork/src/proto/h1/conn.rs via 0x43ebc6,
including 457:29 and 293:29 respectively. See records.json for all
decoded reference bases, coordinates and control differences.
The equal-length comparison at 0x2afe4c0 qualifies with the same bytes
but the cleanup call lands at 0x2ab0780. It remains excluded from this
registration. The remaining calls, vtables and data need independent
identity checks. No gate change.

## Reproduce

Use fresh work/ha and work/hb on Linux x86-64, Python 3.12 and
pyelftools 0.33. The existing locked probe uses MIT Hyper 0.14.16,
hyper-tls 0.5.0, h2 0.3.26, jemalloc, tracing with log and max_level_off,
opt-level 3, overflow checks and ThinLTO. No captured or probe
executable is run. The verifier uses the static ELF readers of
[the configuration packet](../RE-002-hyper-config-map/).

```sh
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
p=research/work-items/RE-002-h1-read-cleanup
cargo +1.95.0 fetch --locked --manifest-path "$h/Cargo.toml" --target x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for out in ha hb; do
  for c in 8 4; do
    cargo +1.95.0 build --release --offline --locked --manifest-path "$h/Cargo.toml" --features hyper/stream --target-dir work/$out --config "profile.release.package.hl_hf_probe.codegen-units=$c"
  done
done
rustc +1.95.0 -Vv
sha256sum "$h"/Cargo.lock artifacts/node/115/hl-node
python3 "$p/verify.py"
python3 "$p/register.py"
make verify catalogue-check
```

Regenerate with verify.py --write and register.py --apply followed by
make catalogue. The comparison demonstrates a sufficient build setting.
Neither the node CGU count nor necessity of the stream feature follows
from it. Next compare the callers and their referred 209-byte error
drop in a single codegen context.
