# RE-002 #3929 · Hyper HTTP/1 forced read and drain

Foundation allocation, vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7e885a7146. Can the same locked Hyper build that produced
[the body reader](../RE-002-h1-read-cleanup/) reproduce two more of the
[original failures](../RE-002-i3929-harness-same-extent-census/) and
the reader call? Static analysis only.

## Observations

Each interval is an entire ELF VA .text FDE against a complete ThinLTO
STT_FUNC. The two builds agree on the candidates, relocation records,
unwind instructions, referenced literals and selected helper bodies.

| Hyper Conn method | Start | Exclusive end | Raw equal | Equal outside fields | RELA fields | LSDA bytes |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| force_io_read | 0x172a5d0 | 0x172a77f | 364/431 | 363/363 | 17 | 32 |
| poll_drain_or_close_read | 0x172c7e0 | 0x172c996 | 382/438 | 382/382 | 14 | absent |

Both qualify only after excluding four-byte PC32, PLT32 and GOTPCREL
operands from the compiler objects. No target bytes are placed. The
registry preserves the earlier failed comparisons in prior_candidate.
The two other 431-byte force_io_read instances each differ at 45 fixed
positions in the eight-unit build. At four probe codegen units, the
closest candidates differ only at +408 and +352 respectively. The node
and eight-unit build use LEA to pass the stack address to the error
drop, while the four-unit build uses MOV. A shifted target, first-bit
corruption and omission of the first relocation each fail per window.

The force_io_read call at +21 targets 0x175bc10. Its actual compiler
referent Buffered::poll_read_from_io also qualifies in this build.
All 969 body bytes and 29 field descriptors agree with the [TLS
census](../RE-002-i3929-hyper-fork-tls-tracing-log-census/).
The drain's field +26 calls 0x172aad0. The compiler's actual referenced
symbol, entire 2,009-byte body hash and all decoded operands agree with
the earlier poll_read_body record. Both new methods call 0x17263b0
(fields +413 and +357). The referenced io::Error drop is 173 bytes
against 209 in #115. The other force_io_read target 0x2afe950 also
qualifies outside fields but calls 0x2ab0780 instead. It stays excluded.
No helper or twin credit.

The trace sites 0x64f2fc8 and 0x64f3160 refer to metadata at 0x645bdf0
and 0x645c5e8 with reciprocal pointers. Event and panic Location paths
identify z_forks/hyper-fork/src/proto/h1/conn.rs at 428:13 and 755:17.
The public source locations agree on line and column only. The format
at 0x43b8a3 and body drained at 0x47f133 agree byte for byte. The
32-byte table at 0x640d770 agrees before dynamic relocation, with a
target method pointer at +24 to 0x5d00090. See records.json for
destinations, raw difference offsets, controls and unwind bytes.

## Reproduce

Use the saved ha and hb objects from RE-002-h1-read-cleanup or build
them in two fresh directories from the repository root. The MIT Hyper
0.14.16 probe enables client, server, HTTP/1, HTTP/2, TCP, runtime and
stream with h2 0.3.26, hyper-tls 0.5.0, tracing with log, max_level_off
and jemalloc. Release uses opt-level 3, overflow checks and ThinLTO.
See offline.log for input hashes and tool versions. No executable runs.

```sh
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
p=research/work-items/RE-002-h1-force-drain
cargo +1.95.0 fetch --locked --manifest-path "$h/Cargo.toml" --target x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for out in ha hb; do
  for c in 8 4; do
    cargo +1.95.0 build --release --offline --locked --manifest-path "$h/Cargo.toml" --features hyper/stream --target-dir work/$out --config "profile.release.package.hl_hf_probe.codegen-units=$c"
  done
done
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
python3 -c 'import elftools;print(elftools.__version__)'
sha256sum "$h"/{Cargo.toml,Cargo.lock,src/main.rs} artifacts/node/115/hl-node
python3 "$p/read_paths.py"
python3 "$p/register.py"
make verify catalogue-check
```

Regenerate with read_paths.py --write and register.py --apply followed
by make catalogue.

## Inference and limits

Eight units suffice for this probe. The node CGU count, fork revision
and feature necessity remain unknown. CFI matches after trimming trailing
zero padding and the emitted LSDA matches at the node pointer. Independent
LSDA end, CIE, personality, method identity, remaining helper and data
identities, relocation placement and whole-ELF identity remain open.
No gate change. Next test the three
Buffered::poll_read_from_io targets against their individual call
destinations before assuming they share an IO specialization.
