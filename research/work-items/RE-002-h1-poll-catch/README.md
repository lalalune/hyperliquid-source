# RE-002 #3929 · Hyper HTTP/1 poll_catch at 0x14dd2d0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates. Reference 8d6bd11c85. Can the
TLS client reproduce the dispatcher cleanup and reader in one build?
Static comparison only.

## Evidence

The call at ELF VA 0x15cf280 (e8 4b e0 f0 ff) in the 959-byte FDE at
0x15cf070 enters [0x14dd2d0, 0x14dd77a). In the probe, the corresponding
futures-util Map::poll calls Dispatcher::poll_catch through a PLT32 field
at +529 after setting ecx to 1. The caller agrees on 814 raw and all
791 fixed bytes, with 116 LSDA bytes equal. The complete dispatcher FDE
and ThinLTO STT_FUNC agree on 1,080/1,194 raw bytes and all 1,058 bytes
outside 34 four-byte PC32, PLT32 or GOTPCREL operands. catch.bin is the
unlinked body with zero fields. records.json preserves the symbols,
masks, decoded destinations, FDEs, CFI and exception tables.

The [original candidate](../RE-002-i3929-p01-hyper-fork-near/) is
reproduced by the three-CGU consumer that discards GET errors. It has
48 8d 7c 24 08 at +1170. The new two-CGU consumer formats an io::Error
containing the Hyper error. It emits 48 8b 7c 24 08 like #115. Only byte
+1171 changes between the two objects. The following call uses the same
symbol as field +1960 in the [reader](../RE-002-h1-reader-import/) at
0x14dc5d0, whose complete object body also reproduces in this build.
The referenced drop changes from 173 to 206 bytes. Both positive
comparisons resolve it to 0x14d4f60. Neither the unmodified two-CGU
probe nor the modified three-CGU probe emits a standalone poll_catch
in the binary crate objects. Each main comparison repeats in a second
clean output tree.

| Field | ELF VA | Source / target bytes | Result |
| ---: | --- | ---: | --- |
| 33 | 0x14ddb10 | 27023 / 17202 | poll_loop extent mismatch |
| 97 | 0x14cfa80 | 1959 / 1628 | recv_msg extent mismatch |
| 332 | 0x2e8a600 | 158 / 158 | Arc drop_slow, 134 fixed equal |
| 374 | 0x15d27d0 | 695 / 209 | with_context extent mismatch |
| 402 | 0x5ce0b30 | 98 / 83 | TCP shutdown extent mismatch |
| 488 | 0x5cffdc0 | 409 / 413 | tracing enabled extent mismatch, GOTTPOFF |
| 698 | 0x5d004c0 | 448 / 448 | tracing get_default, 395 raw equal, TLSGD unresolved |
| 1002 | 0x2e85fb0 | 101 / 101 | new_shutdown, 77 fixed equal |
| 1031 | 0x5d000d0 | 236 / 236 | callsite register, 200 fixed equal |
| 1176 | 0x14d4f60 | 206 / 206 | io::Error drop, 186 fixed equal |

For each qualified body the CFI agrees after trimming trailing zero
padding. Emitted LSDA bytes agree, including 72 for poll_catch.
A first-bit flip, one-byte shift or omission of the first relocation
rejects each qualified body. The two message literals, FieldSet error
and 32-byte table at 0x63fa5a0 agree before dynamic relocation. Its
method slot resolves to 0x5d00090. Two callsites and their metadata
point back to one another and name events on lines 738 and 742 of
z_forks/hyper-fork/src/proto/h1/conn.rs. Both Location records agree
at column 17. The probe lacks the z_forks/ path prefix.

## Reproduce

From the repository root, follow the [reader instructions](../RE-002-h1-reader-import/#reproduce)
to prepare work/i11tls and both work/i12orig-{a,b} builds. This reuses
the pinned MIT Hyper 0.14.16 and hyper-tls 0.5.0 probe with its existing
inferred fork changes, Tokio 1.53.1, tokio-native-tls 0.3.1, h2 0.3.26
and jemalloc. Release uses ThinLTO, overflow checks and strip=symbols.
Use separate fresh outputs. No executable is run.

```sh
p=research/work-items/RE-002-h1-poll-catch
cp -R work/i11tls work/i13orig
cp -R work/i11tls work/i13io
patch -d work/i13io -p1 <"$p/consumer.patch"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for build in io-a io-b orig-a; do
  case "$build" in
    io-a) units="3 4 2" ;;
    io-b) units="2 3" ;;
    orig-a) units=2 ;;
  esac
  for n in $units; do
    cargo +1.95.0 build --offline --locked --release --manifest-path "work/i13${build%-*}/Cargo.toml" --target-dir "work/i13$build" --config profile.release.package.hl_hf_probe.codegen-units=$n --config profile.release.package.h2.codegen-units=8
  done
done
python3 "$p/catch.py"
python3 "$p/register.py"
python3 -m unittest tests.test_i3929_p01_hyper_fork_near_115
make verify catalogue-check
```

Tool versions, hashes and comparison output are in offline.log.
Regenerate via catch.py --write and register.py --apply followed by
make catalogue. The original census result stays under prior_candidate.

## Inference and limits

These settings suffice to reproduce the two cleanup calls. The real
consumer, exact private fork revision and production CGUs remain
unknown. The five unequal extents, tracing TLS relaxation, recursive
call closure, method identity, final placement, independent LSDA ends,
CIE and personality stay open. No extra caller, reader, helper, twin
or gate credit. Next isolate the poll_loop inlining differences by
comparing its poll_read and poll_write calls.
