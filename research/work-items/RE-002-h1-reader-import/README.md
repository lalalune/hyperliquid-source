# RE-002 #3929 · Hyper HTTP/1 body reader at 0x14dc5d0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates. Reference 502d6f4a3a. Static
comparison only. Does changing the library that consumes the TLS client
explain the [one-opcode miss](../RE-002-i3929-p01-hyper-fork-near/)
without changing Hyper or the release flags?

## Evidence

The complete ELF VA FDE [0x14dc5d0, 0x14dcda6) matches the 2,006-byte
ThinLTO Conn::poll_read_body STT_FUNC at 1,809 raw bytes and all 1,778
bytes outside 57 PC32, PLT32 and GOTPCREL fields. Each field excludes
only four compiler RELA bytes. The unlinked object retains zeros there.
Two clean builds per variant agree. reader.bin holds the positive object
body. records.json preserves hashes, differences, fields, decoded node
destinations, CFI and exception tables. No node operands are inserted.

The unchanged consumer reproduces the old digest and sole fixed miss
at +1955. The bytes before the call change from 48 8d 7c 24 78 to
48 8b 7c 24 78, passing the stack value instead of its address. The
+1960 PLT32 operand leads to 0x14d4f60. Its actual compiler referent
changes from 173 to 206 bytes. All 186 fixed bytes now agree. Four
GOT calls resolve through 0x64df4a0 to 0x635de30 and the unwind call
lands at 0x63f0a50.

The positive reader's object symbols give these additional comparisons.
All addresses are ELF VAs. The seven helpers receive no new credit.

| Field | Destination | Role | Object / target bytes | Fixed equal | LSDA bytes |
| ---: | --- | --- | ---: | ---: | ---: |
| 67 | 0x15c3480 | Decoder::decode | 7945 / 7945 | 7113 | 320 |
| 1616 | 0x14dcf10 | State::try_keep_alive | 583 / 583 | 515 | absent |
| 1627 | 0x14dbf90 | Conn::maybe_notify | 1153 / 1153 | 977 | 80 |
| 1716 | 0x14e28d0 | Reading Debug | 428 / 428 | 376 | absent |
| 1777 | 0x14cac50 | reserve | 127 / 142 | unaligned | unchecked |
| 1945 | 0x14d4470 | Poll drop | 54 / 54 | 50 | absent |
| 1960 | 0x14d4f60 | io::Error drop | 206 / 206 | 186 | 16 |

The reader's 92 LSDA bytes agree. All qualifying bodies have equal
CFI after trimming trailing zero padding and equal emitted LSDA bytes
where present. Shifting by one, flipping the first bit and omitting
the first field each reject every qualified comparison.

The Continue response at 0x464f6f and message literals agree. Four
callsite/metadata pairs have reciprocal pointers and name events at
z_forks/hyper-fork/src/proto/h1/conn.rs lines 293, 303, 314 and 322.
The five panic Locations agree on lines and columns. The object file
path is shorter by the z_forks/ prefix. The 32-byte table at 0x63fa5a0
agrees before dynamic relocation. Its method slot points to 0x5d00090.

## Reproduce

From the repository root, prepare work/i11tls exactly as in the
[client poll packet](../RE-002-h2-client-eos/#reproduce), through
the tls-only-probe.patch step. This reuses the locked MIT Hyper 0.14.16
and hyper-tls 0.5.0 probe including its inferred fork changes, h2
0.3.26, http 0.2.12, Tokio 1.53.1, tracing with log and jemalloc.
Use fresh output directories for **each** consumer. They share Cargo
artifact names. A shared-directory exploratory comparison appeared to
depend on import limits 140 versus 141. An isolated original consumer
still failed at 141 and 150. The comparisons below use default LLVM
import settings throughout. No executable is run.

```sh
p=research/work-items/RE-002-h1-reader-import
cp -R work/i11tls work/i12mix
patch -d work/i12mix -p1 <"$p/consumer.patch"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for variant in orig mix; do
  h=work/i11tls
  if test "$variant" = mix; then h=work/i12mix; fi
  for copy in a b; do
    cargo +1.95.0 build --release --offline --locked --manifest-path "$h/Cargo.toml" --target-dir "work/i12$variant-$copy" --config profile.release.package.hl_hf_probe.codegen-units=3 --config profile.release.package.h2.codegen-units=8
  done
done
python3 "$p/reader.py"
python3 "$p/register.py"
python3 -m unittest tests.test_i3929_p01_hyper_fork_near_115
make verify catalogue-check
```

Tool versions and hashes are in offline.log. Regenerate with reader.py
--write and register.py --apply followed by make catalogue. The registry
test checks the replacement then replays the original negative assertions
on prior_candidate.

## Inference and limits

The consumer boxes the GET error and exposes a blocking wrapper from
the probe library. This combination suffices to change cleanup codegen
at three probe CGUs and eight h2 CGUs. The individual causes, actual
node settings, exact fork delta and real consumer remain unknown.
Cross-object destinations, recursive helper closure, data placement,
method identity, CIE/personality and independent LSDA ends stay open.
The positive build loses the standalone poll_catch in these CGUs.
Next isolate the two consumer changes to recover its 1,194-byte
extent at 0x14dd2d0. No twin or gate change.
