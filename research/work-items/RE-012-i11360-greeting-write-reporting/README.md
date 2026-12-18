# RE-012 / issue #11360: greeting-write reporting and codegen units

- Component: `transport`, Linux x86-64 node #115.
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `06723757c2eb7991553fcf5713a745665f711191`.
- Bounded question: does enabling `tcp-reports`, alone or with one driver
  codegen unit, explain the in-tree `Stream::write_timed` body at linked ELF VA
  `[0x2b7a290,0x2b7b523)`?
- Claim status: target observations and controlled negative comparisons. No
  function match, progress gate, network interoperability or live behavior is
  claimed. The separate matched model in `RE-012-node115-tcp-write-polls` is
  unchanged.

## Findings

The complete native FDE is 4,755 bytes, SHA-256
`2bf6ed624f7fb94712c9834aff1dabd860f718c380e11ab5812642eba3ce09cb`.
`replay.py` authenticates the full target and verifies seven direct timing
calls from their actual instruction bytes: five `Timespec::now` calls at
`0x5c842e0` and two `sub_timespec` calls at `0x5c84210`. At native body offset
1030, `ff 15` addresses GOT slot `0x64e7798`, whose RELATIVE destination is the
compression observer `0x47855c0`. Offsets in `records.json` name the four-byte
relocation fields, not the instruction starts.

Three independently authored Rust builds used the current `src/net-utils`
source, Rust 1.95.0, Thin LTO, overflow checks and 24 net-utils codegen units.
Two fresh target directories per row produced identical body bytes and complete
relocation lists.

| In-tree probe | `tcp-reports` | Driver CGUs | Body bytes | Relocation fields | Result against native |
| --- | --- | ---: | ---: | ---: | --- |
| `baseline/Cargo.toml` | off | 8 | 3,430 | 80 | extent mismatch |
| `Cargo.toml` | on | 8 | 3,615 | 87 | extent mismatch |
| `Cargo.toml` | on | 1 | 4,755 | 120 | equal extent, not a byte match |

Enabling reports adds 185 bytes and seven relocations, removing none: two
`Timespec::now`, one `sub_timespec`, three floating-point constant references
and one `net_utils::tcp::asynchronous::Compression::record`. This supports the
feature portion of the issue hypothesis. It does not close the body.

One driver codegen unit reaches the native extent, but only **306/4,755** raw
byte positions equal the target. Masking only the recorded four-byte PC32,
PLT32, GOTPCREL(X) and TLS fields leaves **234/4,275** equal non-field
positions. The mask does not assert operand destinations, TLS relaxations,
callee identities or semantic equivalence; this is not a relocation-qualified
match. Equal size alone is explicitly rejected as identity.

## Reproduce

Run from the repository root on Linux x86-64 with cached locked crates. The
recorded sandbox used Python 3.12.3, Rust/Cargo 1.95.0, GNU binutils 2.42 and
LLVM 18.1.3. No target executable was run.

```sh
p=research/work-items/RE-012-i11360-greeting-write-reporting
for suffix in '' '-b'; do
  CARGO_TARGET_DIR="work/i11360-greeting-baseline$suffix" RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 rustc --release --offline --locked \
    --manifest-path "$p/baseline/Cargo.toml" -- -Ccodegen-units=8
  CARGO_TARGET_DIR="work/i11360-greeting-reports$suffix" RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 rustc --release --offline --locked \
    --manifest-path "$p/Cargo.toml" -- -Ccodegen-units=8
  CARGO_TARGET_DIR="work/i11360-greeting-reports-cgu1$suffix" RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 rustc --release --offline --locked \
    --manifest-path "$p/Cargo.toml" -- -Ccodegen-units=1
done
python3 -B "$p/replay.py" --build-root work/i11360-greeting
python3 -B "$p/replay.py"
python3 -B -m unittest tests.test_transport_greeting_write_reporting_115 -v
```

`replay.py --build-root work/i11360-greeting --write` regenerates the retained
hex bodies and `records.json` from those six target directories. Without
`--write`, newly extracted evidence must equal the committed evidence.

The fresh sandbox initially lacked several registry packages. Analysis stayed
offline: repository-vendored sources supplied the same locked versions, and six
platform-only packages were copied from an existing local Cargo source cache.
A temporary Cargo patch configuration selected those sources; it is not part of
the contribution. The committed manifests and lockfiles retain ordinary
registry identities. A subsequent build of the clean committed reporting
manifest reproduced the 4,755-byte retained body and all 120 relocation rows.

## Controls, results and limitations

Seven unit tests pass. They authenticate the target and native call fields;
reject redirection at each of the eight selected call fields; corrupt each of
the three retained bodies; require the exact reporting-symbol delta; reject a
changed repeat-build claim and inflated comparison metrics; and assert that the
4,755-byte candidate is neither raw-equal nor relocation-field-masked-equal.
Two builds per variant are the reproducibility denominator, not two matches.

No bytes are added to `research/byte-windows.json`; unequal candidates receive
no aligned comparison and the equal-extent candidate is not good enough to
register. LSDA/unwind tables, instruction-level differences, relocation
referents, callees, data, runtime behavior and the other greeting/frame polls
remain unclosed. This packet does not complete issue #11360's connection
sequence, codec emulation, `Client` transport, peer limits or reconnect work.
No captured execution, public connection, signing, key or chain action was
used, and no hosted CI result is claimed.

Next question: which instruction regions and inlined helpers distinguish the
in-tree one-unit body from the already matched standalone `write_timed` model?
