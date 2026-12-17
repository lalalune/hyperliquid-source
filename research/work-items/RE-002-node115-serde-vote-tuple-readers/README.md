# RE-002 · Serde tuple readers for vote tracker payloads

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope

HSE1 records 851–854 and 1350–1353 were unqualified near matches.
The independent RE-008 global vote probe emits four Serde
`TupleVisitor::visit_seq` symbols for the byte-slice sequence path.
There are two distinct whole STT_FUNC bodies. Each has seven real
RELA fields whose four zero bytes remain unchanged.

The eight replacements match 2,729 of 2,948 bytes directly, up from
2,713. All 2,724 bytes outside those 56 operands match. The existing
offsets, field widths and addends are unchanged. No linked bytes are
claimed. [comparison.json](comparison.json) retains the previous
comparison, identity controls and direct scores for both templates
across 103 and 93 same-length FDEs. Selection used this target.

## Distinguishing the four compiler symbols

| Second tuple element | HSE1 sites | Separate control |
|---|---|---|
| HashHardQuorum, L1Hash | `0x1817250`, `0x2f9a6e0` | `0x47ec640` |
| HashHardQuorum, AbciDigest | `0x1822880`, `0x2f9bff0` | `0x47fb600` |
| UniqueKeyState, L1Hash | `0x181ba90`, `0x2f9a570` | `0x47fbb60` |
| UniqueKeyState, AbciDigest | `0x1817760`, `0x2fa6420` | `0x47fc6f0` |

For each of the twelve sites, the compiler's tuple reader caller and
the corresponding native caller agree outside the caller operands.
Operand 1144 reaches the measured routine. Its two invalid-length
paths share the tuple-of-two formatter. Operand 214 calls a 131-byte
payload deserializer whose Expected table resolves the payload name.

The two competing hash arguments produce identical method bytes. To
distinguish them, the verifier follows the same caller's sibling
operand 1949 or 1881. In the quorum path two further direct calls lead
to a formatter for the tuple struct `L1Hash` or `AbciDigest`. In the
unique-key path two calls lead to a map reader loading the six-byte or
ten-byte name at operand 280. Each rejected alternative is retained.
Other generic parameters remain harness labels.

The overflow location names `serde_core/src/de/value.rs` line 1096,
column 17. Compiler and target paths have different roots. The reuse
audit checks the actual callee destinations separately at four sites
per body. It resolves the panic call through its GOT slot. This audit
does not contribute bytes. Four previously registered readers, all
callers, helpers and formatters are witnesses only.

## Replay

Run the same scratch probe as the global vote aliases packet. The two
[offline runs](offline.log) used separate Cargo targets. Controls include
2,724 single-bit corruptions, 56 omitted fields, 16 shifted FDEs and
the twelve key alternatives.

```sh
set -e
p=research/work-items/RE-002-node115-serde-vote-tuple-readers
v=research/work-items/RE-008-alt-global-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
mkdir -p "$tmp/$v"
cp -a "$v/harness" "$tmp/$v/"
ln -s "$PWD/src" "$tmp/src"
python3 -B - "$tmp/$v/harness/l/src/votes.rs" <<'PY'
import hashlib,sys
from pathlib import Path
p=Path(sys.argv[1])
s=p.read_text()
before="pub fn run(b: &[u8]) {"
assert s.count(before)==1
p.write_text(s.replace(before,"#[derive(De)] enum VotePayloadProbe { VoteGlobalAction(VoteGlobalAction) }\n"+before+" use_it::<VotePayloadProbe>(b);"))
assert hashlib.sha256(p.read_bytes()).hexdigest()=="47c5e3de4b7f68fbc47138cee6d3b3210095930809653e3d52a7cf119a6ee78e"
PY
for i in 1 2
do
  export CARGO_TARGET_DIR="$tmp/build$i" CARGO_BUILD_JOBS=2
  export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
  cargo +1.95.0 rustc --release --locked --offline --target x86_64-unknown-linux-gnu \
    -p alt_state_decode_bin --manifest-path "$tmp/$v/harness/Cargo.toml" -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
done
```
