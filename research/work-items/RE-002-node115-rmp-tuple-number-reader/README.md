# RE-002 · MessagePack number dispatch for a tuple reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope

HSE1 record 1419 (`node115-i3929-hse-34181b0`) covers the 707-byte FDE
at `0x34181b0`. The original `rmp_serde::decode::any_num` candidate
matched 632 bytes. Of ten compiler symbols with this extent in the global
votes probe, a single one matches all 643 non-relocation bytes. That
compiler symbol is also unique to this FDE across all 65 candidates in
the target .text section. Both searches use the target for selection.

The new raw STT_FUNC matches **657 of 707** bytes. Its 16 four-byte
RELA operands have their original compiler zeros, including the PC32
at offset 473. The previous compiler had that operand at 474. Reusing
the old field list on the new body fails. Both layouts, the historical
comparison and all ten candidate comparisons are retained in
[comparison.json](comparison.json). No linked bytes are claimed.

## Independent witnesses

The marker dispatch references 33 offsets at `0x779680`. Each target
offset reaches the same internal block as its compiler entry. The offset
473 operand refers to a 24-byte descriptor at `0x64622f0` with the
27-byte short-read message and final word 37. The other 14 references
are direct calls to twelve distinct Serde visitor FDEs. All match the
compiler's associated visitor methods outside their own relocations
and share the Expected table at `0x646d650`. Its formatter prints
`a tuple of size 2`.

Three independently registered 6,041-byte queue readers at `0x1b463b0`,
`0x339d080` and `0x49a56d0` also match the compiler caller outside its
fields. Each reaches this method through GOT slot `0x64e4238` at operand
826. These are uncredited checks. The harness uses `Time` and
`EthEventId` as its tuple elements. The recovered evidence establishes
the two-element Serde specialization, leaving those exact element type
names and the original crate graph unproven.

## Replay

Use the same scratch-only global vote probe as the global vote aliases
packet. The two [offline runs](offline.log) used separate Cargo target
directories. The verifier also rejects each of 643 one-bit corruptions,
16 omitted fields, both one-byte shifts and the obsolete field list.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-tuple-number-reader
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
