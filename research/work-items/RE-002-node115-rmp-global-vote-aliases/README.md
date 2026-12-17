# RE-002 · Correct five global vote method names

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [global vote census](../RE-008-alt-global-votes/) contains equal
118-byte compiler sections for multiple methods. With only the
instructions, a tuple or struct error can explain a newtype error.
Checking the paired method symbols, full caller sites, and the data
at operand offset 16 changes five method names in the registry.

| FDE | Historical method | Corrected method | Payload |
| --- | --- | --- | --- |
| 0x4892d40 | tuple_variant | struct_variant | VoteGlobalAction |
| 0x4893590 | struct_variant | newtype_variant_seed | SetGossipPriority |
| 0x4893910 | struct_variant | newtype_variant_seed | SetBole |
| 0x4893c10 | tuple_variant | newtype_variant_seed | VoteGlobalAction |
| 0x4893d10 | struct_variant | newtype_variant_seed | GossipPriorityGasAuctionChange |

The 118-byte source, target and original six relocation fields for
each FDE are unchanged. All nine sites, including four controls,
remain at 95 raw equal bytes each. No byte credit changes.

## Identity checks

[Rebuild](rebuild.py) demangles the fresh compiler symbols and ignores
only crate disambiguators. For each instruction-compatible candidate
it checks the compiler's string descriptor relocation, length and
bytes against the native R_X86_64_RELATIVE pointer. The addresses
`0x649a378`, `0x649a388` and `0x649a398` point respectively to
`tuple variant`, `struct variant` and `newtype variant`. All five
historical names reproduce the wrong descriptor. The controls
`0x4892b50`, `0x4892dc0`, `0x4893030` and `0x48931b0` retain
their existing method names.

Of 46 caller sites, 45 have matching complete callers outside their
relocations. All 25 struct variant sites in the 5,016-byte caller at
`0x5352b70` have one demangled method name. Their Rust compiler
symbols differ by generated visitor identity. The evidence does not
select any one generated visitor over the others.

A one-variant probe generates the newtype method for VoteGlobalAction.
Its 713-byte enclosing caller differs from the native 607-byte FDE at
`0x478ede0`. Preserve that discrepancy. The latter invokes
`0x4893c10` at operand 498 and a 351-byte payload reader at
`0x535af40` at operand 110. The reader references `VoteGlobalAction`
at `0x454da0` and invokes `0x478ea40`. Only the 118-byte
UnitVariantAccess method is identified here.

## Replay

The [comparison](comparison.json) retains the historical and corrected
names, discarded aliases, caller evidence and raw comparisons. The
[offline log](offline.log) covers two locked builds. The change to the
probe below applies only to a scratch copy. No node execution is needed.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-global-vote-aliases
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
