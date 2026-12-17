# RE-002 · Serde JSON side and Boolean sequence readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and outcome

Can the same 109-byte SeqAccess body represent three distinct JSON
sequence elements? The [probe](probe/src/main.rs) instantiates the two
observed side alphabets and a Boolean through a derived struct.
Repeating fields keeps the individual next-element methods visible.
The probe struct is synthetic. No original source or Cargo graph is
inferred from it.

The Rust 1.95.0 build emits three symbols with the same unlinked
body. The original HSE2 rows 137, 143 and 144 each differed at
literal byte 100. At that offset the new compiler emits 2 for the
absent-element encoding. The three comparisons improve from 306 to
309 of 327 raw bytes, matching 303 of 303 bytes outside the six
four-byte RELA fields. All zero operands remain unmodified.

## Identity checks

[Comparison details](comparison.json) include all 202 .text FDEs of
the same length, all six qualifying starts and each of the 18
source-to-payload trials. Three starts already in the trading JSON
packet are controls. The target was used to select the methods.

| Start | Control | Payload evidence |
|---|---|---|
| `0x1d6f5b0` | `0x3eed080` | OrderCore side with B, Bid, A and Ask |
| `0x1d708b0` | `0x3ef1130` | Boolean with the Expected literal “a boolean” |
| `0x1d70ce0` | `0x3eecbf0` | Vault side with D and U |

Nine native caller sites support the separation. In particular,
`0x1ec1710` calls the Boolean at operand 10247 and the vault side at
10281. The second Vault caller does the same at 11992 and 12032.

Every method calls a 303-byte stream predicate at operand 19. At
operand 66 the Boolean path reaches a 473-byte decoder and the enum
paths reach 641-byte decoders. All match the corresponding compiler
methods outside their relocations. The two enum decoders also have
the same unlinked bytes. Following their operands 128 and 229 gives
two distinct pairs of enum-access methods, 361 and 491 bytes for the
order book, 295 and 413 bytes for the vault. Both methods of each
pair agree with the compiler's ordered name table including lengths.

The callee reuse audit preserves four size mismatches across different
payloads. The 12 rejected assignments, three control readers, callers,
variant methods and data are all uncredited. Concrete type names beyond
the observed literals are probe names. Linked call displacements and
whole-program equivalence remain unresolved.

## Offline replay

Two clean [offline builds](offline.log) with the vendored source set
and explicit target produced matching objects. No resulting executable
runs. [Serde](SERDE-LICENSE-MIT) and [serde_json](SERDE-JSON-LICENSE-MIT)
retain their upstream licenses. Besides the payload checks, the verifier
rejects 303 individual corruptions, six shifted starts and six missing
operand records.

```sh
set -e
p=research/work-items/RE-002-node115-serde-json-side-sequences
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_HOME="$tmp/empty" CARGO_BUILD_JOBS=2
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
for i in 1 2
do
  cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu \
    --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$PWD/src/node-runtime/vendor\"" \
    --manifest-path "$p/probe/Cargo.toml" --target-dir "$tmp/build-$i" -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/x86_64-unknown-linux-gnu/release/deps"
done
```
