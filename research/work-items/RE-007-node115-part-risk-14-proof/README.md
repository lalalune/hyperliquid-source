# RE-007 #3916 · risk-14 · numeric callbacks of the #115 open-interest cap

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and evidence revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Boat refresh reported missing Git object 4a0ae78878776c0e0cba2945bd3fdebedb1eb787.
The assigned crate, prior comparison, std census and progress file had no tree
diff against local origin/main 668936e31c520e6c4940a0b963c5bbdc6ecee29a.
No public PR queries or pushes. Integration handles overlap and PR limits.

## Question and credit

Can typed Rust identify the two numeric callbacks at the cap format boundary,
including their outstanding operands? The dependency-free no_std lib.rs project
function already models checked arithmetic, diagnostics and the sentinel or
format fields. tests/projection.rs covers its thresholds, signs, rounding and
keys. RE-007-node115-price-retention-messages already establishes rendering in
the downstream price-list crate. RE-004-i3908-b10-cap-count-scan-and-amount
rebuilds the 420-byte cap function (371 equal bytes, 49 unresolved). Its model
kind formatter uses placeholder strings. No extra credit for these results.

Only tests/display.rs adds Rust, with independent core::fmt adapters and one
integration test using project. The packet supplies verification and logs.
Proposed replacements for the coordinator, in ELF virtual addresses:

| Wave3 row | cap load | inferred input | ET_REL equal | registered | predicted |
|---|---|---|---:|---:|---:|
| node115-fde-twin-46f3b70 | 0x447c734 | mapped u32 | 39/51 | 43/51 | 51/51 |
| node115-fde-twin-44e5c20 | 0x447c760 | scaled f64 | 39/51 | 43/51 | 51/51 |

## Observations and method

The authenticated 101-instruction cap FDE has local jump targets on instruction
boundaries. Its first and third argument pointers at 0x447c72a and 0x447c756
select stack +12 and +16. The corresponding RIP loads and RELATIVE addends
in offline.log locate the callbacks independently of their bodies. Each is
one straight-line path with a call and return. The old wave3 placed.bin differs
at offsets 12–15 and 31–34 in each. The earlier 20-byte field twin label alone
cannot identify either scalar type.

The compiler emits GOTPCREL for the scalar Display and core::fmt::write,
and PC32 for the local two-byte default descriptor. Match exact external
symbol names against RE-002-node115-std-census, rehash those helper bodies
and require a unique .got RELATIVE slot per helper. For the ambiguous c000
literal use the RDX LEA in the disjoint 0x150d0c0 adapter and check its bytes
against the object. This assumes descriptor pooling and tests that prediction
twice. Compare S+A-P (GOT slot for indirect references) and every intervening
slice separately. No masked fields, code edits or target displacement inputs.
The raw relocation records, hex and disassembly excerpts are in offline.log.
Inner controls flip one bit of each of six real target fields after admission
and require rejection at that exact field.

At indexed FDE sites 0xef8da4 and 0xec4720, independently predict both 24-byte
records using object range/CFI, the peer CIE and caller-derived function starts.
The verifier checks actual zR records and the object PC32 relocations. These
48 bytes are separate from code coverage. Explicit width and precision in
the host test challenge forwarding versus nested default formatting at the
first formatted product and negative multiplier, straddling the key cutoff.
Those outer flags are a host probe. Native type names, full link layout,
allocator, diagnostic side effects, selector callback identity and caller
placement remain outside this proof. Next resolve the selector's literal
placements independently. No registry or gate edits.

## Offline replay from root

Baseline make doctor and make verify passed (15081 manifests). Python with
Capstone 5.0.7 and pyelftools 0.32, rustc 1.95.0. The verifier invokes rustc
with --edition=2021 --target=x86_64-unknown-linux-gnu -O --crate-type=lib
--emit=obj. Only authored Rust runs. Test log removes blank lines and variable elapsed time.

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-part-risk-14-proof
s=src/node115-open-interest-cap
mkdir -p work
python3 "$p/verify.py" | diff -u "$p/offline.log" -
for mode in '' '--release'; do
  cargo +1.95.0 test -q --locked --offline -j2 --manifest-path "$s/Cargo.toml" --target-dir work/r14-build $mode -- --test-threads=1 |
    sed -E 's/finished in [0-9.]+s/finished/'
done | sed '/^$/d' | diff -u "$p/tests.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
