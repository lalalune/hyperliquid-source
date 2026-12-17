# RE-005 #3912 · ValidatorL1VoteAction by-value token writer

Action-wire, node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Reference 1b11c15475. Static only.

## Evidence

The [outcome probe](../RE-005-node115-outcome-wire/README.md) places
the validator vote in Action arm 21. The E8 at 0x2bcff8a in
0x2bce570 reaches 0x2912e50. The corresponding site at 0x2bcd60a
in 0x2bcbbf0 reaches 0x290f3d0. Both parents are 10,613 bytes.
The two child FDEs each reference a seven-entry table at operand
+63, seven copies of the type name, keys D, G, C, P, Q, O, E
in code order and the five E field names. Each loads the token
word from r14+8 at +1474 before passing it to 0x25d4db0 at operand
+1487. The previous derive passes the address instead, loads
`Unvalidated` at operand +1481 and emits 2,169 bytes.

## Implementation and comparison

[build.sh](build.sh) builds the locked [RE-010 harness](../RE-010-alt-action-serializers/README.md)
as the control, then compiles a copy of its MIT Rust payload crate
with just the E token field changed. [token.rs](token.rs) retains
both newtype names and passes the u64 through a separate generic
writer. It models the observed call convention. The exact original
organization is unknown.

| FDE start | Size | Raw | Fixed | LSDA |
| --- | ---: | ---: | ---: | ---: |
| 0x290f3d0 | 2157 | 1925 | 1917/1917 | 144 |
| 0x2912e50 | 2157 | 1924 | 1917/1917 | 144 |

Two full function symbols with identical emitted bytes, one distinct
body and one reuse. Zero raw matches, two relocation-qualified.
Only four-byte PC32, PLT32 and GOTPCREL operands with addend -4
are masked. The two specializations are paired by increasing size
of the newtype-variant callee at +116, an inference only. Swapping
the pair leaves the byte and literal results unchanged. The labels
and reuse treatment follow the RE-010 literal-based rule.

[comparison.json](comparison.json) gives the full source and target
hashes, difference offsets, all 120 operands, per-site helper
comparisons, CIEs after checked personality displacement normalization,
CFI and raw LSDA. Literal lengths and table destinations are checked
against the object. At 18 of the 40 symbol operands per copy the
resolved helper body agrees outside its own relocations. Repeated
sites are included. No helper credit. The edges list gives operand
offset, target address or GOT slot, source symbol without its hash,
source and target sizes and fixed-byte match. Zero size means no
unique object or no FDE there. Null means no aligned comparison.

## Reproduce

Run at repository root with Python 3.12.3 and Rust 1.95.0, cached
locked dependencies, overflow checks, opt-level 3, ThinLTO and
three codegen units. No built program or captured executable is run.

```sh
p=research/work-items/RE-005-i3912-vote-token
for n in a b; do
  bash "$p/build.sh" "work/vfresh11$n"
  python3 "$p/check.py" --objects "work/vfresh11$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Both builds](offline.log) agree. The replay rejects mutations to
the first and last fixed byte, token load, call opcode and both
ends of each table. The Action wrappers are 10,571 bytes in this
probe. The token helper is 44 bytes versus 250. The newtype-variant
callees are 323 and 458 versus 345 and 529. The remaining callees,
GOT bindings, data beyond the checked literals and linked layout
stay open. No gate change. Next test the serializer placement
needed to inline the two Content allocations into the token helper.
