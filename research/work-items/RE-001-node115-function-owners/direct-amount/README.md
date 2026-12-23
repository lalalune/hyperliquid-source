# RE-001 #11362 · Direct L4 amount fields

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 8eac05938d3107ac39cd6b1439f2d35bba637010. Scope is this
directory. Propose one foundation / vendored-crates window for the
rmp-serde 1.3.0 field specialization in info-api context. The type name
Amount is inferred. The historical owner table says unknown.

## Evidence

ELF VA 0x260e470..0x260e509, FDE 0x11239e0. Both direct E8/E9 sites
in .text are calls inside 0x25ddf30, at 0x25de215 and 0x25de2db.
XMM0 receives triggerPx (+128) and origSz (+136). Byte +27 gates the
key. Both writes use 0x25e8bf0. Unlike the borrowed writer at 0x260f230
already compared by RE-012-info-l4-amount-115, this body consumes no
write error pair. It stores 0x8000000000000004 before normal cleanup.

The two RELATIVE addends resolve the formatter and sized release to
0x44a61d0 and 0x635de30. Both exits skip release at zero capacity.
The 16-byte exception table at 0x2295a4 matches the object exactly.
Its middle record covers offsets [66,77) including the value call,
with cleanup at +121. Key and formatter calls have no such cleanup.
The PLT jump at 0x63f0a50 reaches the _Unwind_Resume jump slot.

## Reproduce

Run from repository root with offline cached dependencies, Rust and
Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.

```sh
set -eu
d=research/work-items/RE-001-node115-function-owners/direct-amount
for out in work/da4xa work/da4xb; do
    bash "$d/build.sh" "$out"
    python3 "$d/replay.py" "$out" > "$out/result"
    cmp "$out/result" "$d/offline.log"
done
```

## Implementation and comparison

The probe uses dynamic-cloid's locked field harness and the MIT
RE-012-info-amount-chain-115 formatter as a separate rlib. A prior
162-byte build tail-jumped on normal release even with LLVM
--disable-tail-calls. A release compiler fence after deallocation
prevents that optimization here. It emits no hardware fence. This
models code generation and does not establish the original source.

Both clean builds reproduce offline.log. Raw 129/153, placed 153/153.
PLT32 +36/+73/+149 and GOTPCREL +52/+107/+141 use destination or slot
minus field VA minus four. No other masks. Only this FDE matches all
fixed bytes. All 169 single low-bit flips in code and exception data
fail. Text offsets equal VA minus 4096. No capture or probe execution,
transitive helper identity, full CFI, indirect caller census or gate
claim. Next compare the direct parent's remaining field calls.
