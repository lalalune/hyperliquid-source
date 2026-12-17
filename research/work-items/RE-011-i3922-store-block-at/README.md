# RE-011 · #3922 · Block lookup by selector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice B, bx_f8vypmgd_agent-1. The question was whether Rust could reproduce the
error merge in the shared evm_store.rs:488 poll. This adds one complete
relocation-qualified FDE. The earlier partial and both callers already covered
by store-projections are unchanged. The comparison reuses the MIT harness
from [store-block-at-partial](../RE-011-i3922-store-block-at-partial/README.md)
and verifier logic from [store-projections](../RE-011-i3922-store-projections/README.md)
at base 5978c354e7.

## Evidence

- Change types: non-ui
- Proof of change: The full ELF VA range `0x2a0bf50..0x2a0c2ce` (exclusive end)
  improved from 756 to 821 raw-equal bytes of 894. The other 73 differences
  are inside 19 object relocations. The direct-map control still has 65
  differences outside those fields. No raw-equal body is claimed.
- Runtime logs: [Offline Rust and Python output](offline.log) and
  [raw difference offsets, object relocations and target bindings](records.json).
  Only the Rust harness ran. The captured executable was inspected statically.
- Test results: Three Rust tests cover layouts, selector branches, error
  propagation and resumption followed by cancellation. The verifier rejects
  unmasked comparison and text corruption. The variant checks reject the
  old conversion, swapped table entries, wrong column and a split binding.

## Binary observations

The direct calls at 0x2a0b3fa, 0x2a0ba32, 0x2a0c37e, 0x2a0c9d6 and
0x2a23d76 resolve to this FDE. At +0xf1 the state byte selects one of four
entries at 0x6012a4. The table at 0x6012b4 dispatches selector tags 0..2
to use the saved height, 3 to zero, 4 to immediate absence and 5 to its
payload. The initial path copies the byte vector and retains the shared
handle. The inner poll at 0x2a0c08e calls 0x2a191e0. Tag 3 suspends with
output 4 and state 3. A ready result releases the inner future at 0x2a0c151.
On tag 2 the branch at 0x2a0c15c sets output tag 3 and the error byte
0x27. The merge stores that byte at +0x10 and the error payload from +0x18.
Tags 0 and 1 retain block data. See the disassembly command below.

## Interpretation and limits

The candidate stages the fetched Result in an Option, transposes it and
propagates the error with From. This reproduces the stack slots for the
first word and byte (rsp+0x10 and rsp+0x18) and the r9b error tag. Replacing
that expression with map(Some).map_err(...) produces the same length and
different register choices. Source spelling and private types remain inferred.
The database poll, drop glue, allocator and unwind behavior are external edges.
The block payload is opaque. Test-only error injection and the suspend sentinel
exercise the harness and imply no reserved heights in the node.

The masks are exactly the four-byte PC32, PLT32 and GOTPCREL fields from
the unlinked object. The selector reference has addend +12, so its effective
address is the same table symbol plus 16. All other addends are −4. The
verifier checks 11 unique symbol bases in both directions and compares all
ten PC32 entries relative to their respective tables. It also checks the
relocated panic Location at 0x6444ff8 including the filename bytes and
488:42. Source spacing preserves that coordinate. No placed bytes, linked
image equivalence or component identity are claimed. The range poll at
0x2a0acc0 remains a separate question.

## Reproduce from the repository root

Use Python 3 with pyelftools 0.33 and cached Cargo dependencies. The release
profile uses rustc 1.95.0, opt-level 3, ThinLTO, one codegen unit and overflow
checks. The verifier extracts the poll from save-temps compiler output.

```sh
p=research/work-items/RE-011-i3922-store-block-at
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2a0bf50 --stop-address=0x2a0c2ce artifacts/node/115/hl-node
```
