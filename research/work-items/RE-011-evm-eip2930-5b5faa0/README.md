# RE-011 #3918 | Legacy and Eip2930 payloads and the Vec address writer

Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference ab47b2846f with the [MessagePack record packet](../RE-011-evm-rmp-signed-5b63fb0/).
Can one Rust build reproduce the Legacy and Eip2930 dispatch targets?

## Observations

Complete .eh_frame FDEs at ELF virtual addresses, exclusive ends.
The address serializer belongs to vendored-crates. Only the four
payloads count toward first-party evm.

| Inferred role | FDE | Raw equal | RELA fields | Equal outside fields |
|---|---|---:|---:|---:|
| TxEip2930Wire via FallibleWriter | 0x5b5faa0..0x5b5fd42 | 588/674 | 23 | 582/582 |
| TxEip2930Wire via Vec | 0x5b5fd50..0x5b60147 | 934/1015 | 22 | 927/927 |
| TxLegacyWire via FallibleWriter | 0x5b5ea70..0x5b5ecf0 | 557/640 | 22 | 552/552 |
| TxLegacyWire via Vec | 0x5b5ecf0..0x5b5f181 | 1081/1169 | 23 | 1077/1077 |
| FixedBytes<20> via Vec | 0x4e2e020..0x4e2e3fe | 963/990 | 8 | 958/958 |

The two previously compared field dispatchers at 0x5b6c070 and
0x5b69bb0 jump at 0x5b6c245 and 0x5b69e22 to Eip2930.
The Legacy jumps are at 0x5b6c105 and 0x5b69c5b. The Legacy Vec
call at 0x5b5ef4e resolves to the same address writer as Eip2930.
The Legacy payload count is six or seven based on the optional
chain ID at +0, as in the [Vec field analysis](../evm-family3-legacy-payload-115/).
The FallibleWriter calls 0x4efffd0 at 0x5b5eb20. Its complete 244
bytes match outside relocation fields as a control. Vec instead
inlines the optional quantity.
The call at 0x5b5ff5c selects the address body by its relocation at +525.
0x4e2e03b tests the serializer byte at +26 and branches to 0x4e2e2bb
when zero. The other path writes the 0x prefix and tests the CPU cache
through 0x64dfa60 (0x6500098). The initialization slot 0x64dfa68
resolves to 0x5cadd50. The alphabet at 0x455d40 and the SSSE3 helper
at 0x4ef75a0 agree with the hex encoding in the compiled dependency.

## Implementation and comparison

The locked record harness provides the five variants, dependencies
and entry points. build.sh brings the wire module into the probe crate,
inlines quantity and TxKind serialization, and adds two Bytes fields to
a peer to vary field calls. The separate library probe produced 675
and 1,016 bytes with a six-byte wide quantity call. These are codegen
experiments. Neither the source crate layout nor the peer is claimed
as a recovered node type.

Two independent rustc 1.95.0 builds (LLVM 22.1.2, ThinLTO, opt-level 3,
overflow checks, v0 names, 16 codegen units, --emit=obj) give the same
five whole STT_FUNC bodies and census. Only terminal .llvm.<digits>
promotion suffixes are removed from reported names after symbol resolution.
bodies.bin contains the original object bytes. census.json records
target bytes, unequal offsets, helper comparisons, constants including
AccessList, CFI, and instruction-level destinations. No LSDA. Masks
cover only four-byte PC32, PLT32 and GOTPCREL fields with zero object
placeholders and -4 addends. 4,123/4,488 raw bytes agree, 4,096/4,096
outside 98 fields. No raw-identical body.

## Reproduce

From repository root with cached locked crates, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33 on Linux x86-64.

```sh
M=research/work-items/RE-011-evm-rmp-signed-5b63fb0
E=research/work-items/RE-011-evm-eip2930-5b5faa0
W=$(mktemp -d work/eip2930.XXXXXX)
(cd "$E" && sha256sum -c MANIFEST.sha256)
for x in a b; do
    bash "$M/build.sh" "$W/mp-$x" "$x"
    bash "$E/build.sh" "$W/mp-$x" "$W/full-$x"
done
bash "$E/build.sh" "$W/mp-a" "$W/full-renamed" renamed
for x in a b; do
    python3 -B "$E/census.py" "$W" "$x" > "$W/$x.log"
    cmp "$E/offline.log" "$W/$x.log"
done
bash "$E/test.sh" "$W/mp-a" "$W/full-a"
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

Use --write to regenerate before initial registration via register.py
and make catalogue. Short, long and shifted ranges, each omitted field
and every single unmasked byte flip fail. Changing gas to gaX leaves
three payload bodies unchanged but fails the target literal test
at 0x93e4a1. The Legacy Vec immediate changes at +502.
checks.rs exercises create and call with boundary integers,
eight ordered keys and positional and named modes. A first fixture
expected hex in default mode and failed with c4 14. The two modes now
independently check binary length 20 and human-readable length 42.

Legacy checks cover None, Some(0), Some(u64::MAX) and named and
positional container lengths. Forcing the optional serializer inline
produces 942 and 1,165 bytes. Preventing inlining gives 640 and 1,071.
Removing its inline attribute gives both complete matches in one build.

Six previously registered exact-copy windows for Eip1559, Eip4844
and Eip7702 also reproduce in these same builds. See controls in
census.json for source and target hashes, offsets and raw differences.
These controls compare full FDEs, CFI and bodies outside relocations.
They add no window credit and do not resolve all their nested calls.

## Limits

Both wide quantity and Uint helpers differ in extent. The FallibleWriter
map, array and string helpers differ as well. Other local helper checks
in offline.log carry no separate credit. Transitive data, full runtime
feature dispatch, vtables, original linking and component coverage remain
open. No node execution or gate request. See the [wide adapter](../RE-011-evm-rmp-wide-4f00770/) for the two wide
quantity callees at 0x4f000d0 and 0x4f00770.
