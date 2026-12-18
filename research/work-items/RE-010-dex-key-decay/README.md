# RE-010 #3920 · What does the JSON key tracker write under d?

DEX registry, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of the nested record writer and its callers and direct
callees. No gate request.

## Reproduce

Use Linux x86-64, rustc 1.95.0, Python 3 with pyelftools 0.33 and the
offline cache for the [MessagePack key tracker probe](../RE-007-node115-dex-registry-rmp-key-tracker/probe)
from 0804ea93f0, tree b0f7c6c283eaef8104ff7772175f04b70bc10afa.
From the repository root run

~~~sh
p=research/work-items/RE-010-dex-key-decay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-key-decay.log
cmp "$p/offline.log" work/dex-key-decay.log
~~~

The first run used --write. Each run uses fresh directories in work/,
compiles the independent Rust probe and compares whole STT_FUNC sections
with the target FDEs. Neither probe nor captured node runs. The script
uses the original Cargo.toml.in and Cargo.lock, switching their itoa
selection from 1.0.19 to the repository's vendored 1.0.11. It calls
cargo +1.95.0 build --offline --locked --release -j5 with opt-level 3,
checked overflow, ThinLTO, -C save-temps, remapping the serde_json
1.0.154 path to /home/ubuntu/hl/code_Mainnet/z_vendor/serde_json.
[moh](../RE-010-dex-moh/census.py) and
[json-moh](../RE-010-dex-json-moh/census.py) supply the ELF, placement,
unwind and symbol readers. See the [log](offline.log),
[unlinked section](bodies.bin) and [full comparison](census.json).

## Evidence

All addresses are ELF VAs. Every parent has a call instruction at
+0xab. Its compiled PLT32 at +0xac names the serialization of KeyDecay,
the type of PerpDexKeyTracker.d. Caller and callee extents both match.
The final two columns refer to the nested writer.

| Parent | Parent raw | Callee, exclusive end | Raw | Outside 20 fields |
|---|---:|---|---:|---:|
| 0x2752560 | 603/675 | 0x2751a50..0x2751c45 | 422/501 | 421/421 |
| 0x4207c20 | 610/675 | 0x4207750..0x4207945 | 429/501 | 421/421 |
| 0x4d73520 | 610/675 | 0x4d72a90..0x4d72c85 | 429/501 | 421/421 |

The [earlier split](../RE-007-node115-dex-registry-scope-split/)
classified the three bodies by serde_json source locations. The object
edges now identify a serializer for a concrete record in the DEX
tracker. Its own keys and skip logic also occur in the previously
matched MessagePack writer. This supports first-party attribution for
the nested record. As in the [deployer pair](../RE-001-node115-deployer-pair/),
register only the low representative. The other two placements share
the object and have different target operands. The three parent FDEs
are already registered. No helper credit.

## Implementation and controls

[decay.rs](decay.rs) emits m, n, r and conditionally k and c. The tests
at +0x106 and +0x12e check bytes at record offsets 17 and 18. The
boolean writers share the same destination in each band. The generic
length is three plus the two flags. A driver-only function pointer
retains the non-inlined length helper. The pretty JSON specialization
eliminates those calls, leaving the late flag tests. This is a code
generation constraint. The source name, meaning of the flags, precise
integer type and original crate versions remain inferences.

The unmodified derive on the 1.0.19 probe produced 516 bytes, loading
both flags early. A constant length with is_default gave 503 and checked
each byte before forming its address. The separate count produced 501,
but the unsigned entry writer had 275 bytes against 258. Changing n
from u64 to usize left the same mismatch. With u64 and itoa 1.0.11 all
seven distinct direct destinations per band qualify. These controls
concern the JSON specialization. The earlier MessagePack bodies retain
their own source and build settings.

All 60 observed operands are pinned in order. The eight PC32 data
fields per body resolve to the five key bytes, a panic string and
two Locations at ser.rs 664:42 and 2022:9 via path 0x449ad3. Three
GOTPCREL slots resolve by RELATIVE to Error::syntax, panic and addition
overflow. Nine PLT32 fields reach seven functions including two calls
to the same vector growth helper. Only these four-byte object fields
are excluded. Replay checks the recorded placement, omits each field
in turn and flips an opcode. Swapping n and r call targets passes the
mask and fails the placement check. Each caller, writer and direct
callee has a checked FDE, CIE, CFI and LSDA where present.

## Limits

The observed placements do not independently predict the final link.
Deeper operands, GOT implementation identity, all other parent edges,
whole-component extent and runtime behavior remain open. Next compare
the MessagePack kto association writer and its 219-byte targets with
the integer version held fixed.
