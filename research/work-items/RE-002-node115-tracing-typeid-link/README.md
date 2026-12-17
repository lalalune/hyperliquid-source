# RE-002 · Tracing subscriber downcast

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [subscriber build](../RE-002-node115-tracing-subscriber-link/README.md)
left a 31-byte function at 0x5d006a0 unresolved. The compiler emits
`Subscriber::downcast_raw` with one PC32 field at +8, addend -4.
Its tracing-core 0.1.34 object has a mergeable 16-byte constant. The
local TypeId is absent from the ELF. This comparison predicts the
**address only**. The [report](linked-comparison.json) keeps both
different constant digests. Data identity and crate disambiguation
remain unresolved.

## Predicting the address

1. Remove the complete measured function and its alignment byte
   before searching for references. Check that rust-lld from Rust
   1.95.0 merges 2,048 synthetic 16-byte entries down to 1,024 distinct
   entries, stably ordered by bits 27 through 31 of XXH3-64. This
   tests the ordering rule separately from the node.
2. Partition aligned 16-byte words of the node's .rodata at each
   decrease in that key. The unique longest ordered run spans
   [0x450130, 0x456d20), has all 32 keys and contains 1,727 distinct
   words. The runner-up has 42 words. Identifying this run with the
   live 16-byte constant pool is a linker-layout inference.
3. Account for 1,689 slots by instructions decoded linearly from other
   .text FDE starts. Require a RIP operand and check the encoded
   signed dword, field offset and instruction end. Allow zero, one,
   two or four trailing bytes. Add 28 more via R_X86_64_RELATIVE.
   These are [individual witnesses](witnesses.tsv), not an exhaustive
   list of callers or a claim of runtime reachability.
4. Nine more words occur in relative string tables at 0x7bd948,
   0x94a6d0 and 0x621bd8. At 0x3d5ca0e, 0x5ca85d5 and 0x2e85241,
   verify the RIP-relative LEA, signed indexed load at scale four and
   addition of the same base. Inspect the first 29, 42 and 11 entries
   respectively. This step uses addresses only, without classifying
   the remaining constants by their appearance.
5. Under the assumptions that this TypeId has no other user and belongs
   to this merged pool, only 0x456230 remains. No bytes of the
   function under test participate in this decision. Replaying the
   subscriber comparison with the displacement still zeroed confirms
   the vtable, FDE, method order and input relocation. Apply the
   predicted placement to the compiler section. Raw equality rises
   from 27 to [31 bytes](linked-code.bin). All 1,726 other slots fail,
   as does a one-byte address shift.

As an ambiguity control, remove the two FDEs at 0x17895f0 and
0x5cfeed0 as well. Two slots remain. Restoring only the predicted
subscriber code leaves the independently established
[Tokio address](../RE-002-node115-tokio-typeid-link/README.md)
0x452350. This checks a second placement with both users withheld.

The [linked span](linked-text.bin) includes one linker-generated fill
byte and ends at 0x5d006c0. It joins the Tokio span ending at 0x5d006a0
and the [OpenSSL span](../RE-002-node115-openssl-typeid-link/README.md)
beginning at 0x5d006c0. Only the new 31-byte FDE earns function credit.

## Offline replay

Use Rust 1.95.0, GNU as, libxxhash 0.8.4, Python 3.14.10,
Capstone 5.0.7 and pyelftools 0.33 with the prior locked probe.
[Replay logs](offline.log) record the independent builds.
No captured code or probe ran.

```sh
p=research/work-items/RE-002-node115-tracing-typeid-link
base=research/work-items/RE-002-node115-tracing-subscriber-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=2
git show 7f3e2974cc08230c6aeda35d3b9e5f7513f27092:research/byte-windows.json > "$d/base.json"
sh "$base/compile.sh"
python3 -B "$p/rebuild.py" --registry "$d/base.json" --target-dir "$CARGO_TARGET_DIR" \
  --crate "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/tracing-core-0.1.34.crate
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
