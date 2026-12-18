# RE-010 #3920 · Hip3Schema JSON reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF and object comparison for dex-registry. One first-party
window. No gate or whole-binary claim.

## Observations

The [Hip3 variant](../RE-010-dex-hip3-json/) at 0x3fac2d0 calls
0x3ffbbf0 at both rel32 fields +1414 and +2873. This connects the
map and sequence paths to the same 8,676-byte FDE. The exclusive end
is 0x3ffddd4, FDE 0x1285e4c, CIE 0x103d604, LSDA 0x31f000.
The rustc STT_FUNC for StrRead deserialize_struct with the Hip3Schema
visitor has 8,087 raw-equal bytes. All 8,052 bytes outside 156 four-byte
ELF RELA fields agree. Applying each recorded placement to a separate
copy reproduces the full target body. CFI and LSDA comparisons pass.

The jump table at 0x7bfe84 has eight entries. The formatting arguments
include name, full_name, deployer, asset_to_oi_cap, oracle_updater,
fee_recipient and sub_deployers. The descriptor at 0x647b388 points to
“struct Hip3Schema with 7 elements”. The Expected slots at 0x647b348+24
and 0x647fb20+24 resolve to 0x5c4f180 and 0x44dc7f0. The driver checks
both method bodies. It checks 16 data objects including the switch,
field strings, format literals, descriptors and three source locations.
Indirect references use the node's RELATIVE entries. memcpy and
_Unwind_Resume are checked through symbol and PLT relocations.

## Reproduce

From the repository root with Linux x86-64, pyelftools 0.33 and Rust 1.95.0

~~~sh
p=research/work-items/RE-010-dex-hip3-schema
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-hip3-schema.log
cmp "$p/offline.log" work/dex-hip3-schema.log
objdump -d -Mintel --start-address=0x3ffbbf0 --stop-address=0x3ffddd4 artifacts/node/115/hl-node
~~~

[census.py](census.py) uses the MIT [batch 12 harness](../RE-007-node115-dex-registry-identity-batch-12/harness/)
at 16a85d6485 (tree b696ee2c9d9db3ca82aa5130c20da2f12bbe4c9d).
The temporary copy selects the repository's serde_json 1.0.152
and remaps paths as in the [cleanup probe](../RE-010-dex-hip3-drops/).
It retains the batch 12 consumers and forwards sub_deployers through
an always-inlined deserialize_with function calling ordinary Deserialize.
The field retains its default. This is a source-level codegen experiment.
It leaves the underlying L1Map model intact and does not identify the
original attribute or prove all map semantics. Locked offline Cargo uses
five jobs, release overflow checks, ThinLTO, 64 library codegen units,
v0 symbols and save-temps, import limit 75 on the binary crate only.

## Controls and limits

With the forwarding change omitted the reader was 8,664 bytes.
The two colon error paths at 0x3ffc977 and 0x3ffd897 store codes 3
and 6 and pass an address to 0x3ef1a90. Their store and LEA each
address rsp+0x90 in the target versus rsp+0x20 in the shorter object,
saving six bytes per pair. A transparent newtype yielded 8,908 bytes.
No stack or branch differences are masked. The positive run rejects
every single relocation omission and an entry opcode mutation.
Damaging the calls at +453 and +2028, table reference at +476 or
Expected reference at +6078 passes masking alone and fails placement.

[offline.log](offline.log) and [census.json](census.json) retain the
counts, field offsets, source symbols, placement bases, references and
helper results. The module suffix normalization affects report names
only. [bodies.bin](bodies.bin) is the unlinked object body.
25 connected methods and helpers qualify locally. No extra registrations
for them or for other instantiations. Two tree drops differ outside
relocations at 0x39340c0 and 0x393fa50. Six extents differ, including
0x443fe60 (field visitor), 0x3ca1420 and 0x3c9abb0 (map readers),
0x4590c70 (deque), 0x3ef1a90 and 0x5c56b60. The allocator at
0x635de30 is external to this build. Helper placements and transitive
dependencies remain open. The switch and call destinations are
target-derived constraints. No independent linker layout is claimed.
