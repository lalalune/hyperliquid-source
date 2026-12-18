# RE-008 #3928 · CStaking map dispatch and value readers

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. Source base 6dd8ce53a3.
Can one derived Rust map visitor explain the dispatch, diagnostics and
reader choices in both large bodies beside the
[CStaking sequence visitors](../RE-008-staking-cstaking-bytes/)?

## Evidence

Each E8 comes from a decoded instruction in the same MessagePack caller
as the corresponding sequence visitor. The FDE indexed by .eh_frame_hdr
supplies the initial location and extent. Both ends are followed by INT3.

| Caller | Site | Visitor [start,end) | FDE | Table | Size | Calls |
|---|---|---|---|---|---:|---:|
| 0x19123b0 | 0x19124ed | 0x182ac30..0x1830022 | 0x1087748 | 0x4abcb4 | 21490 | 182 |
| 0x31db850 | 0x31db98d | 0x2fb0a00..0x2fb5e4c | 0x11c37d4 | 0x654d90 | 21580 | 175 |
| ThinLTO STT_FUNC | | visit_map over ReadRefReader | | +972 in rodata | 21676 | 173 |

The LEA at +252 in each visitor names a 27-entry table of signed
relative offsets. For each of the first 26 entries the verifier
follows the first conditional jump to a duplicate-field diagnostic.
It reads the key with its immediate length and checks the Rust format
template and shared custom-error call. Index 24 leads to gms and 25 to
vms, despite the reverse code order in both binaries. The 26 keys in
index order and the guard instruction sequences agree with Rust when
abstracting stack displacements and branch addresses. Raw guard bytes
are recorded. This comparison does not establish stack slot aliasing.

The other 17 custom-error sites carry the missing-field template.
The keys without that diagnostic are jvt, retired_signers,
native_token_reserve, disabled_validators, disabled_node_ips,
validator_to_state, lsc, gms and vms. This agrees with eight serde
defaults and one Option in the reconstruction. It does not prove the
default values. For the adjacent 225 and 18 entry tables, every target
is an instruction boundary and the same indices share destinations in
all three visitors (17 and 9 distinct labels). This is a comparison
of table structure only.

## Implementation and comparison

After the duplicate guard, 24 arms reach a call before another branch.
The Boolean and optional reserve paths branch again and are excluded
from helper pairing. The remaining table entry passes 1 in edx, calls
0x19ccaf0 or 0x31d5e50 and compares a byte with 9 before selecting the
loop or error path. The Rust counterpart calls any_inner for IgnoredAny.
The shared calls for both validator sets, the two signer clock maps,
three bucket guards and both durations reduce 25 call sites to 20
distinct helpers per body.

* 19/20 and 20/20 helpers agree outside their own four-byte object
  relocation fields. Only PendingWithdrawals at 0x1b9b820 differs in
  extent (7551 vs 7838). Its counterpart 0x334ed60 agrees outside fields.
* Proposal index 6 reaches 0x1c00f20 and 0x322d850. The corresponding
  Rust L1Map reader uses Hash32 and Proposal. Its visit_map operand at
  +310 identifies E8 sites 0x1c01055 and 0x322d985 to 0x27cb1b0 and
  0x3764c00. This ties the first reader to the
  [proposal bulk construction](../RE-008-staking-proposal-bulk/).
  Shared 2073-byte reader shapes alone cannot distinguish row types.
* Two builds agree. Six extra map walks in the scratch harness retain
  iterator cleanup calls. Compiled dying_next sites rise from three to
  nine, and the visitor grows from 20824 to 21676 bytes. The second
  target also has nine iterator steps but has two additional calls in
  the broadcasters and disabled_node_ips arms, to 0x392ea10 and
  0x3930d60. Original build partitions remain unknown.

census.json records offsets relative to each function unless given as
ELF VAs (start, end, caller, site, fde, lsda, table, call destinations,
proposal_map, helper addresses and unknown.edge). The compiled calls
map names the object symbols. Helper fields are [offset, type, addend]
with types 2, 4 and 9 for PC32, PLT32 and GOTPCREL. Their raw equality
counts and both hashes are separate from the outer functions.
bodies.bin holds the complete unlinked visitor once. Neither outer
body has equal extent or CFI. Both are registered as extent mismatches
with no shared mask, padding, alignment, helper or twin credit.

## Reproduce

Linux x86-64, cargo and rustc 1.95.0, Capstone 5.0.7 and pyelftools
0.33. Run from repository root with fresh work names. No captured
program or probe is executed. build.sh uses the locked full release
profile and sources of [the decoder harness](../RE-008-alt-state-type-decoders/),
the Hash32 and CValidator substitutions from the
[drop experiment](../RE-008-staking-cstaking-drop/), four jobs, ThinLTO,
v0 symbols, saved objects, import limit 95 and no final link.
Modified l/src/lib.rs SHA-256
`48efc75eba81ae9c4070321996cf135dbeb7024c5d94b8014399ad6203b75d6c`.

~~~sh
p=research/work-items/RE-008-staking-cstaking-map
bash "$p/build.sh" map-a
bash "$p/build.sh" map-b
bash "$p/build.sh" map-c control
python3 -B "$p/verify.py" work/map-{a,b,c}/objects >work/map.log
cmp "$p/offline.log" work/map.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x182ac30 --stop-address=0x1830022 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2fb0a00 --stop-address=0x2fb5e4c artifacts/node/115/hl-node
~~~

Regenerate with --write, then run `python3 -B "$p/register.py"` and
`make catalogue`. One-byte start shifts fail FDE membership. The replay
rejects swapping gms and vms, removing the final arm, changing a key
or inverting the first guard. Helper identities are inferred from
the dispatch path and object symbols. Recursive placement, indirect
calls, vtables, other data, LSDA contents, whole-component coverage
and runtime behavior remain open. No gate change. Next isolate the
two set reassignment drops in the second visitor and the differing
PendingWithdrawals reader in the first.
