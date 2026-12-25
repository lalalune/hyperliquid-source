# RE-005 #3912 · Hip3 payload clone, nested Star drop and typed Order iteration

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 7f21f18d2f99514a8d8d5c84635931ecb883bada. Addresses are linked ELF
virtual addresses. Only project-authored Rust probes and synthetic tests run.
The captured node is read as bytes.

## Three whole functions

The table shows raw equality and equality outside four-byte relocation fields
in the unlinked rustc output. No opcode or immediate was masked by hand.

| Range, end exclusive | Inference | Attribution | Raw | RELA count | Outside RELA |
|---|---|---|---|---:|---|
| 0x5b58140–0x5b5998b | Hip3DeployAction::clone | action-wire | 5840/6219 | 116 | 5755/5755 |
| 0x5954ed0–0x5954fe5 | drop_in_place for Hip3StarOperation | action-wire | 253/277 | 7 | 249/249 |
| 0x3d98140–0x3d984c5 | Vec::extend_desugared over flattened Order rows | foundation, rust-alloc | 862/901 | 10 | 861/861 |

The two payload-specific bodies total 6496 bytes. The 901-byte iterator
belongs to the compiler's alloc library. A first-party caller supplies the row
type. There is no new credit for any caller, nested order clone, compiler
support routine, data or helper. No progress gate is requested.

## Reproduce offline

From the repository root with Linux x86-64, rustc 1.95.0 including rust-src,
GNU patch, locked dependencies, Python 3.12 and Capstone 5.0.7. Each build
takes a fresh name under ignored work/. Logs of two independent builds and the
source controls are in [offline.log](offline.log).

~~~sh
d=research/work-items/RE-005-i3912-clone-wire
bash "$d/build.sh" checkhip1
python3 -B "$d/check.py" --objects work/checkhip1 --controls --candidate work/candidate.json
bash "$d/build.sh" checkhip2
python3 -B "$d/check.py" --objects work/checkhip2 --controls
bash "$d/source_controls.sh" checkhip2
python3 -B -m unittest discover -s tests -p 'test_action_wire_clone_hip3_115.py'
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

For static replay alone run the verifier with --controls. Regenerate the two
evidence files by adding --write to a run with --objects. The optional
candidate flag produces an unregistered shard. The scripts do not update a
registry. [build.sh](build.sh) copies the locked
[Action clone harness](../RE-005-i3912-action-clone/harness), applies
[hip3.patch](hip3.patch) and uses the saved ThinLTO objects. Rust source paths
are remapped to the compiler commit. The six-unit R build from
[Action drop partitions](../RE-005-node115-action-drop-partitions/build.sh)
provides an independent destructor layout. It consumes the same cached
dependencies, with a local rlib for alt_u256. [order.sh](order.sh) patches a
copy of the [Order framing probe](../RE-009-node115-abci-order-encoding/probe.rs)
with [order.patch](order.patch), using the actual payload model from
[OrderAction](../RE-001-i3912-payload-clones/probe/src/action.rs).
All work is confined to these copies. The prior probes and their negative
results remain intact.

## Ownership and call paths

* The rebuilt 4898-byte Action::clone at 0x5b3ea20 subtracts 0x86 before
  indexing the 92 entries at 0x93dcdc. Entry 68 goes to 0x5b3fc65. It passes
  input +8 into the call at 0x5b3fc6f, copies 160 result bytes to +8 and sets
  tag 0xca. The destination 0x5b58140 has 18 cases at 0x93def8. Entry 17
  leads to 0x5b587ed. Of the seven proxy cases at 0x93df40, entry 5 leads
  to the call at 0x5b5951f. Both this call and the top-level Order arm at
  0x5b3eeff reach the same 555-byte OrderAction clone at 0x5b4aa60. Its
  independently compiled address-taken variant has 522 bytes.
* The 4241-byte Action destructor at 0x59520e0 additionally decrements the
  dispatch index. Entry 67 at 0x93756c selects 0x595225e. Values above 16
  at +8 branch to 0x5952c47. After freeing the optional allocation at
  +0x80/+0x88 it advances the pointer by 16 and jumps at 0x5952c76 to
  0x5954ed0. The Star destructor dispatches six cases at 0x937970. Both
  BTreeMap drop at 0x5248280 and VecDeque drop at 0x585c2e0 match in the
  same objects. The surrounding tag dispatch is specific to this payload.
* The reproduced Order encoder at 0x37b97a0 calls the 901-byte generic
  extension via the +0x325 field. It advances in 56-byte rows and calls
  0x3be5030 at 0x3d9827b and 0x3d983c7. Its RawVec reserve and FlatMap
  drop targets at 0x43bd910 and 0x3d89bd0 match. The three-unit Rust
  model implements the downstream row in place of the prior external
  declaration. It yields 783 bytes against 776 for this callee. There is
  no row-encoder match here. The framing probe still uses the prior status
  stand-in and does not validate the whole error type.

## What the models constrain

The Hip3 clone uses five map subtree instantiations, including a shared price
map representation for three funding arms. It retains the earlier
[Hip3 prices layout](../RE-005-i3912-hip3-prices-drop) hypothesis for the
caps value. Optional assets and deriving Copy together with Clone for
AssetWire reproduce the CancelAll branch. Retaining nested proxy operations
only through their parent lets the compiler inline the dispatch. A second
copyable payload, SubBuilder, permits the nested Order clone to agree too.

At 0x5b58bcb each sub-deployer row copies two bytes at zero, four bytes at
+18 and sixteen at +2 with stride 22. The witness uses Option<bool> for
the one-byte field. Reverting to bool produced 6209/6216-byte functions.
Removing the AssetWire Copy derive produced 6226/6372 bytes. Neither
control retained the 6219-byte body. These observations constrain layout
and code generation. They cannot determine the original type names,
validation rules or serialization of the field. The synthetic tests cover
separate ownership, distinct absent/empty asset lists, ring values and an
empty tree, five limit cases, four trigger cases, client identifiers and
0/103 rows. They make no live protocol claim.

## Verification and remaining gaps

[check.py](check.py) checks the digest before parsing the ELF. Each selected
FDE matches a complete named STT_FUNC. The three callers are included only as
context in [records.json](records.json) and [bodies.bin](bodies.bin). The
selected body set is three of three relocation-qualified, zero raw-equal.
Two builds reproduce identical source bytes. Rust symbol disambiguator hashes,
LLVM suffixes and anonymous object hashes are stripped only when comparing
labels across build directories. The recorded labels retain the first build's
spelling. Rebuild checks include the exception tables, CIE, personality and
CFA program. Only the Star source CFA carries four extra DW_CFA_nop bytes.

The verifier recovers the exact 331 operand positions across the six bodies
by independent disassembly. It evaluates the displacement to each recorded
target and checks the complete resulting bodies. This checks the observed
placement and does not predict a linker layout. Only PC32, PLT32 and
GOTPCREL four-byte fields occur. All 245 signed jump table entries are
derived from object relocations and validated against the actual arrays and
instruction boundaries. A deliberately changed opcode in each function,
each redirected field and each redirected switch entry fails. The panic
Location at 0x64a3eb8 has the matching compiler source path in
alloc/src/collections/btree/map.rs at line 306, column 46. This nested
library reference does not make the enclosing deployment clone generic.

Nineteen direct local helper bodies agree outside RELA. Three VecDeque
clones differ in the same build, with target/source sizes 1210/1353 at
0x5842570, 921/1064 at 0x58310c0 and 1162/1291 at 0x5831460. The verifier
also replays separate compiler evidence from the existing
[container](../RE-002-node115-hashbrown-residual-containers-link),
[sysroot](../RE-002-node115-rust-vendor-wave7-census) and
[wrapped copies](../RE-001-node115-alt-l1map-wrapped-copies) packets.
These support the callee families while leaving concrete generic types
open. The fourth miss is the Order row. Dynamic symbol bindings identify
memcpy and the unwind PLT. Local allocator, String clone, error and panic
targets are associated by object names and GOT-relative addresses without
reconstructing their internals here. Whole-ELF equivalence remains open.

Next compare flag construction and trigger-price handling in 0x3be5030,
keeping the already reproduced caller, iterator and cleanup as controls.
