# RE-011 #3918 | JSON transaction and transfer readers in node #115

Component evm. Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference tree 0afea0f57c. Which JSON record and vector specializations explain
the two TransactionSignedWire loops and the large transaction readers listed
in RE-011-node115-evm-function-ownership? Static observations and a compiled
model follow. No gate request.

## Observations

ELF VAs, exclusive ends. census.json preserves each unique FDE, target
hex, source STT_FUNC identity and bytes via bodies.bin offsets, direct
caller instructions and enclosing FDEs, decoded destinations, literal and
descriptor contents, jump tables, CIE, CFI and LSDA. E8/E9 candidates across
.text were checked by decoding from enclosing function starts. No exhaustive
indirect caller claim.

| Inferred instance | Direct call site | Range | Raw equal | Outside relocations |
|---|---|---|---|---|
| Signed vector A | 0x1e30d72 | 0x268d460..0x268d69d | 503/573 | 501/501 |
| Signed vector B | 0x3fc23e2 | 0x38a1870..0x38a1aad | 507/573 | 501/501 |
| TransactionSignedWire | 0x1dc6cf1, 0x268d516 | 0x1f5d640..0x1f5e409 | 3181/3529 | 3165/3165 |
| TxLegacyWire | 0x2335cb4 | 0x1f576f0..0x1f58e52 | 5484/5986 | 5442/5442 |
| TxEip2930Wire | 0x2335e1c | 0x1edb120..0x1edd2f0 | 8027/8656 | 7980/7980 |
| TxEip1559Wire | 0x2335d77 | 0x1e475f0..0x1e49b11 | 8813/9505 | 8757/8757 |
| TxEip4844Wire | 0x2335dcd | 0x1eddfc0..0x1ee08db | 9691/10523 | 9615/9615 |
| SignedAuthorizationWire | 0x26800e5 | 0x1efca80..0x1efdb58 | 4000/4312 | 3984/3984 |
| TransactionWire | 0x1f5d965, 0x1f5dca6 | 0x2335b90..0x233608c | 1092/1276 | 1092/1092 |
| TxLegacyWire | 0x44f1104 | 0x3ff4fb0..0x3ff673f | 5520/6031 | 5483/5483 |
| TxEip2930Wire | 0x44f126c | 0x3fdcc90..0x3fdedd6 | 7884/8518 | 7838/7838 |
| TxEip1559Wire | 0x44f11c7 | 0x40d0530..0x40d28fc | 8480/9164 | 8424/8424 |
| TxEip4844Wire | 0x44f121d | 0x41219e0..0x4124328 | 9725/10568 | 9660/9660 |
| TxEip7702Wire | 0x44f1171 | 0x4077e60..0x407a522 | 9126/9922 | 9066/9066 |
| SignedAuthorizationWire | 0x38a40e5 | 0x401f5f0..0x40206ff | 4051/4367 | 4035/4035 |
| BlockBodyWire | 0x4070fda, 0x4071243 | 0x40e4060..0x40e594d | 5965/6381 | 5949/5949 |
| TransactionWire | 0x4066115, 0x4066456 | 0x44f0fe0..0x44f14dc | 1094/1276 | 1092/1092 |
| L1ToEvmNativeTokenTransfer | 0x389cfed | 0x40cbd40..0x40cc6f7 | 2279/2487 | 2271/2271 |
| L1ToEvmErc20Transfer | 0x38af82e, 0x3fc4f3f | 0x40cd750..0x40cf020 | 5854/6352 | 5824/5824 |

The two 573-byte loops carry a 304-byte stride (imul at 0x268d4b0)
and move a 280-byte tail after three words. At 0x268d4da the first loop
calls 0x1dbe700. On the element path it passes the 21-byte name at
0x5ead7f and two field slices at 0x642d2f0. The latter resolve to
signature and transaction. The call at 0x268d516 goes to the signed
record in this packet. The corresponding call at 0x38a1926 goes to
0x4065df0, already registered. Both calls bind the exact same compiled
deserialize_struct symbol when measured separately. A single StrRead
object explains both loop bodies. This alone cannot identify the
second caller's input type. The 16-byte error sentinel at 0x4507f0
starts with 5. The error path stores the high-bit vector niche and
walks initialized records, including unwind cleanup.

The first four transaction variant calls share caller 0x2335b90. Their switch
tables at 0x5d1a2c, 0x5d0ea8, 0x5cfe28 and 0x5d0ee4 have 8, 9, 10 and 12
entries respectively. For each object R_X86_64_PC32 entry the function
start plus addend minus entry offset equals the target table base plus
the signed target entry. All 39 destinations lie inside the corresponding
FDE. The second set adds 50 checked entries, including 11 in TxEip7702Wire. Each error descriptor resolves the record name and element count.
The distinct visitor Expected::fmt slots resolve to 0x22f5be0, 0x22f5960,
0x22f58a0, 0x22f59a0, 0x22f5c00 and 0x22f5aa0 in record order. The
shared string slot resolves to 0x5c4f180. Those registered bodies receive
no new credit.

The map and sequence paths of each signed reader both enter the
same TransactionWire decoder. The first pair of calls is 0x1f5d965 and
0x1f5dca6. The second pair is 0x4066115 and 0x4066456. Each decoder
references a single 44-byte section as two tables. The first five words
use the section start as base and all lead to the newtype variant error.
The next six words use section start +20. The first five reach Legacy,
Eip2930, Eip1559, Eip4844 and Eip7702 in that order. The last takes the
error path. The relocation at text offset 249 has addend +16. At offset
323 the same symbol has addend -4. All 22 target displacements agree
using the respective bases. Each decoder supplies field lists including
both gas and gasLimit. The first calls 0x1e856b0 for Eip7702 (previously
registered). All five calls from 0x44f0fe0 resolve to the exact object
symbols rebuilt with that decoder.

The native and ERC20 transfer readers are called by loops at 0x389cf20,
0x38af760 and 0x3fc4dd0. Their diagnostic strings give two and six fields.
For the latter, a 14-entry table controls key recognition. Two PC32 fields
at body offsets 701 and 5329 both resolve to 0x453740. They reference
different object symbols, a constant pool entry and a field name. Each
contains exactly the same 16 bytes, send_to_evm_data. This is the only
shared destination for distinct symbols within one window. compare()
requires both offsets, the two PC32 kinds, exact bytes and destination.

## Implementation and comparison

The MIT Rust model and lock are from RE-011-node115-evm-json-readers/harness,
including its reduced ruint manifest and primitive models. census.py copies
the harness into a temporary directory, resolves repository paths and
substitutes the already vendored serde_json 1.0.152 in the manifests and
lock. Cargo enforces the resulting lock offline. The initial unremapped
1.0.154 build gave zero unmasked text differences but six unequal direct
data references in TransactionSignedWire. Two references had read.rs
597:9 instead of 570:9. The source-position range in
RE-002-node115-serde-json-release-sites motivated the 1.0.152 trial.
With the observed /home/ubuntu/hl/code_Mainnet/z_vendor/serde_json
prefix, every Location and its path match. This does not uniquely
identify a source release.

The primary profile uses opt-level 3. Its enum decoder differed from
0x2335b90 at exactly one unmasked byte, offset 1235. The cleanup at
0x2336062 passes the address of the error to 0x23095a0 (lea), while
0x44f14b2 passes the value to 0x44e1540 (mov). Setting opt-level 2 for
the whole release profile reproduces the former. Changing only the
alt_evm_decode package left the difference. The second family uses
opt-level 3 with two additional uses of std::io::Error drop in other.rs,
following RE-002-node115-vendored-p16-json-readers. This gives the latter
instruction and reproduces the five variant readers, SignedAuthorizationWire
and BlockBodyWire. These are compilation hypotheses. The first dispatcher
and its variant bodies come from different builds. Its edges are checked
by variant type, method and decoded destination.

The transfer build uses the same extra drop users with the full model
(wire-only disabled). Only its two named readers are included. The
HyperEvm root was 14859 bytes against 14515 at 0x4044ce0, so it is outside
the selection. This does not validate any full checkpoint layout.

Seventeen first-party derived record specializations include the record-specific
field and diagnostic paths, with 100266/108853 raw equal. The two VecVisitor
instances are serde dependency code with 1010/1146 raw equal. One object
is reused for two disjoint target FDEs. No other copies receive credit.
All nineteen are relocation-qualified, zero raw-identical and zero unmatched
within the selection. 100679/100679 bytes agree outside 2330 four-byte
object fields (1089 PLT32, 912 PC32 and 329 GOTPCREL, addend -4 except
the two +16 fields above).
No other text masks. Each symbol maps to one address and distinct symbols
have distinct addresses within each body except the verified literal pair. The 720 direct data comparisons
exclude the separately relocated tables. Descriptor links compare ABS64
against RELATIVE records. Code references are checked at FDE starts after
GOT resolution, with memcpy and _Unwind_Resume checked as dynamic symbols.
The CIE personality PC32 field resolves through 0x64efa28 to 0x5cad7b0.
CFI programs and LSDA bytes agree separately from the CIE pointers, PC
and LSDA references.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU binutils 2.42,
rustc +1.95.0. From the repository root with vendored dependencies
and work/ available, run

```sh
D=research/work-items/RE-011-evm-json-tx-1eddfc0
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/census.py" >work/evm-json-tx.log
cmp "$D/offline.log" work/evm-json-tx.log
python3 -B "$D/operands.py"
python3 -B -m unittest tests.test_alt_state_decoders_115.EvmJsonReaders tests.test_evm_seq_visitors_115
```

operands.py independently disassembles all 109999 target bytes. It checks
all 2330 fields as direct control transfers or RIP-relative operands and
all 125 table labels as instruction starts. Capstone 5.0.7 reports a
two-byte displacement size for 14 prefixed SSE operands, including the
pcmpeqb at 0x40cda09. The displacement offset, instruction end and
decoded full signed value confirm four bytes in each case.

The replay builds each profile twice using cargo +1.95.0 build --offline --release
--locked -j5, ThinLTO, --config profile.release.opt-level=3 or 2,
--features wire-only except for transfers, overflow checks,
save-temps and v0 symbols. It runs only the independent records.rs and transfer.rs tests,
including missing, duplicate, alias, integer width and partial-list cases.
offline.log records negative controls for both extent directions, changed
opcode, missing or repeated relocation, altered literal and shifted tables.
Build paths can change crate hashes, anonymous and constant pool names,
LLVM promotion suffixes and object CIE distances. Replay allows bijective
symbol renaming and independently validates the CIE link in each build.
The first cross-checkout trial reproduced bodies.bin but rejected the v0
back-reference B23_ changing to B24_ in the first TransactionWire symbol
and three table references. Its crate hash was one character longer.
Replay checks changed Rust paths via c++filt -s rust -i and requires
one-to-one mappings for both crate hashes and complete symbols.
Use --write to refresh the local evidence and --register on a tree without
these entries to register through register_census_delta before make catalogue.

## Limits

The compilation model does not establish original Rust paths, the exact
dependency graph, a global link, transitive helper identity or equivalence
of dynamic imports. Tests cover the model only. No captured execution.
Next compare the error and drop helpers reached by both dispatchers
against their corresponding compiler units, including their own cleanup
calls. The component denominator remains open.
