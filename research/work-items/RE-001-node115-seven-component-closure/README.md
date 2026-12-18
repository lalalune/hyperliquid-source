# RE-001 #3929 · Seven component inventories and the Hip3Deployer call chain

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis at `c7571fdad16640f50c6e88390b66b28d0e509279`. All intervals use
ELF virtual addresses, start included and end excluded. No gate or registry change requested.

## Measured scope

These are provisional counts for the indicated sets. An exact first-party
registry range counts once in its assigned component. Open additions are
ownership inferences. The last column counts unique reachable unregistered
ranges outside that component's proposal. The same unresolved callee can
appear in several components' last columns.

| Component | Proposed ranges | Raw | Relocation-qualified only | Open additions | Other open reachable |
| --- | ---: | ---: | ---: | ---: | ---: |
| bridge | 348 | 144 | 189 | 15 | 1,148 |
| evm | 564 | 168 | 291 | 105 | 942 |
| staking | 724 | 335 | 345 | 44 | 188 |
| dex-registry | 614 | 180 | 422 | 12 | 2,292 |
| l1-shared | 607 | 49 | 504 | 54 | 1,755 |
| info-api | 519 | 96 | 413 | 10 | 2,156 |
| evm-rpc | 161 | 10 | 130 | 21 | 328 |

The proposed union has 3,537 FDEs covering 4,632,470 bytes. There are 982 raw
and 2,294 relocation-only comparisons by the registry's criteria. 261 additions
lack registered comparisons. This is an address inventory, with no inference
that all unmatched functions have been found or that all registry labels are
correct. In particular, prior placed-body and shared-source qualifications
carry through. No full-scope `total_function_windows` value is justified yet.

## Evidence

[Members](members.tsv) has one row per address including excluded and open
witnesses. Filter on `registry` equal to the component or `proposed` equal
to the component to reproduce a row above. A dash means absent. A dependency
has the prefix `dep/`. `id` joins the pinned catalogue. `locations` names the
first-party scopes observed via relocated Rust panic Locations. `anchors`
gives hex Location VA and source line/column or operand target, string VA and
matched prefix. `prior` and `mapped` identify inherited verdicts and entry
roles. `roots` records competing seed sets. `reach` records graph membership.
`parent` gives a shortest-path predecessor for non-root open nodes, through
zero or more data objects (`f` function, `d` object). Follow the same component
back to its seed. Referrers include address loads and data chains. Their
count, registered owners and up to three example addresses are retained.
`raw_group` gives the least start in a byte-identical group anywhere in the
target. 53 proposed or registered members have such a peer. Distinct machine
instances remain separate even when one compiler symbol explains several.
Aliases, repeated references and overlapping proposals never add a second
count for the same extent.

[Operand records](xrefs.tsv) cover the 3,537 members. Each edge gives a hex
instruction VA, kind and destination. A question mark marks a branch without
a resolved target FDE. `indirect` lists register and non-RIP memory transfers,
including possible switches. `incoming_data` gives object base plus slot
offset. An object starts at a referenced writable address or section cut.
3,183 site/slot pairs meet a possible Rust vtable layout (null or code drop,
plausible size and power-of-two alignment, relocated first method). 1,075
other pairs have relocated code slots. For example `0x155ce56` reaches the
table at `0x63fe8e0` with drop `0x1569d30`, size/alignment 8/8 and method
`0x1457040` at +24. These are possible destinations. Object cuts can split
tables and shared tables can include unused methods. A slot does not prove
that any particular runtime call selects it.

### Component examples

* Bridge deposit entry `0x44d6400..0x44d667c` has six referrers including
  `0x283cc50`. The mapped deposit role supports bridge despite dispatch callers.
* EVM `0x29a6b90..0x29a9e57` has a single exchange caller `0x2c71250`.
  Location `0x6443ca8` names hyper_evm.rs line 182 and the EVM verdict is intrinsic.
* Staking `0x3c3c260..0x3c3cfb1` loads jailing.rs line 38 at `0x6476890`.
  Its six referrers include `0x2b70940`.
* DEX state index `0x4527670..0x4527821` has three dispatch callers and
  clearinghouses.rs line 11. The three additional named shims below have
  no such Location.
* Shared L1 `0x5378220..0x537aa59` names raw_signature_tracker.rs line 231
  and is referenced by `0x57c8f60`.
* Info API `0x2eb1920..0x2eb1d8b` is a response serializer reached from
  `0x2ef6820`. Its role comes from the response map.
* EVM RPC `0x2a26d40..0x2a28300` references three evm_store.rs Locations
  and evm_rpc.rs line 362. The non-panicking method builder `0x17512c0`
  is independently checked for eth_sendRawTransaction.

### Selection and exclusions

[closure.py](closure.py) parses .eh_frame and linearly decodes all 135,313
.text ranges with Capstone. The scan retains 1,634,417 external branch or
RIP operand sites. It extends the graph from
[the RPC inventory](../RE-011-i3922-evm-rpc-owned-inventory/README.md)
with operand VAs and edge kinds. Resolve R_X86_64_RELATIVE GOT slots, follow
other writable data through relocated pointers and stop each traversal at
registered foreign or dependency functions. Traverse open nodes to a fixed
point. This is deliberately broader than the proposed ownership set.

Seeds include exact registrations, mapped business and source-cited entries,
response/query and method maps, Location files mapped by research/components.json,
the state index, and the explicit record-prefix dictionary in the script.
A prefix can be part of a longer name. The script also joins the
[own-type and own-location verdicts](../RE-001-node115-function-owners/README.md),
[EVM](../RE-011-node115-evm-function-ownership/README.md),
[staking](../RE-008-i3928-staking-residual-ownership-115/README.md),
[shared L1](../RE-001-i3914-l1-shared-residual-ownership/README.md)
and [upper bridge](../RE-011-i3917-bridge-upper-residuals/README.md) reviews.
It retains intrinsic, established, inferred, own-location, prior-packet and
tracker-run grades, excluding file-bracket alone. Imported grades are inherited
inferences. Extents are checked against this ELF.

Registered ownership wins. A new member needs one lane seed and an uncontested
reviewed owner, or no competing first-party Location and one of the following
forms of evidence.

* A mapped business entry outside fork boundaries, named method, state index
  or response serializer.
* A type prefix or Location plus exactly that component among registered
  first-party referrers.
* A Location corroborated by an entry role or type prefix.

4,957 unregistered ranges remain unassigned in the witness set. Callers alone
never settle ownership. Mixed inlining, generic instantiations, code outside
FDEs, unrooted functions, dynamic dispatch, exception metadata, shared
implementations and complete relocation/data equivalence remain open.

## Implementation and comparison

The [DEX scope split](../RE-007-node115-dex-registry-scope-split/README.md)
flagged three 17-byte name-forwarders by disassembly. [hip3.py](hip3.py)
checks the enclosing readers and the two symbol edges in fresh Rust objects.
[Raw results](hip3.json) include unmodified reader bytes, operand records,
symbol names, hashes, callee extents and failure prefixes.

| Hip3Schema start | Direct call | Hip3Deployer | Literal | Tail target |
| --- | --- | --- | --- | --- |
| 0x1af49d0 | 0x1af63d2 | 0x2bc3310 | 0x60d390 | 0x17bf880 |
| 0x339a0a0 | 0x339bab5 | 0x449fd20 | 0x7d29d4 | 0x2f59670 |
| 0x49bca60 | 0x49be462 | 0x549e040 | 0x929cbf | 0x47b46f0 |

All three load the 12-byte name into RDX, length into ECX, and tail jump to
a separate 1,008-byte function. Each has exactly nine raw-equal bytes out
of 17, with all nine unmasked bytes equal. Only R_X86_64_PC32 at +3 and
R_X86_64_PLT32 at +13 are masked, four bytes each. Both addends are -4.
Every captured displacement is also resolved independently. None of the
three helpers is counted as a registry member. Their other referrers are
0x27ad260, 0x373f550 and 0x597c960 respectively.

The locked batch 9 harness produces identical comparison records in two
separate target directories. Both outer callers match outside compiler
relocations at 11,959 bytes, with 11,333 and 11,345 raw-equal bytes. The
reader call relocation is at +0x1a03 in both. The single batch 12 build
emitted a 13,012-byte middle caller against 12,255 target bytes. The archived
12,255-byte batch 12 object excerpt still qualifies (11,620 raw-equal bytes).
Its call field is at +0x1a16. The fresh field moved to +0x1ada. This is a
reproduction gap. The middle reader qualifies separately.

All fresh deserialize_newtype_struct helpers have 989 bytes, against 1,008
each. The mismatch begins at the prologue, where the target saves five
additional registers. Neither the helper identities nor identical linker
destinations follow from matching a short wrapper. Keep the three readers
in the open registry column. No new byte credit, linked equality or claim about the production Cargo graph.

[Interpreted unwind comparison](frames.json) uses GNU readelf 2.42 on the
three linked Rust executables and the node. [frames.py](frames.py) selects
the built functions by demangled symbol, checks exact extents and compares
the CIE summary, initial rules, register columns and CFA rows at relative
PC offsets. It collapses whitespace and removes the PC base only. All three
readers match, using CIE defaults (CFA rsp+8, return address at CFA-8).
The two outer callers match too. The middle caller and all three helpers
differ. Both batch 9 builds give identical programs. Personality addresses,
LSDA contents and byte identity of the encoded unwind data are open. The Rust types and
import-limit probe are inherited from the two independent DEX rebuilds.

## Reproduce

From the repository root on Linux x86-64 with full Git history and materialized
LFS files. Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU c++filt,
rustc 1.95.0 (59807616e), LLVM 22.1.2. The registry at the reference commit
was ahead of the generated catalogue. Local `make catalogue` produced the
same SHA-256 as the subsequent upstream regeneration `6a81aef057`, now
pinned for replay. The generated progress documents count this additional work item.

```sh
p=research/work-items/RE-001-node115-seven-component-closure
python3 -B "$p/closure.py"
for label in a b 12; do
  batch=9; jobs=4
  export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
  if [ "$label" = 12 ]; then
    batch=12; jobs=3
    export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
  fi
  export CARGO_TARGET_DIR="$PWD/work/hip3-$label"
  (cd research/work-items/RE-007-node115-dex-registry-identity-batch-$batch/harness &&
    cargo +1.95.0 build --release --offline --locked -j"$jobs")
done
python3 -B "$p/hip3.py"
python3 -B "$p/frames.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_fde_component_ownership_115.py
make verify catalogue-check
```

Batch 9 used -j4 in capture and batch 12 used -j3. No binaries were run.
The scan uses four workers. `--cache` on closure.py reuses its local
work/seven/scan.jsonl for iteration. Omit it for a fresh replay. `--write`
on either script replaces its own records. Replay compares the full
records and checks disjointness, the bridge Location list, forwarder end
boundary, vtable alignment and negative shifted header. The comparison
rejects a shifted body, a shifted literal and an interior helper entry.
It flips one bit at each byte and checks that only the eight field bytes
escape the masked comparison.

Next question: which specialization explains the 1,008-byte helper and the
other three incoming edges, and can a rebuild recover both the helper and
the middle caller without differing import decisions?
