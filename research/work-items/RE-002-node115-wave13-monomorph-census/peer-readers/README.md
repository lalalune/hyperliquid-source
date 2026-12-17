# RE-002 #3929 · Dependency reports on registered node #115 FDEs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static replay on `dba82df53ca269e66e579898747a55ef5c6aa3d6` plus this change.

## Blocker and results

The three packet verifiers rejected registered functions when scanning other
work items for occupied intervals. The earliest failures were at `0x233cf90`,
`0x146b3b0` and `0x26e6060`. The 31 overlapping reports describe 25 whole
`.text` FDEs already covered by these packets. The three verifiers now check
the materialized registry, including shards, and recognize only report rows
whose exact interval, pinned inputs, owner and target bytes agree. All other
intervals still participate in the original collision scans.

* Wave 13 has 187 owners. Eleven RE-010 action decoder records reuse the
  compiler bytes and relocation descriptions of two `SeqDeserializer`
  `next_element_seed` functions. At `0x233cf90`, source 1191 at offset
  2310989 matches census row 53. Six of the eleven have later partial
  placements. At `0x2e7c000`, override record 5 has no binding or source
  offset. Its compiler entry 241 and the original `simd_contains` closure
  both match all 241 target bytes without masks. Four vendor comparisons
  (153–156) are earlier partial placements of `IndexMapCore::insert_full`.
  The current folded links go back to the original census. For example,
  at `0x3ecd1c0` the first trial differs at offset 585, the partial differs
  at 585–588, and the folded link matches all 924 bytes. The replay checks
  the earlier and current records against the same unlinked input separately.
* Wave 19 has 31 owners. Six tokio-rayon comparison rows are the live
  registry placements of one axum `JsonSyntaxError` response, four
  `OnceCell::initialize` instances and one rust_decimal `handle_point`.
  At `0x146b3b0`, comparison record 1 points to placed offset 218, with
  differences at 47–50. Its rejected trial differs at 47–48.
* Zforks wave 3 has 204 owners. The action, message and struct ELF reader
  reports mark their records `own=false`. Their models 43, 33 and 21 each
  repeat the same 257-byte `StringVisitor::visit_bytes` compiler input at
  `0x26e6060`, `0x3917280` and `0x5968340`. The rows at the first address
  have 218 raw matches and 217 bytes outside the relocation fields. All
  three registered owners have separate partial placements. The existing
  rejected rate-config probe and its foreign-overlap control remain intact.

## Checks and boundaries

`dependency_peer_reports.py` reuses the RMP reader packet's pinned-file and
owner checks. Original and placed bytes are compared separately against the
ELF, using only the respective recorded relocation fields. Peer models must
match the original input byte for byte, with equal offsets, widths, kinds
and addends. Superseded placements must identify the original unlinked
digest, and current partial placements must point to their own evidence
record. No new masks or credit are introduced.

`replay.log` identifies every peer record, source locator, census row and
FDE. EXACT indicates exact report correspondence. TRIAL lists the remaining
raw byte differences of each rejected attempt and partial placement. All 19
trials remain failures. For one real record in each of seven reports, 14
detached controls change the report bytes, path, target or registry pin,
shrink either edge, change one of six owner facts, corrupt an unmasked byte
or alter a source/field fact. Each of the 19 prior candidates also rejects
a changed id and target hash. `tests.log` retains the original failures and
the rerun of the unchanged packet tests.

From the repository root, with Python 3.12.3 and the pinned ELF available,

```sh
p=research/work-items/RE-002-node115-wave13-monomorph-census/peer-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
PYTHONPATH="$PWD:$PWD/tools:$PWD/tests" python3 -B -m unittest -v \
  test_wave13_monomorph_census_115 test_unmined_crates_wave19_census_115 \
  test_zforks_wave3_byte_matches_115
```

An optional output path for the replay writes the hashed TSV in report
order. Columns are peer path, row, source locator, original row, owner ID,
start, end, FDE, original SHA-256, target SHA-256, live input SHA-256 and
live evidence path. Record indices are zero-based. The replay fingerprints
the root registry for context and pins the specific ledger independently.

This validates repeated dependency reports. Generic Rust code can match
more than one caller or instantiation. Source identity, callee selection,
relocation prediction and whole-ELF equivalence remain outside this check.
No registry, test, compiler output, prior comparison or milestone changed.
