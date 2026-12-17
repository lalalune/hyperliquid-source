# RE-001 / #11361 / #3929: 55 Info requests joined to binary reply evidence

Component: `info-api`; worker 20. MIT-authored static analysis only.
Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[table.md](table.md) contains all 55 requests with dispatcher arm/poll addresses,
partial physical reply layouts and literal arguments, candidate state readers,
and `hl-node` HTTP integration status. [measurements.json](measurements.json)
retains exact bytes, ELF virtual addresses, FDE ends, input/body hashes and
source line references. Its `reference_commit` pins the latest fetched
`origin/main` used for integration; the local branch is deliberately not merged
or switched. Every static-analysis dependency is checked byte-for-byte against
that revision. HTTP source is read with `git show <revision>:<path>`, because the
local branch still predates the delegator-summary integration fix.

## Findings and gap resolved

The earlier mapped inventory identifies serializers, while the query map
identifies handlers. This packet supplies the missing request-to-response join:
54 request arms reach an immediate `r13` response tag that is written by
`0x2975c0c` to output word zero. Serializer `0x2f00c30` subtracts two and indexes
`0x642598`. The index is **not generally the request discriminant**:
`allPerpMetas` arm 36 maps to index 4; `perpDexLimits` arm 32 maps to index 36.
Error tag 57 is retained separately and is outside the 55-entry success table.
This closes a concrete indexing ambiguity for subsequent layout work.

`userFees` is explicitly conditional, not counted among those 54 proven
constant-tag joins. At `0x29742e0` its poll-result first word enters `r13`; the
value 2 takes Pending, and the other path preserves that word to the common
output store. The serializer maps words below 2 to index 21 (`0x2ef9110`, direct
callee `0x2ed6f70`). The packet records this niche candidate and the raw forwarding
instructions; it does not prove the poll's complete value domain.

The pinned latest-main HTTP source has 11 response branches and 44 unsupported
requests. None of the four old placeholder envelopes remains: `webData2`,
`delegations`, and `fileSnapshot` now take the 500 unsupported path (subject to
access gates), while `delegatorSummary` calls
`eng.delegator_summary(user).write_json`. The issue's old counts are stale for
this revision. This is source integration evidence, not HTTP execution or
synchronized-state validation. The table states guards and helper refusals.

The final authorized fetch advanced `origin/main` from `73554a0fc` to
`e32cc41f1`. The old expected-41-unsupported assertion failed against that new
source, revealing the removal of the three placeholder branches. After reviewing
the exact HTTP-source diff, the classification and expected counts were updated;
the final replay uses the new pinned revision. The failure is retained in
`validation.json` as a reference-drift check, not hidden or bypassed.

The reply evidence records actual loads from the response object before each
wrapper call, wrapper FDE bounds/hashes, and direct callees in the response-code
range. Common `0x2f02850` calls remain in JSON but are omitted from the table's
callee display. String-pointer/length/call triples identify literal arguments
in those callees; they are not presumed to be exhaustive or top-level fields.
For example, `delegatorSummary`'s `0x2ed8270` passes `delegated`, `undelegated`,
`totalPendingWithdrawal`, and `nPendingWithdrawals`, rather than the old local
placeholder's `type`/`height` envelope.

State-reader addresses preserve the existing query map's **heuristic**: a direct
call within eight instructions of a load at `+0xb00`. Replay rederives that chain
from the binary, strips mutable registry-owner annotations, and includes raw
pointer-load windows. Absence of a candidate is not absence of state reads.
Precise semantic state fields remain unknown unless separately established.
Additional bounded raw evidence shows `exchangeStatus`'s candidate reader
`0x2b7c760` loading `[rsi+0x60]` (8 bytes), `[rsi+0x68]` (4 bytes) and comparing
against `[rsi+0x4e04/0x4e08/0x4e0c]` (4 bytes each); the semantic names of these
fields are not inferred here. The synchronous `outcomeMeta` arm passes pointers
at `+0xdd8` and `+0xf08` of its loaded object to `0x29d2af0`.

## Replay and checks

Run from repository root, with the existing authenticated artifact and Git
objects for `reference_commit`:

```sh
python3 -B research/work-items/RE-001-i11361-w20-info-request-evidence/replay.py
(cd research/work-items/RE-001-i11361-w20-info-request-evidence && sha256sum -c MANIFEST.sha256)
```

Default replay reads only; it checks the committed JSON and table against a
fresh derivation. `--write` regenerates only these two packet files using the
current local `origin/main` ref. It does not fetch. The replay imports the two
MIT repository map scripts, `tools/elf_index.py` and `tools/fde_extents.py`;
their exact hashes are recorded. No captured binary, emulation, server, chain,
network service, signing, source build or external provider is used.

Options: Capstone `CS_ARCH_X86`, `CS_MODE_64`, detail enabled for register
write/operand tracking; complete dispatcher FDE decoded, both successors of
conditional branches followed; calls assumed to preserve `r13` per SysV ABI.
The analysis proves reachability, not feasibility of every path. Nonconstant
writes invalidate the tag. The response wrapper is the first direct call before
an unconditional jump, within 180 bytes of the response-table entry. FDEs bound
wrapper/reader disassembly and hashing. No bytes or operands are normalized.

Six corruption controls cover a swapped request, wrong response index, invented
reader, stale integration classification, removed row, and an in-memory change
to the `webData2` tag immediate. The latter must change the independently derived
control-flow result; no artifact file is modified. See [replay.log](replay.log).
Tool versions and required check outcomes are in [validation.json](validation.json).
Verbose `make -j2 doctor verify` and `make -j2 reproduce` logs remain under ignored
`work/w20-*.log`. The coordinator owns final full-suite/catalogue validation.

## Limits and next question

No complete wire-layout or state-behavior claim is made: zero full wire layouts
are proven by this packet. Literal arguments and physical payload loads do not
prove decimal formatting, optional/nested values, ordering, error semantics,
or runtime contents. Source HTTP classifications do not validate their replies.
The future chain has a documented heuristic boundary and lacks full transitive
state access/ownership analysis. No build, byte-equivalence or progress-gate
credit is requested. Existing packets, source, registry and catalogue remain
untouched. Next: resolve the `userFees` poll output domain and then validate the
three newly refused responses against their linked target writers before integration.
