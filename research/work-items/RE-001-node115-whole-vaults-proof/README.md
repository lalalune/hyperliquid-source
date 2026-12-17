# RE-001 #3925 — Vault Vec writer and user_states closure

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, end exclusive. Tested base `1ea8993f74015a72e62f4db038bac89fd5754044`.
Only this packet changes. No gate or registration change.

## Observations

| Candidate | End | Bytes | Raw equal bytes | Equal outside relocations |
|---|---|---:|---:|---:|
| 0x28b9990 | 0x28b9e21 | 1169 | 1065 | 1057/1057 |
| 0x2940610 | 0x29407af | 415 | 403 | 403/403 |
| 0x44fad20 | 0x44faebf | 415 | 403 | 403/403 |
| 0x4e0c820 | 0x4e0c9bf | 415 | 406 | 403/403 |

Four relocation-qualified FDEs, zero raw-equal, zero extent mismatches,
2,266/2,266 unmasked bytes. Coordinator can extract the two Rust object
sections named by compile_bodies in verify.py. Use serialize_vault once
and states for the last three. The log gives object body hashes and each
four-byte operand offset. Only R_X86_64_PLT32 direct calls (31) and
R_X86_64_PC32 RIP-relative LEAs (6) are masked. The verifier checks each
destination separately against its symbol role and checks literal contents
by symbol size (Time shares a section with unrelated strings).

The Vault field-serializers packet left 0x28b9990 uncompared. It has one
direct call from 0x221657b. The 13-field map/array writer passes +0x80
and Time to 0x226cf70, then two address references and +0x50 to their
respective helpers. Its call at 0x28b9ba8 and the calls at 0x44a6c40
and 0x4d7e7f0 in two previously compared Vault parents bind the three
user_states copies. Each emits the named key conditionally, constructs an
iterator and calls a different collect_seq instance. All 14 distinct
external direct destinations have full-extent, target-hash-checked
relocation-qualified catalogue entries, including the dex-registry Time
helper. This checks first-hop binding only.

The Wave 1 layout called +0x78 max_distributable. At 0x28b9bfa the writer
loads that word for 0x293d950. Its two overlapping immediate stores spell
lockup_duration and the value marker is 0xcb. This resolves the ambiguous
391-byte clone's field in this consumer. The serialized key does not
establish the upstream Rust type or units.

## Scope and limits

On the tested base 202 of 238 mapped ranges coincide with the 225 vaults
windows, one with another component and 35 with none. 23 vaults windows
lie outside that snapshot. All four new bodies are outside both sets.
The independent consumer edges and reconstructed keys support adding
these bodies. Neither set nor their union is a module denominator.

Four bracket leads (1,216 B) have different direct consumers. 0x293cfd0
writes evm_contract. 0x44fa140 writes c and tail-jumps to 0x449a870,
whose b helper 0x44fa020 can tail-jump to the action-wire builder at
0x36ae930. 0x44fa1f0 writes R from a separate caller. No Vault ownership
credit for adjacency. The E8/E9 scan checks each hit against a reachable
instruction from the caller FDE. It cannot exclude indirect use.
The verifier re-reads PC-relative FDE ranges using the two pinned CIE
encodings and walks direct branches from entry. No LSDA or indirect
dispatch closure is claimed.

Rust uses the MIT Wave 1 error, record and iterator models with a new
owned Vec writer. The 72-byte element and enum/flag representations are
layout witnesses. Opaque black_box functions preserve call boundaries,
including error paths. other_time and reserve_other prevent specialization
of shared arguments. No helper stub is counted. The initial push-based
build gave 1,112 B and a slice variant gave 1,160 B. Explicit map/array
arms, inline key handling and generic reserve use reproduce the parent.
The sibling Cargo harness lacked cached primitive-types offline. This
build needs only rustc. Transitive callees, unregistered accounting and
permission bodies such as 0x44ab4a0 and 0x366b0d0, and total ownership
remain open. No execution of the capture or behavioral equivalence claim.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base (39 imported
files, 9672 manifests, 70666 entries, one grandfathered missing reference).
Run from the repository root with the authenticated artifact and FDE index.

    p=research/work-items/RE-001-node115-whole-vaults-proof
    python3 "$p/verify.py" > work/whole-vaults-replay.log
    diff -u "$p/offline.log" work/whole-vaults-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Proof of change: offline.log records both object comparisons, nine
rejected bit flips in target copies (body, destination and literal
displacement), caller sites and catalogue bindings. Snapshot lines can
change with later registrations. The verifier builds twice in ignored
work/ using rustc +1.95.0 --edition=2021 --crate-type=lib -C opt-level=3
-C overflow-checks=true --emit=obj. No Cargo dependencies.
