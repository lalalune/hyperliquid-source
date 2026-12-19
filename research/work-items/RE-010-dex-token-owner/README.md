# RE-010 #3920 · Which 145-byte field writer belongs to dex-registry?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. No new windows or gate changes.

## Observation and blocker

Verifying the newly compiled PerpDex reader against the dex-registry
[scope closure](../RE-007-node115-dex-registry-scope-closure/) failed
with `owned windows withdrawn: ['0x5ab0840']`. This also reproduces
with the unmodified 8601f56194 registry. The copy rerun 60f5eac789
reassigned the row to assets. The historical verifier recognized
only three transfers to action-wire. This packet checks whether
the fourth transfer is justified. The scope change accepts only
the full asset FDE with its recorded digest, TokenInfo caller,
asset parent registration and key. The original census stays pinned.

## Compiled evidence

The [TokenInfo probe](../RE-001-node115-token-info-writers-dual/) calls
the field writer from 0x5a28c40 +732. At 0x5a28f0f the parent loads
rdx from r14+0x118. The PLT32 at +733 of its matching Rust body selects
the specific field object. Resolving that symbol yields a 145-byte
STT_FUNC with the same unlinked SHA-256 as the independent
[Hip3 probe](../RE-007-node115-dex-registry-identity-batch-5/).
Its PC32 references the 26-byte fee key. The two PLT32 references
name write_str and write_uint. The key and both callees differ
between targets. Each field is four bytes with addend -4.

| FDE | +33 key | +55 string | +80 unsigned |
|---|---|---|---|
| 0x5ab0840..0x5ab08d1 | 0x93a33b deployer_trading_fee_share | 0x57cf860 | 0x57d00b0 |
| 0x44f7850..0x44f78e1 | 0x7d29ba max_n_users_with_positions | 0x41c6110 | 0x3d517e0 |

Each comparison has 133/145 raw and 133/133 fixed bytes equal.
The placement check reproduces both complete targets with their
own destinations. Swapping each binding individually still passes
the mask but fails full placement. Both entry changes fail masking.
The CIE and CFI agree allowing trailing padding. Neither FDE has
an LSDA. The [raw log](offline.log) includes the object bytes.
These results support distinct owners even though the two names
are the same length. Only 0x44f7850 remains a registry window.

## Replay

From the repository root with rustc 1.95.0, Python 3, Capstone,
pyelftools and GNU readelf. The MIT probe at 384836c2c7 uses the
locked RE-006 TWAP dependencies offline, four jobs, checked overflow,
opt-level 3, 16 codegen units and ThinLTO. No probe or node execution.

~~~sh
p=research/work-items/RE-010-dex-token-owner
q=research/work-items/RE-001-node115-token-info-writers-dual
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in one two; do
    d=work/dex-owner-$run
    python3 -B "$q/check.py" --check "$d" >"$d-parent.log"
    cmp "$q/offline.log" "$d-parent.log"
    python3 -B "$p/verify.py" "$d" >"$d.log"
    cmp "$p/offline.log" "$d.log"
done
python3 -B "$p/controls.py"
python3 -B -m unittest tests.test_dex_registry_scope_closure_115
~~~

The prior probe checks the parent and its 2,585 controls. The new
probe binds the transferred helper to the parent and its exact
operands. The callee addresses are measured, and their own complete
code and data closure remains separate. Next compare the two
write_uint instances through to their writer-specific cleanup paths.
