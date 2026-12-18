# RE-010 #3920 · Second St sweeps at 0x54db480 and 0x54dcd30

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ca525dd2bd. Can the existing Rust probes cover two distinct, separately
registered St caller extents, including the cleanup paths? The prior
[pool](../RE-007-node115-dex-registry-pdi-sweep-pool/README.md) and
[item](../RE-007-node115-dex-registry-pdi-sweep/README.md) packets observed
both copies and deliberately left them unregistered. Issue #3920 asks for
recompilation and identification of the differing callees. This comparison
adds caller edges, callee extents, object unwind evidence and destination checks.
At base bbb4b1cf3f the exact-copies-differing-callees shard already
registers node115-dcopy-54db480 and node115-dcopy-54dcd30. Their source
hashes agree with these builds. The first submission duplicated those
windows and failed catalogue generation. This packet now takes zero
additional credit and leaves both existing rows untouched.

## Evidence

All coordinates are linked ELF VAs. In the shared caller at 0x538cd30
the E8 operands at 0x539245e and 0x5391802 target these two FDE starts.
The calls are evidence for separate reachable copies. Each sweep collects
the +0x50 PDIs of 0x510-byte clearinghouses and indexes the 0x200-byte
perp records at state +0x3ac0. The first takes record +0x188 then the pool
at +0x3ce8. The second visits 0x120-byte items, passing item +0x110 divided
by 10000. Field and helper names remain inferences.

| New FDE (end exclusive) | Existing St | Raw equal | Outside RELA | LSDA bytes |
|---|---|---:|---:|---:|
| 0x54db480..0x54db704 | 0x2bf8ae0 | 584/644 | 568/568 | 76 |
| 0x54dcd30..0x54dcfdc | 0x2bf9660 | 627/684 | 612/612 | 64 |

[Verifier output](offline.log) and [census](census.json) retain both
full hashes and every raw difference offset. Two existing relocation-qualified
windows, zero raw-equal, zero unmatched for these two callers only.
The earlier St copies and the St2 variants get no additional credit.
The comparison masks only 37 four-byte ELF RELA fields with addend -4
(PC32, PLT32, GOTPCREL). It recomputes every linked destination for both
copies. The diagnostic, Location and vtable targets are shared, as are
the allocator and failure slots. Target RELATIVE addends are in links.

| Helper role from Rust | First destination (bytes) | Second destination (bytes) |
|---|---|---|
| fill_sub | 0x2d2ec90 (782) | 0x5a10db0 (750) |
| apply, both sweeps | 0x2419810 (2992) | 0x593a7a0 (2883) |
| fill_pool | 0x2d2e980 (782) | 0x5a11390 (750) |
| apply2 | 0x241a3c0 (3287) | 0x593cad0 (3206) |
| drop Vec of Ev2 | 0x2c8a810 (194) | 0x56265a0 (194) |
| drop Vec of Ev, both sweeps | 0x2c86c40 (194) | 0x56238f0 (194) |
| fill | 0x23fd480 (1745) | 0x591ad20 (1311) |

Each compiled .eh_frame record is selected by its PC32 function relocation
and its LSDA relocation. In each 84-byte FDE the length, range,
augmentation length and all 63 CFI program/padding bytes match both target
copies. Excluded are the CIE back-pointer, PC and LSDA pointer
([4,12) and [17,21)). The entire object .gcc_except_table section per
function, including padding, matches at the decoded target LSDA. The additional placement check resolves the CIE back-pointer, PC and
LSDA fields at each target VA. All four full 84-byte FDEs match after
placement. The shared 32-byte CIE at 0x103d604 matches with the
DW.ref.rust_eh_personality field assigned to 0x64efa28. The ELF
RELATIVE addend there is 0x5cad7b0. No claim about neighboring table
extents, personality implementation or runtime unwind.

As a separate check the verifier places each text RELA using the symbol
bindings in census.py and the three ordered data references (diagnostic,
vtable and Location). Under these assignments all 1,328 upper text bytes
match, and the two original St comparisons also reproduce exactly. Using
the old helper addresses at either new VA fails. These are conditional
link results. Neither repeated first-copy bytes nor the additional
comparisons count as raw object equality.

## Reproduce

From repository root on Linux x86-64 with pyelftools 0.33, rustc 1.95.0
and the two existing MIT probes with their locked dependencies, run

```sh
p=research/work-items/RE-010-dex-sweep-copies
for d in research/work-items/RE-007-node115-dex-registry-pdi-sweep{,-pool}/probe; do
  cargo +1.95.0 fetch --locked --manifest-path "$d/Cargo.toml"
done
python3 -B "$p/census.py" work/dex-sweep-target
python3 -B "$p/census.py" work/dex-sweep-repeat
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier uses `RUSTFLAGS="-C save-temps"` and `cargo +1.95.0 build
--release --offline --locked -j5 --quiet` in each original probe with
the supplied Cargo target directory. Release uses opt-level 3, 16 CGUs,
overflow checks, ThinLTO and jemalloc. The St object must match the
prior unlinked hash before comparison. Each alternate St2 body fails,
as does dropping the first relocation. One bit flipped in every byte is
caught by either comparison or destination checking. No probe or node
execution. The probes model call boundaries with stand-ins. Callee bodies,
vtable and global data identity, integrated link placement and whole component
ownership remain open. Next investigate why the shared apply callee has
a 109-byte extent difference. No gate change.

### Rebuild control for section names

After a rebase LLVM changed four private constant ordinals (pool
diagnostic 10 to 11 and vtable 9 to 10, item diagnostic 8 to 9 and
vtable 7 to 8). The first replay rejected the changed census JSON.
The verifier now labels the three PC32 data sections by role after
checking the actual object data and pointer edges. No additional text
bytes are masked. Both build directories give identical results.
The diagnostic (43 bytes) and unrelocated vtable (32 bytes) match.
The Location line and column agree at 34 and 33. The probe path is
src/perp_dex.rs (15 bytes) versus l1/src/dex_registry/perp_dex.rs
(31 bytes). This difference is checked and remains a data gap.
