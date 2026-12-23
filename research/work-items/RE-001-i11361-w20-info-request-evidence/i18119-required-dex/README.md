# RE-001 #18119 · Required dex in two info-api request visitors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working main `7142fe8403699873349b119f848a5e96f827778e`.
Private review of PR #18120 head `30cd42a580f55d5d925ba98491e70274b89e85be`.
Only this directory changes. Static observations and bounded interpretation.
No node execution or production Rust edits.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
GNU readelf 2.42 and rustc 1.95.0. The two sections have VA minus
file offset 0x1000 (.text) and zero (.rodata), per readelf -WS.

```sh
p=research/work-items/RE-001-i11361-w20-info-request-evidence/i18119-required-dex
python3 "$p/visitors.py" | diff -u "$p/visitors.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

RE-012-i3929-info-request-body records two missing-field template references.
Here visitors.log connects both to named variants independently of source order.
ELF VAs, half-open readelf -wf FDEs, signed table offsets and readelf -rW
RELATIVE addends. At 0x273ec46 table 0x5f46ac slots 32 and 38 reach
calls 0x273f1a2 and 0x273f2c4. Their callees load distinct expectation
vtables. Slot +24 resolves to formatters referring to the full 45-byte
PerpDexLimits and PerpDexStatus descriptions. Each pair of dispatch
tables (22 input and 15 key slots) has identical relative destinations.

Follow Limits below. Add 0x36f0 for corresponding Status instructions.
Input 21 enters 0x1fb8342. Empty map at 0x1fb83a1 goes via 0x1fb8655
straight to missing dex. For other maps r15 starts at H = 1 << 63.
The length-three key comparison includes 0x6564 and 0x78. Equality goes
through 0x1fb854e to a duplicate guard, then the value decoder at
0x1fb85f5. A decoded H routes to 0x1fb87cf with H+54, the request error.
At exhaustion 0x1fb877b takes success only for r15 != H. Otherwise
the literal dex (0x5e5560) and missing-field template (0x4325c4) feed
0x2e31fb0, returning through the same error stores. Success stores H+31
or H+37, distinct from the input table indices.

## Implementation and comparison

Both FDEs decode completely, 550 instructions apiece. Target versus
target, 2555/2684 bytes equal without masks. All differing instructions
and calls are logged. 35/38 paired calls resolve identically including
indirect slots. The differing calls at Limits 0x1fb8302, 0x1fb8328 and
0x1fb898c are outside the ordinary map path. Their bodies and remaining
data references are not equated. Six independent bit flips after the
digest check reject a swapped dispatch offset, map offset, field text,
presence branch, value call and success discriminant.

Review comparison used an isolated copy of main's src/info-api with
sibling dependencies linked to main. Reproduce in a fresh ignored
work directory after inspecting the two PR blobs. From the repository root

```sh
base=7142fe8403699873349b119f848a5e96f827778e
pr=30cd42a580f55d5d925ba98491e70274b89e85be
w=$(mktemp -d work/review18119.XXXXXX)
git archive "$base" src/info-api | tar -xC "$w"
for d in src/*; do if [ "$d" != src/info-api ]; then ln -s "$PWD/$d" "$w/src/"; fi; done
cd "$w"
git show "$pr":src/info-api/tests/perp_dex_required_dex_115.rs >src/info-api/tests/perp_dex_required_dex_115.rs
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml --test perp_dex_required_dex_115
git show "$pr":src/info-api/src/handler.rs >src/info-api/src/handler.rs
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml --lib --test perp_dex_required_dex_115 perp_dex
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml --test perp_dex_required_dex_115
```

## Results and limitations

review.log retains result lines. Main failed on missing Limits with 200
versus expected 422. The reviewed handler passed validation and the separate
integration rerun (the filter selected zero integration tests). That test
includes both absent/null pairs and positive string and meta controls.
No full PR build, rate-limit measurement, source-byte registration or
gate requested. Next trace value tags through the shared decoder and
the rejection constructor to distinguish null from an empty string.
