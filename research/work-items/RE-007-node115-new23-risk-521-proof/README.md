# RE-007 #3916 • Named outcome deployer wire encoding on Linux x86-64 #115

Tested parent `989d665b6bf56d0d1cff0bdaa12b744fb720b766`. The target is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The assigned crate is in the risk lane. The current catalogue assigns the
three OutcomeSpec callers to exchange and the generic helpers to foundation.
No new windows or gate changes are proposed.

## Change and observed behavior

The earlier RE-007-node115-risk-outcome-rmp packet pins the binary source
and manifest. Its book newtype derives Serialize over a byte array to keep
the newtype call out of line. That sends a sequence for a present deployer.
The new `src/node115-risk-outcome-rmp/src/lib.rs` provides borrowed wire
views of OutcomeSpec and OutcomeEntry with OutcomeDeployer over H160.
The existing binary remains the code-generation experiment. The library
uses the crate's locked serde derive and primitive-types 0.12.2 impl-serde
0.4.0 integration. No dependencies changed.

`tests/wire.rs` uses the original book and SideMap with rmp-serde 1.3.0.
It checks absent values against the old entry and replaces only the nil
in that shape with an independently specified str8 value for each present
case. It checks both positional and named encodings, the D key, all-zero,
all-ff and leading-zero mixed bytes. The old array fails the present-value
expectation for all three. The expected bytes start with d9 2a followed
by 0x and 40 lowercase hex digits.

## Static observations

The verifier checks indexed FDE PC-relative starts and sizes against
.eh_frame and registered body digests. It decodes the three callers and
newtype helpers, checks internal direct jump destinations, and follows
the tag comparison at +0x78. Tag one passes +0x79 and a 15-byte name.
The alternate call reaches a nil store. The log records the actual sites.

| Caller | Name VA | Present helper | Nil helper | String writer | Prior raw differences |
|---|---|---|---|---|---|
| 4d7aa20 | 924c59 | 52f1510 | 52f0080 | 57cf860 | 67/590 |
| 3c04aa0 | 7c86b3 | 41a2540 | 41997b0 | 41c6610 | 61/942 |
| 4d7adf0 | 924c59 | 52f4e40 | 52f0170 | 57cf5d0 | 61/942 |

All 189 prior differences lie within 232 ELF relocation bytes. The
newtype name length bypasses the ten-byte extension check. Each helper
sets output capacity 42, input width 20 and r8d zero, then calls via
GOT 64e4d08. The ELF RELATIVE addend identifies registered impl-serde
to_hex_raw at 2eabb50. Its prefix store and two references to the
lowercase digit table at 455d40 support the fixed-width interpretation
of the false skip-leading-zero flag. The verifier rejects a changed
newtype name and an uppercased copy of the target digit table.

## Compiler comparison and limits

The release integration test emits a 114-byte specialized Serialize
function. Each target helper is 177 bytes and retains the name check
and extension error path. offline.log includes the full Rust function
and both RELA entries with symbol hashes omitted. Type 9 is GOTPCREL
and type 4 is PLT32. Half-open Rust runs [28,58), [58,84), [88,114)
compare to target offsets 60, 93 and 123 respectively. In each 82-byte
comparison 75 bytes match raw, all 74 outside the two four-byte fields
match. The excluded instructions include different argument setup,
the target's r8 to rdx move and an or versus add status update.
No operands are filled in. No whole-function identity or unique Rust
type follows. H160 is a compatible representation. The borrowed views
do not reconstruct in-memory layout. SideMap contents, complete error
paths, unwind semantics and live node integration remain outside this proof.

## Replay from repository root

    d=research/work-items/RE-007-node115-new23-risk-521-proof
    python3 "$d/verify.py" >work/521-replay.log && cmp work/521-replay.log "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    CARGO_BUILD_JOBS=2 python3 research/work-items/RE-007-node115-risk-outcome-rmp/verify.py --rebuild

The verifier uses Capstone 5.0.7 and pyelftools 0.32 here. It runs
`cargo +1.95.0 test` and `cargo +1.95.0 rustc` with
`-j2 --offline --locked --release --manifest-path src/node115-risk-outcome-rmp/Cargo.toml --target-dir work/521t --test wire`,
adding `-- -C save-temps` for rustc. Only rebuilt Rust runs.
The previous packet rebuilt identically across ten windows (7,079 bytes,
6,559 raw equal, 30 controls rejected). Initial make doctor and make
verify passed before the Boat main refresh. Full-suite integration is deferred.
