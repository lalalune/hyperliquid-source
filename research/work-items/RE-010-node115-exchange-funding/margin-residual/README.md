# RE-010 #3919 exchange margin state at the funding residual

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 654b677b4d2a4345ec24b36a7d295caf95371103.

## Reproduce

From repo root with cached locked deps

    q=research/work-items/RE-010-node115-exchange-funding/margin-residual
    bash "$q/check.sh" > work/residual.log
    cmp work/residual.log "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

On the base use this packet with argument before for before.log.
The only execution is offline Python and Rust. The Rust harness uses
the constructors from tests/funding.rs.

## Evidence

Change types: non-ui

Proof of change: The DEX hook now consumes decoded margin terms for the
winning position and uses the margin secondary user if present. The two
inputs can independently come from the standalone funding snapshot.
Previously a margin-only input missed a fault, cleared samples and could
advance to an extra DEX. See [before.log](before.log).

[protected-block](../protected-block/README.md) establishes the common
position +4 and user index at +0xa8. At ELF VA 0x2bdfe9e the DEX loop
uses slot 0x64e78a8 to reach 0x44770f0. The residual at 0x4204004
tests leverage after the size update. Zero reaches 0x44831a0 through
0x4204018. With secondary leverage 7 and value 1234, the replacement
at 0x44832ef precedes the division stop at 0x44833fd. With secondary
zero, no division occurs. Inverting the guard or corrupting the record
release shift was detected.

Test results: [offline.log](offline.log) records three static traces from
[dex-interruption](../dex-interruption/README.md) and four encodings per
trace. Order is funding only, margin terms only with funding secondary,
funding terms with margin secondary, then both from margin. Within each
group stop on row 0, row 1, then neither. Columns are stop index (2 for
success), both sample lengths, then cross, isolated, secondary leverage
and aggregate per DEX. Both builds went from 6/12 to 12/12 matching.
18 focused tests passed per build. The protected-block replay differed
only in source and upstream Cargo.lock hashes, retained here in offline.log.

Runtime logs: offline.log contains versions, hashes, FDEs, slot targets,
raw bytes, controls and outputs. The same synthetic handoff, supplied
rate, allocator and scheduler contracts as dex-interruption apply.
Only valid snapshots are covered. The native store is unique. If both
Rust projections exist, margin terms take precedence by key and a margin
user is assumed complete. Divergent duplicate snapshots are unsupported.
No unwind, compiled identity, normalization, registration or gate claim.
Next trace protected size accounting before secondary notification,
including the absolute-size failure edge.
