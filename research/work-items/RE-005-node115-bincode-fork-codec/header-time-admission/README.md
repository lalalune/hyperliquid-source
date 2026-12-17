# RE-005 | Metered block header through timestamp admission and parent

Serialization fork, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bfd5d120365bac9911e59cca1aece9918c6a0739.

## Evidence

Change types: non-ui
Proof of change: The fork lacked header composition. BlockHeaderWire
in src/bincode-fork/src/de.rs now consumes address, hashes, time and
parent in order. The caller supplies the packed calendar constructor.
The replay links the existing node115-daycount-date via the client
crate's build, keeping the fork's locked dependency graph unchanged.
Test results: 39/39 tests in each profile. Replacing div_euclid(86_400)
with truncating division in the day calculation gives before.log on
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
--test header_time. At -1 second that control requests day 719163,
one later than the target. Tests also force calendar failure, an i64
extreme, hash multiplication overflow and a short second hash.
Runtime logs: static.log, before.log, after.log and compare.log.

## Target observations

static.log contains ELF VA FDE records, full selected helper bodies
and the header prefix through 0x59d5f85. See block-parent-tags for
the full caller. The address reader 0x581fec0 claims 20. The header
passes 0x4e182e0 (calls 0x5821430) to 0x5824340. At 0x5824378
the count must fit 59 bits before a five-bit left shift, addition
and store before the limit comparison. Refund precedes 0x5824470.
0x59d5f3c calls 0x4ece880 before the parent read at 0x59d5f80.
Seconds and nanos use 0x5659e00 and 0x5821150. The negative
remainder correction at 0x4ece92a..0x4ece944 and 719163 offset
feed the calendar via slot 0x64dfff0 relocated to 0x1628f50.
See RE-001-node115-client-block-timestamp-admission for the exhaustive
second-of-minute predicate and prior arithmetic evidence.

The semantic failures converge at 0x4ecea49. Original seconds
(saved at 0x4ece907) and nanos (0x4ece940) are paired with
0x1689590 and 0x1688a20 via RELATIVE slots. Signed magnitude and
unsigned decimal conversions reference the digit pairs at 0x46ea12.
The format at 0x448063 has 18 and 7 byte literals, each followed by
a placeholder. The tag store at 0x4eceaa0 is 17. These support
OtherString with the original decimal inputs. Formatting runtime
internals and allocation failures remain outside this comparison.

## Reproduce from repository root

    p=research/work-items/RE-005-node115-bincode-fork-codec/header-time-admission
    bash "$p/static.sh"
    bash "$p/compare.sh"
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --release

Toolchain and lock digest in static.log. Local paths redacted. Only
reconstructed Rust executed. For 16 seconds inputs, six nanos inputs,
144 prefix lengths and 19 limits, compare.rs starts after the client
count and signature (8+65) and includes the known absent proof and
empty attachment count. All 262656 status, cursor and charge checks
agreed with the client parser. All 136 successes matched address,
hashes and packed time fields. The 23994 semantic failures matched
the original seconds and nanos with the target-derived message.
The calendar implementation is shared. No claim on all error payloads,
layout, native execution, compiled identity or cleanup. No masks,
registration or gate requested. Next join the optional commit proof,
which has an independent header and final QC.
