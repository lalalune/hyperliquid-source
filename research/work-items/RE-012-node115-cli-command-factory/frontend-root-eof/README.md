# RE-012 #3927 | Root help after an unfinished long option

Component node-runtime. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 32f2ae150b0f4644fab10ec3d4d617a10b8c1260. Independent MIT changes
in src/hl-node/src/cli.rs and tests/{root_eof,root_chain,top_level_key}.rs.

## Evidence

Change types: non-ui

Runtime logs: target.log gives linked ELF VAs, FDE ends and byte slices.
The replay first verifies ../runtime-root-eof including the two root
declarations, successful long parse returning tag 1 and unsigned branch
at 0x1632945. At exhaustion the scanner reaches 0x1632f83 without
selecting a command. Setting 28 clear and 26 set select root help before
validation. A final marker also returns to the scanner at 0x1631238.
With more input the marker suppresses display lookup at 0x1631252.
See ../frontend-root-terminator for the alternate explicit help path.

The missing-command store at 0x16349b6 puts 12 at result +48.
In the entry caller the wrapping byte addition at 0x2ae6092 followed by
unsigned compare rejects all but 15 and 16 from the success path. The
probe checks all 256 inputs and increasing the threshold by one admits
17. Kind 12 reaches the diagnostic branch at 0x2ae61be with the indirect
call at 0x2ae62f9 bound through 0x64df6b8 to 0x1680e80. These observations
support returning MissingSubcommand even with a final bare option.
Two earlier fixture expectations assumed immediate missing-value errors
and were corrected. Child validation and explicit help retain their paths.

## Reproduce

From repository root with Python 3.12.3 and Rust 1.95.0. For the negative
run add only this packet and tests/root_eof.rs on base. Repeat after
applying the parser and the two existing test changes.

    r=research/work-items/RE-012-node115-cli-command-factory/frontend-root-eof
    bash "$r/replay.sh" | diff - "$r/target.log"
    bash "$r/test.sh"
    python3 -B "$r/output.py"

The isolated debug build links the CLI module with locked offline runtime
dependencies. output.py compiles just the reconstructed argument entry,
root help and error arms from main.rs against that library. All other
successes panic in the probe. Only synthetic arguments reach the probe.

Proof of change: before.log has 22/36 parser mismatches. output-before.log
has 6/8 stderr mismatches, including both bare spellings. after.log and
output-after.log show zero for both comparisons. All eight failure paths
print the same 1165 bytes as explicit help and leave stdout empty.

Test results: 23 passing tests including explicit display, marker and
child controls. Logs omit build chatter and local paths. The output
digest and status 2 describe this reconstruction only. No captured
execution, integrated build, target text or OS status equivalence,
native byte comparison, masks, registration or gate. Next trace the
single dash as a root positional versus the unknown short-option path.
