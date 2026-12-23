# RE-012 #3927 root end of options in node-runtime

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae1f4916fb5471652f2c539d46d373cdb132e4f5. Independent MIT Rust
in src/node-runtime/src/cli.rs and tests/end_options.rs.

## Evidence

Change types: non-ui

Proof of change: Before, a root -- was diagnosed as a flag or consumed
as a chain value. The runtime now blames the first trailing positional
and preserves pending state when the marker ends the input.

Observations in target.log use linked ELF VAs with FDE ends exclusive.
The scanner calls 0x162c890 (see ../pending-child for classification).
Both root value records have the same leading-hyphen policy as the
child values, with settings 0x425 and 0x424 in the root builder
(see ../../RE-012-cli-config-115). For the exact two-byte marker the
0x1631210 comparison and length and classifier tests admit a bit 34
OR at 0x1631235. Cleanup returns to the iterator without replacing
r15. Exhaustion reaches 0x1632f83 with the pending tag preserved
at 0x1632f9a. See ../runtime-interrupted-child for EOF value checks.

On another token both selector 37 calls read that bit through table
entry 0x46d1b8. The first prevents another marker, the second branches
to 0x1631a11 past lookup at 0x1631277 and pending consumption. With
the root's empty positional tree the null test at 0x16321d9 reaches
0x1632ad9. Under ordinary root settings (external command and
hyphen exceptions off), follow 0x1634611, 0x1634712 and 0x163490a
to the 0x1673b90 formatter referencing 0x447d27. This interpretation
uses the known root declaration scope. It does not reconstruct all
dynamic settings or suggestion text.

## Reproduce

From repository root with Python 3.12.3 and Cargo/rustc 1.95.0 debug.
Run the same test script on base plus fixture and then with the fix.

    d=research/work-items/RE-012-node115-cli-command-factory/runtime-root-terminator
    python3 -B "$d/trace.py" | diff - "$d/target.log"
    bash "$d/test.sh" >work/dpost 2>&1

Runtime logs: before.log and after.log retain versions, hashes and raw
test output from the first running line plus exit status. No captured
execution. Flipping the mode bit defeats the selector test. Attached
values, three hyphens, EOF and a child marker control the scope.

## Results and limitations

Test results: 48/48 wrong offending tokens before and 0/48 after.
Six tests passed. This is a static projection. EOF checks compare
the existing API's own no-marker diagnostics. No exact diagnostics
at EOF, compiled comparison, masks, helper closure, registration
or gate claimed. Next check the hl-node action parser.
