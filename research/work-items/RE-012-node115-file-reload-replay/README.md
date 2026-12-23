# RE-012 · #3911 · File modification time reload checks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The static evidence in RE-012-node115-file-mod-time-tracker links
0x2c7ee90 to the ValidatorConfig reader at 0x26a3270. The constructor
samples metadata before loading the configuration. A missing path must
return the metadata error without invoking the decoder.

## Blocker

The offline build sweep on `59d72e419d6a77be3e1e8ddcbf329d6c19e70895`
entered the decoder in the missing-path control at file_mod_time.rs:75.
On `ca7a36d91a753209e67dd48b682f05dfa6dbcff2`, one of 250 parallel
replays also read another fixture's timestamp. The fixtures named their
files using the PID and a wall-clock reading. Two calls can share both.
A forced equal tick reproduced the alias deterministically. A per-process
atomic counter now separates the paths even at the same tick. Relaxed
ordering suffices because the counter only allocates distinct names.

## Recheck

Run `cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml
--offline --locked --no-fail-fast` from the root with an empty CARGO_HOME
and CARGO_TARGET_DIR. Invoke the resulting file_mod_time test executable
500 times with `--test-threads=9`. The log includes a diagnostic control
run in a disposable copy. Replace `let nonce = SystemTime::now()` with
`let nonce = UNIX_EPOCH` there and run the additional test in
`same_tick.rs.txt` before and after the change. The normal runs retain
the real clock. The implementation, its reader images, and the acceptance
gates are unchanged. No captured code executed.
