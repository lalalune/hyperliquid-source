# RE-001 #3906 · from_unix_millis behind the shared Error (0x3d4f490)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

## Result

One complete #115 function, the FDE 0x3d4f490..0x3d4f57f (239 B), matches a Rust 1.95.0 ThinLTO
build of [src/lib.rs](src/lib.rs): 231 of 239 bytes are raw-equal and there are no differences
outside the two relocation fields. Both fields resolve to the expected #115 destinations
(`operands: {'equal': 2}`): the GOT slot 0x64dfff0 of chrono `NaiveDate::from_num_days_from_ce_opt`
(registered body 0x1628f50) and `node115_base::time::invalid_millis` at 0x1567a50 (registered by
RE-001-node115-foundation-bucket-timestamp). 13 one-bit changes and one one-byte shift are rejected.
All numbers are in [offline.log](offline.log); per-field records are in [records.json](records.json).

```rust
impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self { Error::E137(e) }
}
pub fn millis_time(ms: u64) -> Result<NaiveDateTime, Error> {
    Ok(node115_base::time::from_unix_millis(ms)?)
}
```

`from_unix_millis` and `invalid_millis` are the existing functions of `src/node115-base/src/time.rs`,
used unchanged through a path dependency. `Error` is the 418-variant layout of
RE-001-i3925-vaults-error-drop (`src/tags.rs`, copied unchanged).

## Observations (#115)

- The body divides the input by 1,000 and by 86,400, rejects inputs above 0x292f57ce8accbff, adds
  719,163 days and calls the chrono day constructor through the GOT. Success stores the 12-byte
  `NaiveDateTime` at +4 and the tag 0x1a2 (418, the Ok niche of the 418-variant Error) at +0.
  Failure calls 0x1567a50 with a pointer to the input and stores its anyhow pointer at +8 with tag
  0x89 (variant 137).
- [tools/xrefs.py](tools/xrefs.py): one R_X86_64_RELATIVE slot (0x64e96c0) holds 0x3d4f490, one
  `call [rip+disp32]` site uses it (0x44b748f), and no rel32 call or jump targets the function.
  0x44b748f lies in 0x44b7020, the ApproveAgent name parser that reads `valid_until`
  (RE-010-i3912-agent-name-trim; modelled in `src/action-dispatch/src/agent.rs`, which rejects an
  out-of-range deadline with code 0x89).

## Inferences and unknowns

- Component: action-dispatch, the owner of the only caller. The crate that defines the shared
  Error is not established. The window is first-party code, not a dependency.
- The conversion is a `?` through `From<anyhow::Error>`. Negative control in offline.log:
  `from_unix_millis(ms).map_err(Error::E137)` compiles to 243 bytes. Its Ok path stores the
  12-byte value as 4 bytes at +0xc and 8 at +4; #115 stores 4 at +4 and 8 at +8 and shares the +8
  store and the tag store with the Err path (both listings are at the end of offline.log).
- Whether variant 137 has a name or other uses is unknown.

## Replay

```sh
packet=research/work-items/RE-001-node115-p06-millis-error
bash $packet/build.sh "$TMPDIR/pm"        # cargo +1.95.0 build --release --offline --locked
python3 -B $packet/tools/packet.py $packet --rebuild --objects "$TMPDIR/pm/objects"
python3 -B $packet/tools/packet.py $packet --check
python3 $packet/tools/xrefs.py
```

`--check` needs only the target and bodies.bin. The tools are copies of
RE-001-node115-p06-error-iter-drop/tools, plus xrefs.py. New code is MIT.
