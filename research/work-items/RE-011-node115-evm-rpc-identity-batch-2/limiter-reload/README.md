# RE-011 #3922 · When can a failed limiter configuration be retried?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `evm-rpc`. Main at `1af2615036670a187b327c55e97b8e88d1faa72f`.
PR 11149 snapshot `aa3f809232a9bc21b84802f8733004e7b913e34c`
(parent `3c116160eea0b2560bde5224d4a9bf564ead5d79`) was inspected with
`git show` only. Its standalone selector covers the same 674 bytes as
[main's permit pools](../README.md), with 96 differing relocation bytes
reported in each comparison. Its tracker substitutes a parity check.
Main injects the reload decision. Neither selector comparison establishes
when the limiter accepts a changed configuration.

## Observations

[Offline output](offline.log) records ELF VAs, unwind extents, RELATIVE
slots and selected instruction bytes. At 0x175d26a the selector calls
0x16e5ba0. False jumps over both replacements to 0x175d3de, still checking
the stored error and returning the selected timeout. Inside the helper:

* A false cadence result at 0x16e5bda skips metadata. Slot 0x64e0a10 resolves
  to the [whole-second timestamp reader](../../RE-001-node115-foundation-modified-time/README.md)
  at 0x15027d0. Metadata tag 1 drops the temporary error and returns false
  without touching the stored error.
* At 0x16e5c2a..0x16e5c56 the first unequal word decides, signed at +0x58,
  unsigned at +0x5c and +0x60. Only strictly greater reaches the call to
  0x1740070. The last comparison rejects equality even though the shared
  reader currently emits a zero fraction.
* For a nonzero load tag the diagnostic path replaces +0x50 at 0x16e5d1f
  and returns false. Neither the 32 configuration bytes nor the three
  stamp words are committed. Tag zero copies both 16-byte records to +0x18
  and +0x28, writes the stamp, clears +0x50 and returns true on the
  normal metadata-success path.

Thus a failed newer version remains eligible on the next permitted check,
even after a metadata failure. Once accepted, a later edit in that same
whole second is skipped. This interpretation assumes normal helper returns.

## Reproduce from the repository root

Run on Linux with Rust 1.95.0 and GNU binutils 2.42. The baseline excerpt
in [before.log](before.log) contains the two existing injected-tracker tests.
The new probe joins the current locked base and RPC crates through a test
adapter. Cargo build diagnostics go to stderr. All fixtures live under work/.

```bash
make fde-index
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-2/limiter-reload
cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --target-dir work/limiter --lib permit_pools -- --test-threads=1
bash "$p/replay.sh" > work/limiter-replay.log
cmp "$p/offline.log" work/limiter-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Three disassembly edits check the strict comparison, success edge and
error destination. Six selections cover absent metadata, failed decode
at 20.100 s, missing metadata again, retry at 20.100 s, then 20.999 and
19.999 s. The retry changes the calls pool while retaining the logs pool
and updating its timeout. The probe holds the original calls handle.

This is static evidence plus an offline composition test. The fixture
supplies timestamps, interval, decoder outcomes and a counting pool.
No captured execution, production wiring, ABI match, new byte comparison
or gate credit. Next trace 0x1740070 to establish which malformed inputs
produce the nonzero tag and which fields have defaults.
