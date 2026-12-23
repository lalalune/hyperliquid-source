# RE-001 · #3929 · Replay the EVM history and first-party controls

The Linux verification run on 78211ee59adc2e0d108b9d2dab762925f87d5824
stopped at a stale digest for the guarded-word probe. The first-party
census rejected two newly registered partial comparisons. EVM history
checks failed before reaching their instruction and corruption assertions.
See offline.log for the pre-change failures and the replay.

## Evidence

The EVM history fixture kept a mutable bytearray on the decoded image.
Use the validated immutable input for the original image and give each
corruption check its own immutable snapshot. Restore the previous image
after each check. The decoder still requires exact bytes.

The census now checks the two negative comparisons against their exact
sizes, counts and offset-list SHA-256 digests. The 343-byte foundation
body at 0x154a8a0 retains fourteen differing bytes in the stores of its
wait request. The 571-byte assets body at 0x366c160 retains two differences
at offsets 103 and 107, where the unsigned comparison and branch encode
equivalent bounds. Both remain unqualified. Any new unlisted failure
still fails the census.

The replay also binds 27 tool and test hashes in 17 manifests to their
current revisions. Each corresponding test file ran on Linux. Captured
bodies, comparison records, relocation masks and completion gates are
unchanged.

## Replay

Run from the repository root on Linux x86-64 with the #115 artifact
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

```bash
p=research/work-items/RE-001-node115-census-replay
python3 -B research/work-items/RE-015-node115-base-s3-mv/verify.py --check
python3 -B research/work-items/RE-001-i3925-p01-perp-px-check/packet.py --verify
python3 tools/run_tests.py --only $(cat "$p/cases.txt")
make verify
make catalogue
make catalogue-check
```

The run used ten isolated test shards covering 26 files, 330 unittest
cases and 12 pytest cases. No tests were skipped. Manifest counts in
the log precede addition of this replay packet. Only offline probes
and comparisons were run. No node or visor process was started.
