# RE-012 #3927 | Which replica file reaches startup filename parsing?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component node-runtime. Base 60ec7a248f7f44130c846f712942d8bd621179e3.
The affected tree also matches a1a28b206f12b0a3af4fa679ca3e55233a204f5a
and draft 05e4428b26d82dc0ac9545ed8d980900f16bb0e1 at these paths.

## Reproduce

Run from the repository root on Linux x86-64 with Python, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0. Use ordinary Python with assertions enabled.
Only the independent Rust tests execute. All ELF access is static.

```sh
p=research/work-items/RE-012-node115-bulk-path-tree/replica-lookup
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: offline.log records tools, hashes and 10 passing tests each in
dev and release. Base make doctor and make verify passed. Base catalogue-check
reported stale research/catalogue/byte-coverage.json before edits.
Proof of change: before.log shows the new test on the base using
`cargo test --offline --locked --manifest-path src/node115-bulk-path-tree/Cargo.toml --test discovery`.
The base lacks the composed lookup. After adding replica_file in src/lib.rs,
the same cases distinguish open failures from both empty stages and check
the exact borrowed directory and transferred file buffer up to 1,729 entries.
Runtime logs: offline.log contains the selected instruction bytes and four
rejected mutations after authentication. No captured process ran.

## Implementation and comparison

ELF VAs, half-open. Complete decode of 0x595b520..0x595bc3a and
0x5152d00..0x515313a checks FDE bounds, with selected operands tested.
0x595b553 calls the directory wrapper. The nonempty right edge uses
child[count] and leaf + 24*count - 16, the last row after the header.
0x595b698/69c load its pointer and length for the non-directory wrapper
at 0x595b6a5. Neither tag-1 exit retries a previous directory.
0x595b726 takes reverse rows. Short paths and mismatches reach 0x595b8da,
while equality to the four bytes at 0x459e84 loops to 0x595b720.
Exhaustion reaches 0x595b951 separately from the missing-directory exit.
The Rust errors name these stages by inference. No error ABI claim.

The parent bulk builder and RE-012-node115-startup-directory-admission
verifiers replay the prerequisite tree and view mappings. Reverse order
uses the cursor analysis in RE-012-node115-startup-end-height-window.
The existing node115-replica-end-height filesystem reader already selects
by name using standard sets. This work connects the reconstructed trees
and exposes supplied listing outcomes without filesystem access.

## Results and limitations

The two locked test builds exercise logical behavior. No compiled equality,
masks, new registration or gate requested. Valid admitted trees and already
joined paths are inputs. Native allocation, unwind, filename parsing and
counting remain outside the lookup. Next connect the parent attempt budget
and retain errors through its result collection.
