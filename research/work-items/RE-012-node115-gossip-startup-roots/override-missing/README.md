# RE-012 #3927 — Override disappears after a successful timestamp read

Linux x86-64 node #115, node-runtime, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4b288d6a84bf9fab9bb8b744fe571c29372d7ad1` includes
`077168014ebc3d07c4930719f55f985aa859fa10` ([timestamp path](../override-mtime/README.md)).

## Observations

[Selected instructions and data](static.log) use hex linked ELF VAs.
Successful timestamp production takes 57d2618 to 57d2621 and calls
50dbcb0 at 57d263d. After path resolution, 50dbcdd uses the same
64e0950 slot as the [initial selector](../README.md) at 5645036.
Its target 1500d20 returns false on the first metadata failure and
tests the second mode with (mode & 0xf000) == 0x8000 on success.

False at 50dbce5 takes 50dbcf5 before extension dispatch. The path
formatter 4fcd700 loads pointer and length from +8 and +10. The template
at 446b15 contains the 14-byte prefix `missing file: ` and one argument.
50dbd62 jumps to 50dbe5f, storing the error at +8 and tag 2 at +0.
57d264c..57d265d forwards that pair. At 56450d0 tag 2 falls through
to save the error, format it at 564531d and store tag 41 at 56453db.
The parent verifier checks the corresponding Display template at 44bf5f.

## Evidence

- Change types: non-ui
- Proof of change: In `src/node-runtime/src/gossip_config.rs`, only startup after a valid stamp maps the failed decoder probe to `InvalidConfigFln` with the path in both filename and detail. The initial probe still allows chain fallback. The test separates the two stages deterministically by removing the stamped file and then replacing it with a directory.
- Test results: [Offline commands and output](offline.log) show the extracted continuation with its original direct read failed the new test (101) on e258d5417d. The refreshed base has identical node-runtime and parent packet files. The fix passed the regression and 18 integration tests on stable 1.97.1.
- Runtime logs: Only reconstructed Rust ran. The log starts each test run at Cargo's Running line, omitting build warnings. Static replay below passed on both revisions with identical output.

The inference covers ordinary short UTF-8 paths and stable absence or
directory status during the decoder probe. Rust uses one is_file check per
probe. Changes between the two native metadata calls inside a probe,
formatter length limits and helper or whole-ELF equivalence remain open.
Next trace the second metadata failure's logging branch at 1500dd1.
No replay tooling, reload behavior or gates changed.

## Static replay

Run in Bash at repository root with the #115 indexes. FDE hashes label
unwind ranges. The excerpts omit symbol annotations and mask no bytes.

```bash
set -eo pipefail
bin=artifacts/node/115/hl-node
sha256sum "$bin"
objdump --version | head -1
python3 -V
python3 -B - <<'PY'
import runpy
v = runpy.run_path("research/work-items/RE-012-node115-gossip-startup-roots/verify.py")
im = v["load_image"]()
print("selector", v["target"](im)["cases"])
for start in (0x5644fd0, 0x57d25e0, 0x50dbcb0, 0x1500d20, 0x4fcd700, 0x582a220):
    _, end = im.exact_fde(start)
    print(hex(start), hex(end), v["digest"](v["read"](im, start, end-start)))
rel = im.relative()
for slot in (0x64e0948, 0x64e0950, 0x64e0930, 0x64df720, 0x64df6e8):
    print("RELATIVE", hex(slot), hex(rel[slot]))
for va, data in [(0x446b15, b"\x0emissing file: \xc0\0"), (0x43b857, b"\xc0\0"),
                 (0x44bf5f, b"\x15Invalid config file (\xc0\x03): \xc0\0")]:
    found = v["read"](im, va, len(data))
    print(hex(va), found)
    assert found == data
PY
for range in 57d260d:57d265d 50dbcc4:50dbce7 50dbcf5:50dbd67 4fcd700:4fcd714 50dbe5f:50dbe6a 1500d3d:1500d4a 1500d63:1500d65 1500d80:1500d9a 1500db2:1500dbf 1500dda:1500ded 56450c3:56450ea 564531d:5645324 56453db:56453df; do
    objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$bin" | sed -n '/^ [[:xdigit:]]\+:/ {s/ *<.*//;p;}'
done
```
