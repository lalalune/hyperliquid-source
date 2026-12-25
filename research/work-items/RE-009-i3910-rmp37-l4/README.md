# RE-009 #3910 • Positional L4 snapshot requests

The Linux x86-64 node #115 input is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a static comparison of the file snapshot request decoder and a
focused Rust test. The captured program was never executed.

## Finding

For a JSON `fileSnapshot` Info request, the nested `request` can contain
`["l4Snapshots",true,false]`. The two flags are includeUsers and
includeTriggerOrders. Both coin and includeL4Details are omitted. The node
defaults them to None and false. The previous Rust reader returned
`Rejection::Data` for this input. The missing `#[serde(default)]` on coin
was observable in the sequence form because an absent position and a
missing map key use different Serde paths.

| Nested input | Before | Corrected reader |
| --- | --- | --- |
| Named map with type and both required booleans | Accept | Same |
| Map with coin omitted and details present | Accept | Same |
| Map with details omitted and coin present or null | Accept | Same |
| Sequence with tag and both booleans | Data | Accept, coin None and details false |
| Sequence also containing a string or null coin | Accept | Same, details false when absent |
| Sequence also containing the details flag | Accept | Same |
| Missing type or either required flag, duplicate required name, unknown variant | Data | Same |
| A boolean in the coin position, a number for coin, null for details, excess input positions | Data | Same |

A sequence needs a null placeholder to specify details without a coin.
The four tests in [tests.rs](tests.rs) include five named forms, five valid
positional forms, sixteen refusals and three direct length diagnostics.
They use the public `read` entry with JSON media type, outer type
`fileSnapshot`, outPath and includeHeightInOutput. No file operation occurs.
The Rust enum name FileSnapshotRequest also restores the two short-sequence
messages. A public re-export preserves existing FileSnapshot uses. The HTTP
layer erases the detailed diagnostic and keeps the 422 response on rejected
data. See the [request evidence](../RE-012-i3929-info-request-body/).
This packet does not address snapshot writing, storage layout or unrelated
Info requests.

## Target observations

[check.py](check.py) authenticates the image, checks the enclosing FDEs and
compares the full 4,576-byte L4 decoder with the independently linked
[archive decoder](../RE-009-i3910-archive-decoders/). It checks both calls from
`0x1fb58f0` and the enclosing `0x273ebc0` call. The earlier
[RE-008 compiler input](../RE-008-alt-state-type-decoders/harness/misc/l/src/lib.rs)
places both defaults on the same four-field variant.

* In `0x1fba100`, the sequence path forms an end pointer using count × 32.
  Count 0 and count 1 call `0x2cf1300` with the same 63-byte expected text
  at `0x5e6045`, reached through descriptor `0x642b4a8`. It says
  `struct variant FileSnapshotRequest::L4Snapshots with 4 elements`.
* At `0x1fbacde`, count 2 branches directly to the end check at
  `0x1fbacf9`. The coin slot already holds the absent-value tag. End of
  sequence branches to `0x1fbaf65`, clears the detail byte and stores all
  fields. A present coin calls `0x2009c20`, also used by the map path.
  An omitted fourth item joins the same false-default block. Remaining
  elements trigger the third length call, with the sequence formatter at
  `0x5c4ef80`.
* The map's two missing-field diagnostics reference includeUsers and
  includeTriggerOrders. The duplicate-field path also names coin and
  includeL4Details. [target.json](target.json) retains the exact instructions,
  pointers and strings. The test results for malformed inputs are observations
  of the reconstructed code, with no claim of runtime execution of #115.

## Reproduction and controls

An existing Linux Boat container compiled the complete info_request.rs in
isolation with Rust 1.95.0 and the matching locked hl-node dependency rlibs,
one CPU at nice 17. [rust.log](rust.log) includes rlib hashes and all four
runs. The old implementation passed 2/4, name-only and default-only each
passed 3/4, and both changes together passed 4/4. The first exploratory
[name-only test](name-only.log) exposed the missing positional default.
The probe included the full source module without building the HTTP server.
The full hl-node suite is outside this check.

From the repository root, use Python 3.12 and Capstone 5.0.7. The last
command verifies the four Rust source digests from the before or after
snapshot. To repeat the Linux compile, append `--libs` followed by paths
to the serde, serde_json, info_api and node115_nonce_key_decode rlibs from
the locked hl-node build, in that order. Use a fresh private scratch path.

```sh
p=research/work-items/RE-009-i3910-rmp37-l4
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
python3 -B "$p/matrix.py" src/hl-node/src/info_request.rs work/rmp37-l4
```
