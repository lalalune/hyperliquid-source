# RE-001 #3929 · Gossip priority configuration byte keys

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 60903ab09f. The bounded question is which configuration owns the empty
S3 entry at index 9119, and which field identifiers it returns. Allocation is
node-runtime. Only the schema-specific visitor is claimed.

## Evidence

In each of two startup FDEs the code loads a Rust Location for
`node/src/node.rs:303:96` and calls 0x2c7e4d0 (at 0x2aec55f and 0x2cb7b7f).
The output stack slot becomes the input to 0x2502f40 with the 27-byte label
`node_gossip_priority_config` at 0x605b1e or 0x60ef78 and a second Location
at line 302 column 52. Both Location pairs resolve through R_X86_64_RELATIVE
to 0x44aca3. The call at 0x2c7e65a leads to 0x26a3930 and the call at 0x26a3c0c
to 0x1bb2790. The latter reader calls the byte visitor at 0x1bb2e84 and
0x1bb2f94. Its duplicate-field paths also refer to the two exact names at
0x5ca06d and 0x5ca074. This chain supports the gossip configuration attribution.
The MessagePack inference also rests on calls to registered rmp-serde
`deserialize_u8` (0x26328c0) and `ext_len` (0x1c53790).

[0x1839920, 0x18399ff) is 223 bytes at file offset 0x1838920. The leaf compares
the length in RDX and bytes at RSI and writes a success tag of 9 and a field
byte at RDI+1. The bytes `enabled` select 0, `ip_to_override_index` selects 1
and the fallback selects 2. At 0x1bb2e89 the caller checks 9. At 0x1bb2f78
the other path moves ECX to EDX and checks the remaining buffer. This explains
the private visitor and u32 length domain in keys.rs. The comparison of the
second length uses EDX. No inference is made for unrestricted 64-bit lengths.

## Reproduce

On Linux x86-64 with Python 3.12, Capstone 5.0.7, pyelftools 0.33 and rustc
1.95.0, from the repository root run

```sh
p=research/work-items/RE-001-node115-gossip-priority-keys
mkdir -p work
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script checks node identity, FDE boundaries, the caller chain and literals,
then repeats these builds with temporary output paths under work/

```sh
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --crate-name=model --crate-type=rlib src/node115-staking-field-visitors/src/lib.rs -o work/libmodel.rlib
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --crate-type=lib --extern model=work/libmodel.rlib --emit=obj "$p/keys.rs" -o work/keys.o
```

Only the repository's nine-variant RmpErr layout model is reused. The model
does not establish the concrete error type. The prefix driver is outside the
comparison. No Cargo dependencies, linking or target execution. To regenerate,
use `python3 -B "$p/census.py" --write --register` and stage the packet before
`make catalogue`. Registration uses tools/register_census_delta.py and moves
the new row to the node-runtime shard.

## Results and limitations

Both builds produce 223/223 raw-equal bytes, recorded in bodies.bin. The 67
instructions contain only internal branches and returns, with no calls,
data references through RIP, vtables or text relocations. The CIE and FDE
agree outside the FDE's layout-dependent CIE backlink and initial PC. There is
no LSDA. census.json retains both FDE records, site bytes and hashes. A second
identical FDE at 0x4811c40 is outside this lane and excluded from credit.

An uppercase final X in the second key changes byte 211. A shifted or shortened
comparison and each of 223 single-bit corruptions fail. The value layouts,
configuration defaults, actual error variants and full reader behavior remain
open. No gate changes. Next trace where the reader consumes field index 1 and
recover the map's key and value types.
