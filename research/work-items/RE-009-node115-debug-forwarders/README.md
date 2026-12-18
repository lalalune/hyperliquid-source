# Node #115: two Debug forwarders matched from Rust source

`src/main.rs` builds two formatting paths with rustc 1.95.0 under ThinLTO, 256 codegen units, overflow
checks, tikv-jemallocator 0.6.0 and the vendored chrono 0.4.38 of this repository. Five #115 functions
have the same length and equal every byte outside relocation fields. Every relocation is bound by `match.py`.

| function | #115 range | bytes | registered as |
|---|---|---|---|
| Debug of a reference to `Side`, derived Debug with variants `Bid` and `Ask` | 0x3d52570-0x3d5259d | 45 | assets |
| Debug of a reference three levels deep to chrono `NaiveDate` | 0x2c7cb90-0x2c7cb9f | 15 | foundation, dependency rust-core |
| same | 0x2f018c0-0x2f018cf | 15 | foundation, dependency rust-core |
| same | 0x44dbf10-0x44dbf1f | 15 | foundation, dependency rust-core |
| same | 0x5616480-0x561648f | 15 | foundation, dependency rust-core |

- `Side` writes the 3-byte string `Ask` when its tag byte is non-zero, else `Bid`, through the
  `write_str` of the formatter. The two string constants are compared with the target bytes they address.
  The component follows the registered serde visitor for enum Side at 0x3d527b0, owned by assets.
  The enum name is inferred from that visitor; the derive is shown by the bytes.
- The date forwarder is the Debug impl of core for references, instantiated three references deep.
  It loads three pointers and tail-calls the chrono `NaiveDate` Debug through the GOT slot of the
  registered window `node115-thinlto-1628bc0`. The four copies sit in four codegen units; each is a
  separate extent. The types that hold these references are not identified.

## Controls in controls.py

- Two references instead of three: the forwarder no longer matches, one load fewer.
- Variants `Buy` and `Sell`: no match, since `Sell` has 4 bytes. Formatting the dereferenced value: no match.

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py SCRATCH

`offline.log` is the recorded output of these commands.
