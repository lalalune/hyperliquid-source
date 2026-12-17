# Node #115 clearinghouse position readers

Independently authored Rust for three `Clearinghouse` position readers of
Linux x86-64 `hl-node` #115
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

| Function | Node #115 FDE | Meaning |
|---|---|---|
| `user_szi` | `0x44895f0..0x44896ed`, `0x446bcd0..0x446bdcd` | signed position size, 0 if absent |
| `user_position_f30` | `0x448a370..0x448a475` | `Some(position field +0x30)` if a record exists |

`szi` is in the asset's integer size units, positive long. The unit of the
`+0x30` field is not established. `user_state_lookup` is a placeholder for
node #115 `0x4716be0`. Names are inferred; offsets are observed.

Comparison, build recipe and limits:
[`research/work-items/RE-007-node115-risk-position-readers`](../../research/work-items/RE-007-node115-risk-position-readers/README.md).
