# RE-001 #3929 · Alert configuration JSON number

Static Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Extract chain[1].source_hex from the
pinned RE-012-i3911-alert-save/member.json. The earlier packet documents
the rustc 1.95.0 ThinLTO build and the 1,618-byte scalar control.
Only the complete 1,241-byte entry at 0x4777cc0..0x4778199 is selected.

The registered caller loads bucket_limit_mult_threshold at 0x7e1c4f,
passes length 27 and copies the object pointer from RBX to RCX before
the call at 0x4783f86. The entry spills RCX at 0x4777cea. At 0x4777fde
it recovers this pointer and loads its first eight bytes into RDI.
After emitting the colon and space, it passes stack scratch space in
RSI to the registered decimal helper at 0x4779320.

On the nonempty fast path the returned length in RDX is saved in R14.
The copy at 0x4778046 takes its source from RAX and length from R14.
The same length advances the output cursor at 0x477804c. These checks
connect this particular key to the numeric write. They leave the
original Rust type and the rest of the configuration unresolved.

1,170/1,241 raw and 1,145/1,145 non-relocation bytes agree. Verify
all 24 field destinations including eleven reserve calls. Construct
the JSON escape table independently and check it and the hexadecimal
alphabet through both relative pointers. Flip a bit at every offset
and require either a stable mismatch or a changed destination.
No caller, helper, data or transitive credit. No target execution.

From the root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-alert-json-number
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_alert_json_number_115
    python3 tools/byte_window_overlaps.py

Initial registration used verify.py --emit and make catalogue.
