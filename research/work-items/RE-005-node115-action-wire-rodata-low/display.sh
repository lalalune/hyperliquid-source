# the action error Display 0x46ef710 with the sources of RE-010-i3912-error-display-match
E=$PWD/$W/RE-010-i3912-error-display-match; D=$PWD/$O; mkdir -p $D
cargo build --offline --locked --target x86_64-unknown-linux-gnu --target-dir $D/t --manifest-path src/action-wire/Cargo.toml
python3 -B -c "import sys; sys.path.insert(0, '$E'); import generate; open('$D/failure.rs', 'w').write(generate.source())"
cp src/action-wire/src/error_display/nested.rs $D/
L=$D/t/x86_64-unknown-linux-gnu/debug
rustc --edition=2021 -Copt-level=3 -Coverflow-checks=on -Clto=thin --crate-type=lib --emit=obj --crate-name=failure -L dependency=$L/deps -L dependency=$D/t/debug/deps --extern action_wire=$L/libaction_wire.rlib $D/failure.rs -o $D/failure.o
