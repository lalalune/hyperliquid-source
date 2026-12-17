set -eu
out=work/risk-book-diff
cargo +1.95.0 rustc --manifest-path src/node115-risk-book-lookups/Cargo.toml --offline --locked --release --bin risk_book --target-dir "$out" -q -- --emit=obj
obj=$(ls "$out"/release/deps/risk_book-*.o)
sym=$(nm "$obj" | grep side_of | cut -d" " -f3)
norm() { grep -E "^ +[0-9a-f]+:" | cut -f2- | sed -E "s/<.*//;s/ *#.*//;s/(j[a-z]+ +)[0-9a-f]+/\1X/;s/call +[0-9a-f]+/call X/;s/rip\+0x[0-9a-f]+/rip/"; }
objdump -d -M intel --no-show-raw-insn "$obj" --disassemble="$sym" | norm > "$out"/built.s
objdump -d -M intel --no-show-raw-insn --start-address=0x3c087b0 --stop-address=0x3c08902 artifacts/node/115/hl-node | norm > "$out"/target.s
echo "side_of: built $(wc -l < "$out"/built.s) instructions, target $(wc -l < "$out"/target.s); diff (< built, > target), jump targets and rip displacements masked:"
diff "$out"/built.s "$out"/target.s || true
