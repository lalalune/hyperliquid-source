D=$1/x86_64-unknown-linux-gnu/release/deps
for f in $D/hl_re006_ob_bin-*.rcgu.o; do S=$(nm "$f" | grep "$2" | grep " T " | awk '{print $3}' | head -1); [ -n "$S" ] && O=$f && break; done
n(){ grep -P '^ +[0-9a-f]+:' | cut -f2- | sed -E 's/ +<.*//; s/ +#.*//; s/(call|j[a-z]+) +[0-9a-f]+$/\1 X/; s/rip\+0x[0-9a-f]+/rip+R/'; }
objdump -d --no-show-raw-insn -M intel --disassemble="$S" "$O" | n > "$1/mine.s"
objdump -d --no-show-raw-insn -M intel --start-address=$3 --stop-address=$4 artifacts/node/115/hl-node | n > "$1/tgt.s"
diff "$1/tgt.s" "$1/mine.s"
echo "instructions: target $(wc -l < "$1/tgt.s"), rebuild $(wc -l < "$1/mine.s")"
true
