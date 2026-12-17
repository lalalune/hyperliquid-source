set -eu
b=artifacts/node/115/hl-node
sha256sum "$b"
rustc -V; cargo -V; python3 -V; objdump --version | head -1
readelf -Wr "$b" | grep -E '64eaae0 |64e6d20 |64e5078 |64e7bc0 '
readelf -wf "$b" | grep -E 'pc=000000000(44ab4a0|44abfb0|3beb980|446bdd0)'
for window in 44ab4ce:44ab4fa 44aba20:44aba61 44abfb0:44abfe5 44ac1d5:44ac1da 44ac404:44ac42a 44ac4de:44ac55f; do
    objdump --insn-width=16 -Mintel -d --start-address=0x${window%:*} --stop-address=0x${window#*:} "$b" | grep '^ '
done
