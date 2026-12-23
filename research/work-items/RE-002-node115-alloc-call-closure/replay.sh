set -u
P=research/work-items/RE-002-node115-alloc-call-closure
run() { echo "$ $*"; "$@" 2>&1; echo "exit $?"; }
run git rev-parse --short HEAD
run python3 -B $P/closure.py --refresh
run python3 -B $P/closure.py
run python3 -B $P/data.py --refresh
run python3 -B $P/data.py
run python3 -B $P/got.py --refresh
run python3 -B $P/got.py
run python3 -B $P/unwind.py --refresh
run python3 -B $P/unwind.py
run python3 -B $P/vtables.py --refresh
run python3 -B $P/vtables.py
run python3 -B $P/xcheck.py
run grep -E "^0x(2309b80|3d8e910|29f5860)" $P/callees.tsv
run grep ^0x6465188 $P/data-refs.tsv
echo "$ cut -f4 $P/unwind-open.tsv | sort | uniq -c"
cut -f4 $P/unwind-open.tsv | sort | uniq -c
