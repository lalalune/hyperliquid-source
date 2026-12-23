#!/bin/sh
set -e
P=research/work-items/RE-002-node115-sysroot-published-residual
rustc +1.95.0 --version
echo '+ python3 -B '$P'/scan.py --scan'
python3 -B $P/scan.py --scan
echo exit $?
echo '+ python3 -B '$P'/firstparty.py'
python3 -B $P/firstparty.py
echo exit $?
echo '+ python3 tools/run_tests.py --only tests/test_node115_sysroot_published_residual.py'
python3 tools/run_tests.py --only tests/test_node115_sysroot_published_residual.py 2>&1 | tail -3
