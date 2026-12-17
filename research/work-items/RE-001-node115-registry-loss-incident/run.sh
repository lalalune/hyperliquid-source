set -u
cd "$(git rev-parse --show-toplevel)"
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git log -1 --format="%H %P %ci %s" 2b3694743
run git merge-base 2b3694743^1 2b3694743^2
run python3 tools/registry_loss.py --merge 2b3694743
run python3 tools/registry_loss.py --merge 2b3694743 --files
run python3 tools/registry_loss.py --merge 78f39166a --files
run python3 tools/registry_loss.py 2b3694743^1 HEAD
run git log -1 --format="%H %s" a3044740d7
run git log -1 --format="%H %s" dfd24846cd
run python3 research/work-items/RE-001-node115-registry-loss-incident/check_missing.py 2b3694743^1 9375c263ec^1
run python3 research/work-items/RE-001-node115-registry-loss-incident/check_missing.py 2b3694743^1 9375c263ec
run git log -1 --format="%H %s" 9375c263ec
