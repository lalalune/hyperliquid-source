PYTHON ?= python3
.PHONY: setup pull fetch verify test reproduce doctor index fde-index visor-index catalogue catalogue-check provenance rea-install rea-doctor rea-mcp rea-smoke rea-mcp-check rea-native-smoke question-ownership-refresh
# CI pins these Python test dependencies (.github/workflows/verify.yml);
# tools/run_tests.py routes function/plain-class test files to pytest and
# other tests import capstone/numpy, so `make test` fails on a fresh
# clone unless setup installs them too.
setup:
	./scripts/setup.sh
	$(PYTHON) -m pip install --user --break-system-packages capstone==5.0.7 pyelftools==0.33 pytest==8.4.1 numpy==2.3.5
pull:
	git lfs install --local
	git submodule update --init --recursive
	git lfs pull
fetch:
	$(PYTHON) tools/artifacts.py fetch
verify:
	$(PYTHON) tools/artifacts.py verify
	$(PYTHON) tools/verify_imports.py
	$(PYTHON) tools/verify_packets.py
test:
	$(PYTHON) tools/run_tests.py
provenance:
	$(PYTHON) tools/build_provenance.py
reproduce:
	$(PYTHON) tools/reproduce.py
doctor:
	$(PYTHON) tools/doctor.py
index:
	$(PYTHON) tools/elf_index.py --release 115
fde-index:
	$(PYTHON) tools/fde_extents.py --release 115
visor-index:
	$(PYTHON) tools/elf_index.py --release visor
catalogue:
	$(PYTHON) tools/catalogue.py
catalogue-check:
	$(PYTHON) tools/catalogue.py --check
question-ownership-refresh:
	$(PYTHON) tools/question_registry.py --refresh-ownership
rea-install:
	$(PYTHON) tools/rea.py install
rea-doctor:
	$(PYTHON) tools/rea.py doctor --provider ghidra --target artifacts/node/115/hl-node --format json
rea-mcp:
	$(PYTHON) tools/rea.py mcp
rea-smoke:
	$(PYTHON) tools/rea_smoke.py
rea-mcp-check:
	$(PYTHON) tools/rea_mcp_check.py --require-ghidra
rea-native-smoke:
	$(PYTHON) tools/rea_mcp_check.py --require-ghidra --native-smoke

.PHONY: fde-gaps
fde-gaps:
	$(PYTHON) tools/fde_gap_classes.py --release 115
