# scripts/setup.sh installs the pinned test packages in .venv. Use it when it
# exists, also for the python3 that tests start by name. PYTHON is recursive,
# so it picks up a .venv created by an earlier goal in the same invocation
# (make setup test); the exported PATH is expanded once at parse time, so it
# must also be prepended when setup is among the goals and will create .venv.
PYTHON ?= $(if $(wildcard .venv/bin/python3),.venv/bin/python3,python3)
ifneq ($(or $(wildcard .venv/bin/python3),$(filter setup,$(MAKECMDGOALS))),)
export PATH := $(CURDIR)/.venv/bin:$(PATH)
endif
.PHONY: setup pull fetch verify test reproduce doctor index fde-index visor-index catalogue catalogue-check provenance rea-install rea-doctor rea-mcp rea-smoke rea-mcp-check rea-native-smoke question-ownership-refresh
setup:
	./scripts/setup.sh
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
