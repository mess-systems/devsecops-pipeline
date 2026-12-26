.PHONY: install install-stage2 scan scan-stage2 test lint

TARGET ?= .
POLICY ?= policy/default-policy.yaml
STAGE2_POLICY ?= policy/stage2-ts-iac-policy.yaml
OUT_DIR ?= .devsecops-out
TOOLS_DIR ?= .devsecops-tools

install:
	./scripts/install-tools.sh "$(TOOLS_DIR)"

install-stage2: install
	./scripts/install-stage2-tools.sh "$(TOOLS_DIR)"

scan:
	./scripts/run-local.sh --target "$(TARGET)" --policy "$(POLICY)" --out-dir "$(OUT_DIR)" --tools-dir "$(TOOLS_DIR)"

scan-stage2:
	./scripts/run-stage2.sh --target "$(TARGET)" --policy "$(STAGE2_POLICY)" --out-dir "$(OUT_DIR)" --tools-dir "$(TOOLS_DIR)"

test:
	python3 -m unittest discover -s tests -v

lint:
	bash -n scripts/install-tools.sh scripts/install-stage2-tools.sh scripts/run-local.sh scripts/run-stage2.sh
	python3 -m py_compile scripts/betterleaks_to_sarif.py scripts/shellcheck_to_sarif.py scripts/sarif_gate.py
