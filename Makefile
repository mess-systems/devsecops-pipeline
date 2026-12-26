.PHONY: install scan test lint

TARGET ?= .
POLICY ?= policy/default-policy.yaml
OUT_DIR ?= .devsecops-out
TOOLS_DIR ?= .devsecops-tools

install:
	./scripts/install-tools.sh "$(TOOLS_DIR)"

scan:
	./scripts/run-local.sh --target "$(TARGET)" --policy "$(POLICY)" --out-dir "$(OUT_DIR)" --tools-dir "$(TOOLS_DIR)"

test:
	python3 -m unittest discover -s tests -v

lint:
	bash -n scripts/install-tools.sh scripts/run-local.sh
	python3 -m py_compile scripts/betterleaks_to_sarif.py scripts/sarif_gate.py
