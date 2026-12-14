# grc-coder: common tasks. Set GRC_DOCKER="sudo docker" if docker needs sudo.
PY ?= python3

.PHONY: setup data inventory validate self-test test lint

setup:
	$(PY) -m pip install -r requirements.txt

data:            ## pull the public sources into data/raw and write data/manifest.json
	$(PY) scripts/pull_sources.py

inventory:       ## turn data/raw into data/interim/*.jsonl and the control ID reference
	$(PY) scripts/build_inventory.py

validate:        ## run every harness on every sample
	$(PY) -m harness validate-all samples -v

self-test:       ## golden samples must pass and broken samples must fail at the right step
	$(PY) -m harness validate-all samples --self-test

test:
	$(PY) -m pytest -q

lint:
	ruff check harness scripts tests train
