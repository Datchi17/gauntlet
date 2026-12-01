# Gauntlet — one entry point for the loop.
# Many targets are thin wrappers that fill in as M0..M4 land; `make score` and
# `make test` already work today on the bundled examples.

PYTHON ?= python3

.DEFAULT_GOAL := help

.PHONY: help up down revert status vms arsenal srcscan engage run score test clean

help:  ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

up:  ## bring up the SIEM + targets (M0: fill in lab/)
	@echo "TODO (M0): start Wazuh/Zeek, import boxes, revert to clean snapshots"
	@echo "  see lab/README.md and lab/targets/import-vulnhub.sh"

down:  ## power off the lab
	@echo "TODO (M0): power off SIEM + targets"

revert:  ## reset all targets to their clean snapshot
	bash lab/targets/revert.sh --all

arsenal:  ## show local resources Gauntlet uses (SecLists, PayloadsAllTheThings, webshells)
	$(PYTHON) engage/resources.py

srcscan:  ## white-box: triage extracted scenario-file source for vuln sinks (DIR=~/ctf/box)
	$(PYTHON) engage/srcscan.py $(DIR)

engage:  ## mission pipeline: SCAN=scan.xml or RUN=target [TARGET=n] [FULL=1] [SCRIPTS=1] [WEB=1] [PROVIDER=ollama]
	$(PYTHON) engage/run.py $(if $(SCAN),$(SCAN),) $(if $(RUN),--run $(RUN),) \
	  $(if $(FULL),--full,) $(if $(SCRIPTS),--scripts,) \
	  $(if $(TARGET),--target "$(TARGET)",) $(if $(WEB),--web,) \
	  $(if $(PROVIDER),--provider $(PROVIDER),)

status:  ## honest detection coverage table (live vs fixture), generated from attack-map.yaml
	$(PYTHON) detections/coverage_report.py

vms:  ## show lab VM + SIEM state
	@VBoxManage list runningvms 2>/dev/null || echo "VirtualBox not found"

SCENARIO ?= attack/scenarios/ssh-bruteforce-localhost.yaml

run:  ## run an attack scenario, writing ground truth (SCENARIO=attack/scenarios/<file>)
	$(PYTHON) attack/run_scenario.py $(SCENARIO)

loop:  ## full loop: attack -> pull real alerts -> score (SCENARIO=...)
	bash attack/run_loop.sh $(SCENARIO)

score:  ## score the latest run (defaults to the bundled example)
	$(PYTHON) score/scorer.py $(if $(RUN),--actions runs/$(RUN)/actions.jsonl --alerts runs/$(RUN)/alerts.jsonl,)

test:  ## run detection fixtures + unit tests (CI runs this)
	$(PYTHON) -m pytest -q

clean:  ## remove run output
	rm -rf runs/ out/
