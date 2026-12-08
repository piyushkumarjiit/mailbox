PYTHON ?= python3
RUFF ?= ruff
PYTEST ?= pytest
SHELLCHECK ?= shellcheck

.PHONY: format lint test check

format:
	$(RUFF) format src tests

lint:
	$(RUFF) check src tests
	$(PYTHON) -m py_compile src/mailbox_intake/*.py
	@sh_files=""; \
	for f in scripts/*.sh tests/*.sh; do [ -e "$$f" ] && sh_files="$$sh_files $$f"; done; \
	if [ -n "$$sh_files" ]; then $(SHELLCHECK) $$sh_files; fi

test:
	$(PYTEST) -q
	bash tests/test_harden_netns.sh
	bash tests/test_check_shim.sh

check: lint test
