PYTHON ?= python3
PREFIX ?= $(HOME)/.local

.PHONY: test check install

test:
	$(PYTHON) -m unittest discover -s tests -q

check:
	$(PYTHON) -m compileall -q vt-check.py vtclient.py report.py tests

install:
	mkdir -p "$(PREFIX)/bin"
	printf '#!/bin/sh\nexec "%s" "%s/vt-check.py" "$$@"\n' "$(PYTHON)" "$(CURDIR)" > "$(PREFIX)/bin/vt"
	chmod +x "$(PREFIX)/bin/vt"
	@echo "installed $(PREFIX)/bin/vt"
