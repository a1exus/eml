.PHONY: install test lint run clean

VENV := .venv
PYTHON := $(VENV)/bin/python
PIP := $(VENV)/bin/pip

install:
	python3 -m venv $(VENV)
	$(PIP) install -e ".[dev]"

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check eml tests

run:
	$(PYTHON) -m eml.cli $(FILE)

clean:
	rm -rf $(VENV) .pytest_cache reports
	find . -name '__pycache__' -type d -exec rm -rf {} +
