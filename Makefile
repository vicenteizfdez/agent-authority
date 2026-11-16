# El venv vive en el sistema de ficheros de WSL, no en el repo (que está en /mnt/c).
VENV ?= $(HOME)/.venvs/agent-authority
BIN := $(VENV)/bin

.PHONY: setup lint types test audit-deps

setup:
	python3 -m venv $(VENV)
	$(BIN)/pip install -q --upgrade pip
	$(BIN)/pip install -q -c constraints.txt -e ".[dev]"
	$(BIN)/pre-commit install

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

types:
	$(BIN)/mypy

test: lint types
	$(BIN)/pytest

audit-deps:
	$(BIN)/pip-audit
