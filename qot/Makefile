.PHONY: help install test run clean lint format

help:
	@echo "QOT Network Security Monitor - Makefile"
	@echo ""
	@echo "Available targets:"
	@echo "  install    - Install QOT in development mode"
	@echo "  test       - Run test suite"
	@echo "  run        - Run QOT with default config"
	@echo "  offline    - Run QOT in offline mode with example PCAP"
	@echo "  clean      - Remove build artifacts and logs"
	@echo "  lint       - Run ruff linter"
	@echo "  format     - Format code with black"

install:
	pip install -e ".[dev]"

test:
	pytest -v

run:
	qot run --config ./configs/qot.yaml

offline:
	qot offline --pcap ./pcaps/mini.pcap --config ./configs/qot.yaml

clean:
	rm -rf logs/ __pycache__ .pytest_cache .ruff_cache
	find . -type d -name "*.egg-info" -exec rm -rf {} +
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

lint:
	ruff check src/ tests/

format:
	black src/ tests/
