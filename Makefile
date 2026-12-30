.PHONY: install run lint fmt test
install: ; uv sync
run: ; uv run opensecurity.py
lint: ; uv run ruff check .
fmt: ; uv run ruff format .
test: ; uv run pytest
