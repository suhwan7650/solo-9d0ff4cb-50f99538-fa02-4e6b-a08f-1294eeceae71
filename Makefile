.PHONY: up down logs test
up:
	docker compose up --build

down:
	docker compose down

logs:
	docker compose logs -f udp-probe

# Requires a venv with Flask + pytest (see README).
test:
	PYTHONPATH=. .venv/bin/python -m pytest -q tests
