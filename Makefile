.PHONY: install lint test redteam eval-detectors gate run up down

install:
	pip install -e ".[dev,otel]"

lint:
	ruff check . && mypy lgr tests

test:
	pytest -q

redteam:  ## offline: demo app, unguarded vs guarded, scripted fake LLM
	lgr redteam --out reports

eval-detectors:
	lgr eval-detectors --out reports

gate:  ## what CI runs
	lgr redteam --gate --out reports && lgr eval-detectors --gate --out reports

run:
	uvicorn lgr.main:app --reload

up:
	docker compose up --build -d

down:
	docker compose down -v
