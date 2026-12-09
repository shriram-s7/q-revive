.PHONY: bench test run record web

bench:
	python -m bench.run_bench --runs 1000

test:
	pytest -v

run:
	uvicorn backend.api.app:app --host 0.0.0.0 --port 8000 --reload

record:
	python -m backend.export.recorder
	python -c "import shutil, pathlib; [shutil.copy2(p, pathlib.Path('frontend/public/runs')/p.name) for p in pathlib.Path('runs').glob('*')]"

web:
	cd frontend && npm run dev
