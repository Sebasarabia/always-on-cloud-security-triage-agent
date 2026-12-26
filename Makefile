.PHONY: setup lock format lint typecheck test demo audit seed terraform-init terraform-fmt terraform-validate terraform-test security markdown check deploy destroy clean

PYTHON ?= .venv/bin/python
RUFF ?= .venv/bin/ruff
TERRAFORM ?= terraform

setup:
	uv sync --locked

lock:
	uv lock

format:
	$(RUFF) format src tests scripts
	$(RUFF) check --fix src tests scripts
	$(TERRAFORM) -chdir=infra fmt -recursive

lint:
	$(RUFF) format --check src tests scripts
	$(RUFF) check src tests scripts

typecheck:
	$(PYTHON) -m mypy

test:
	$(PYTHON) -m pytest

demo:
	$(PYTHON) scripts/run_local.py

audit:
	mkdir -p build
	uv export --locked --all-groups --no-emit-project --quiet --output-file build/requirements.txt
	$(PYTHON) -m pip_audit --require-hashes --disable-pip -r build/requirements.txt

seed:
	@test -n "$(TABLE_NAME)" || (echo "TABLE_NAME is required" && exit 1)
	$(PYTHON) scripts/seed_findings.py --table "$(TABLE_NAME)" $(if $(AWS_REGION),--region "$(AWS_REGION)") $(if $(AWS_PROFILE),--profile "$(AWS_PROFILE)")

terraform-init:
	$(TERRAFORM) -chdir=infra init -backend=false

terraform-fmt:
	$(TERRAFORM) -chdir=infra fmt -check -recursive

terraform-validate: terraform-init
	$(TERRAFORM) -chdir=infra validate

terraform-test: terraform-init
	AWS_EC2_METADATA_DISABLED=true $(TERRAFORM) -chdir=infra test

security: audit
	tflint --chdir=infra --init --config="$(CURDIR)/.tflint.hcl"
	tflint --chdir=infra --recursive --config="$(CURDIR)/.tflint.hcl"
	trivy config --exit-code 1 --severity HIGH,CRITICAL infra

markdown:
	npx --yes markdownlint-cli2@0.18.1 '**/*.md' '!**/.venv/**' '!**/.terraform/**'

check: lint typecheck test demo terraform-fmt terraform-validate terraform-test security markdown

deploy:
	$(TERRAFORM) -chdir=infra init
	$(TERRAFORM) -chdir=infra apply

destroy:
	$(TERRAFORM) -chdir=infra destroy

clean:
	rm -rf build .coverage .pytest_cache .mypy_cache .ruff_cache
