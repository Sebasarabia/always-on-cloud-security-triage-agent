.PHONY: install test seed package fmt terraform-init terraform-validate deploy destroy

PYTHON ?= python3
TERRAFORM ?= terraform

install:
	$(PYTHON) -m pip install -r requirements-dev.txt

test:
	PYTHONPATH=src $(PYTHON) -m pytest -q

seed:
	@test -n "$(TABLE_NAME)" || (echo "TABLE_NAME is required" && exit 1)
	PYTHONPATH=src $(PYTHON) scripts/seed_findings.py --table "$(TABLE_NAME)" $(if $(AWS_REGION),--region "$(AWS_REGION)") $(if $(AWS_PROFILE),--profile "$(AWS_PROFILE)")

package:
	$(TERRAFORM) -chdir=infra init

fmt:
	$(TERRAFORM) -chdir=infra fmt

terraform-init:
	$(TERRAFORM) -chdir=infra init

terraform-validate:
	$(TERRAFORM) -chdir=infra validate

deploy:
	$(TERRAFORM) -chdir=infra init
	$(TERRAFORM) -chdir=infra apply

destroy:
	$(TERRAFORM) -chdir=infra destroy
