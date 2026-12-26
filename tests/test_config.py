import pytest

from triage_agent.config import Config


@pytest.fixture(autouse=True)
def required(monkeypatch):
    monkeypatch.setenv("FINDINGS_TABLE", "findings")
    monkeypatch.setenv("REPORTS_BUCKET", "reports")


def test_defaults():
    config = Config.from_env()

    assert config.bedrock_enabled is True
    assert config.max_findings_per_run == 25


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("FINDINGS_TABLE", " "),
        ("BEDROCK_MODEL_ID", ""),
        ("BEDROCK_ENABLED", "maybe"),
        ("MAX_FINDINGS_PER_RUN", "0"),
        ("MAX_FINDINGS_PER_RUN", "101"),
        ("MAX_FINDINGS_PER_RUN", "many"),
        ("LOG_LEVEL", "LOUD"),
    ],
)
def test_rejects_invalid_settings(monkeypatch, name, value):
    monkeypatch.setenv(name, value)

    with pytest.raises(ValueError, match=name):
        Config.from_env()
