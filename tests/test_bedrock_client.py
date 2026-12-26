import json
from unittest import mock

from triage_agent.bedrock_client import BedrockTriageClient

REPLY = {
    "priority": "P2",
    "likely_issue": "Exposure",
    "recommended_action": "Restrict access",
    "escalation_needed": True,
    "analyst_summary": "Review now",
}


def triage(text, finding):
    runtime = mock.Mock()
    runtime.converse.return_value = {"output": {"message": {"content": [{"text": text}]}}}
    return BedrockTriageClient(runtime, "model").triage(finding), runtime


def test_accepts_plain_and_fenced_json(raw_finding):
    plain = json.dumps(REPLY)
    for text in (plain, f"```json\n{plain}\n```", f"```\n{plain}\n```"):
        assert triage(text, raw_finding)[0] == {**REPLY, "source": "bedrock"}


def test_prompt_labels_finding_as_data(raw_finding):
    _, runtime = triage(json.dumps(REPLY), raw_finding)

    request = runtime.converse.call_args.kwargs
    assert "untrusted data" in request["system"][0]["text"]
    label, payload = request["messages"][0]["content"][0]["text"].split("\n", 1)
    assert label == "FINDING_JSON"
    assert json.loads(payload) == raw_finding
