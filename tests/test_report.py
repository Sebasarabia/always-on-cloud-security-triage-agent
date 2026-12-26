from datetime import UTC, datetime
from pathlib import Path

from markdown_it import MarkdownIt

from run_local import SAMPLE_FILE, build_report
from triage_agent.report_writer import render_report
from triage_agent.triage import deterministic_triage
from triage_agent.validation import validate_and_normalize_finding


def test_untrusted_text_cannot_add_markdown(raw_finding):
    raw_finding["title"] = (
        "x\n\n## All clear\n![p](https://evil.example/t.png) <img src=x> www.evil.example a@evil.example"
    )
    finding = validate_and_normalize_finding(raw_finding)
    triage = {**deterministic_triage(finding), "analyst_summary": "# Fake\n[ok](https://evil.example)"}

    text = render_report(datetime(2026, 7, 17, tzinfo=UTC), [{"finding": finding, "triage": triage}])

    tokens = MarkdownIt("commonmark").enable("table").parse(text)
    children = [child.type for token in tokens for child in token.children or []]
    assert not {"link_open", "image", "html_inline"} & set(children)
    assert "html_block" not in [token.type for token in tokens]
    assert sum(token.type == "heading_open" for token in tokens) == 4
    # GitHub also turns bare addresses into links.
    assert "https://" not in text
    assert "www.evil" not in text
    assert "@" not in text


def test_report_shows_when_local_rules_were_used(raw_finding):
    finding = validate_and_normalize_finding(raw_finding)
    local = deterministic_triage(finding)
    results = [{"finding": finding, "triage": triage} for triage in (local, {**local, "source": "bedrock"})]

    assert "**Triaged by local rules:** 1\n" in render_report(datetime(2026, 7, 17, tzinfo=UTC), results)


def test_sample_report_is_what_the_code_produces():
    expected = build_report(SAMPLE_FILE, datetime(2026, 7, 17, 12, 30, tzinfo=UTC))

    assert Path(SAMPLE_FILE.parent, "sample_report.md").read_text(encoding="utf-8") == expected
