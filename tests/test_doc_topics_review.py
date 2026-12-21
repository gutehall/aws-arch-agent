"""Regression tests for doc topic mappings corrected in a review of doc_topics.py."""
from aws_arch_agent.report.doc_topics import RULE_TOPICS, TOPICS


def test_nlb_and_http_api_rules_link_their_own_guides() -> None:
    assert "/elasticloadbalancing/latest/network/" in TOPICS[RULE_TOPICS["CF-NLB-001"]][1]
    assert "http-api" in TOPICS[RULE_TOPICS["CF-APIGW-V2-004"]][1]


def test_dms_upgrades_is_vulnerability_management() -> None:
    assert "SEC06-BP01" in TOPICS[RULE_TOPICS["CF-DMS-002"]][2]


def test_any_resource_policy_links_iam_not_lambda() -> None:
    assert TOPICS[RULE_TOPICS["CF-RP-001"]][1].startswith("/IAM/")
