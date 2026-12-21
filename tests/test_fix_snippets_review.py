"""Regression tests for fix snippets corrected in a review of fix_snippets.py."""
from datetime import date

import hcl2
import yaml

from aws_arch_agent.models import Finding
from aws_arch_agent.rules import eks_versions
from aws_arch_agent.rules.fix_snippets import attach_fixes


def _fix(check_id: str, evidence: str, language: str) -> str:
    finding = Finding(id=check_id, title="t", recommendation="Do it.", evidence=evidence)
    attach_fixes([finding], language)  # type: ignore[arg-type]
    assert finding.suggested_code
    return finding.suggested_code


class _Loader(yaml.SafeLoader):
    """Reads CloudFormation short-form tags (!Ref, !GetAtt) as None."""


_Loader.add_multi_constructor("!", lambda loader, suffix, node: None)


def _cfn(text: str) -> dict:
    return yaml.load(text, Loader=_Loader)  # noqa: S506 - a SafeLoader subclass


def test_eks_fix_names_a_version_still_in_standard_support() -> None:
    minor = eks_versions.oldest_supported()
    ok, _end = eks_versions.past_standard_support(minor)
    assert not ok
    assert f"Version: '1.{minor}'" in _fix("CF-EKS-004", "C (AWS::EKS::Cluster)", "cloudformation")
    assert f'version = "1.{minor}"' in _fix("CF-EKS-004", "aws_eks_cluster.c (aws_eks_cluster)", "terraform")


def test_oldest_supported_skips_ended_versions() -> None:
    assert eks_versions.oldest_supported(date(2026, 12, 21)) == 35
    assert eks_versions.oldest_supported(date(2026, 12, 2)) == 34


def test_transit_gateway_flow_log_uses_60_second_interval() -> None:
    cf = _cfn(_fix("CF-TGW-002", "Tgw (AWS::EC2::TransitGateway)", "cloudformation"))
    assert cf["TransitGatewayFlowLog"]["Properties"]["MaxAggregationInterval"] == 60
    tf = _fix("CF-TGW-002", "aws_ec2_transit_gateway.t (aws_ec2_transit_gateway)", "terraform")
    assert "max_aggregation_interval = 60" in tf


def test_open_ingress_fix_does_not_keep_the_internet_source() -> None:
    for evidence, language in (
        ("Sg (AWS::EC2::SecurityGroup)", "cloudformation"),
        ("Rule (AWS::EC2::SecurityGroupIngress)", "cloudformation"),
        ("aws_security_group.s (aws_security_group)", "terraform"),
        ("aws_security_group_rule.r (aws_security_group_rule)", "terraform"),
        ("aws_vpc_security_group_ingress_rule.r (aws_vpc_security_group_ingress_rule)", "terraform"),
    ):
        code = _fix("CF-SG-002", evidence, language)
        live = "\n".join(line.split("#")[0] for line in code.splitlines())
        assert "0.0.0.0/0" not in live, evidence


def test_aurora_cluster_fix_adds_a_reader() -> None:
    cf = _cfn(_fix("CF-RDS-003", "Db (AWS::RDS::DBCluster)", "cloudformation"))
    assert cf["DbReader"]["Type"] == "AWS::RDS::DBInstance"
    tf = hcl2.loads(_fix("CF-RDS-003", "aws_rds_cluster.db (aws_rds_cluster)", "terraform"))
    assert any("aws_rds_cluster_instance" in key for key in tf["resource"][0])
    assert "MultiAZ: true" in _fix("CF-RDS-003", "Db (AWS::RDS::DBInstance)", "cloudformation")


def test_map_tagged_types_get_map_tags() -> None:
    for rtype in ("AWS::MSK::Cluster", "AWS::ApiGatewayV2::Api", "AWS::EKS::Nodegroup"):
        cf = _cfn(_fix("CF-TAG-001", f"R ({rtype})", "cloudformation"))
        assert isinstance(cf["R"]["Properties"]["Tags"], dict), rtype
    cf = _cfn(_fix("CF-TAG-001", "B (AWS::S3::Bucket)", "cloudformation"))
    assert isinstance(cf["B"]["Properties"]["Tags"], list)


def test_emr_security_configuration_sets_both_encryption_blocks() -> None:
    for check_id, evidence in (("CF-EMR-002", "S (AWS::EMR::SecurityConfiguration)"),
                               ("CF-EMR-003", "S (AWS::EMR::SecurityConfiguration)")):
        enc = _cfn(_fix(check_id, evidence, "cloudformation"))["S"]["Properties"][
            "SecurityConfiguration"]["EncryptionConfiguration"]
        assert "AtRestEncryptionConfiguration" in enc and "InTransitEncryptionConfiguration" in enc
    for check_id, evidence in (
            ("CF-EMR-002", "aws_emr_security_configuration.s (aws_emr_security_configuration)"),
            ("CF-EMR-003", "aws_emr_security_configuration.s (aws_emr_security_configuration)")):
        tf = _fix(check_id, evidence, "terraform")
        assert "AtRestEncryptionConfiguration" in tf and "InTransitEncryptionConfiguration" in tf
