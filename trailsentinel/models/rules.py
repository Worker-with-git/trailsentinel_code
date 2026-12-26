from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Mapping

import numpy as np

from ..features import encode, vocab
from .base import Scored, empty, window_bounds

__all__ = ["RULES", "SCORES", "MIN_EVENTS", "DECISION", "Source", "SOURCES", "Entry", "SENSITIVE",
           "sensitive_sha256", "event_flags", "scores_from_counts", "score"]

RULES = ("r1", "r2", "r3")
SCORES = RULES + ("any",)
MIN_EVENTS = {"r1": 1, "r2": 3, "r3": 1}
DECISION = {**MIN_EVENTS, "any": 1}

_NAMES = [name for name, _ in encode.CATEGORICAL]
_ERR, _VIA = _NAMES.index("error"), _NAMES.index("via")
DENIED = encode.ERROR.index("denied") + 1
VIA_NONE = encode.VIA.index("none") + 1

@dataclass(frozen=True)
class Source:
    title: str
    url: str

_SH = "https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html"
_ST = "https://stratus-red-team.cloud/attack-techniques/AWS/"
_MITRE = "https://attack.mitre.org/techniques/"

def _sh(n: int, what: str, cis: str) -> Source:
    return Source(f"AWS Security Hub CloudWatch.{n} (CIS AWS Foundations Benchmark 1.2.0/{cis[0]}, 1.4.0/{cis[1]}): "
                  f"{what}", _SH)

def _st(technique: str, title: str) -> Source:
    return Source(f"Stratus Red Team {technique}: {title}", f"{_ST}{technique}/")

SOURCES: dict[str, Source] = {
    "SH-CloudWatch.4": _sh(4, "IAM policy changes", ("3.4", "4.4")),
    "SH-CloudWatch.5": _sh(5, "CloudTrail configuration changes", ("3.5", "4.5")),
    "SH-CloudWatch.7": _sh(7, "disabling or scheduled deletion of customer managed keys", ("3.7", "4.7")),
    "SH-CloudWatch.8": _sh(8, "S3 bucket policy changes", ("3.8", "4.8")),
    "SH-CloudWatch.10": _sh(10, "security group changes", ("3.10", "4.10")),
    "SH-CloudWatch.11": _sh(11, "changes to Network Access Control Lists (NACL)", ("3.11", "4.11")),
    "SH-CloudWatch.12": _sh(12, "changes to network gateways", ("3.12", "4.12")),
    "SH-CloudWatch.13": _sh(13, "route table changes", ("3.13", "4.13")),
    "SH-CloudWatch.14": _sh(14, "VPC changes", ("3.14", "4.14")),
    "ST-iam-backdoor-role": _st("aws.persistence.iam-backdoor-role", "Backdoor an IAM Role"),
    "ST-iam-backdoor-user": _st("aws.persistence.iam-backdoor-user", "Create an Access Key on an IAM User"),
    "ST-iam-create-admin-user": _st("aws.persistence.iam-create-admin-user", "Create an administrative IAM User"),
    "ST-iam-create-backdoor-role": _st("aws.persistence.iam-create-backdoor-role", "Create a backdoored IAM Role"),
    "ST-iam-create-user-login-profile": _st("aws.persistence.iam-create-user-login-profile",
                                            "Create a Login Profile on an IAM User"),
    "ST-iam-update-user-login-profile": _st("aws.privilege-escalation.iam-update-user-login-profile",
                                            "Change IAM user password"),
    "ST-sts-federation-token": _st("aws.persistence.sts-federation-token",
                                   "Generate temporary AWS credentials using GetFederationToken"),
    "ST-cloudtrail-delete": _st("aws.defense-evasion.cloudtrail-delete", "Delete CloudTrail Trail"),
    "ST-cloudtrail-event-selectors": _st("aws.defense-evasion.cloudtrail-event-selectors",
                                         "Disable CloudTrail Logging Through Event Selectors"),
    "ST-cloudtrail-lifecycle-rule": _st("aws.defense-evasion.cloudtrail-lifecycle-rule",
                                        "CloudTrail Logs Impairment Through S3 Lifecycle Rule"),
    "ST-cloudtrail-stop": _st("aws.defense-evasion.cloudtrail-stop", "Stop CloudTrail Trail"),
    "ST-s3-backdoor-bucket-policy": _st("aws.exfiltration.s3-backdoor-bucket-policy",
                                        "Backdoor an S3 Bucket via its Bucket Policy"),
    "ST-vpc-remove-flow-logs": _st("aws.defense-evasion.vpc-remove-flow-logs", "Remove VPC Flow Logs"),
    "ST-ec2-create-suspicious-keypair": _st("aws.persistence.ec2-create-suspicious-keypair",
                                            "Create an EC2 Key Pair with a Suspicious Name"),
    "ST-ec2-launch-unusual-instances": _st("aws.execution.ec2-launch-unusual-instances", "Launch Unusual EC2 instances"),
    "ST-ec2-user-data": _st("aws.execution.ec2-user-data", "Execute Commands on EC2 Instance via User Data"),
    "ST-ec2-get-password-data": _st("aws.credential-access.ec2-get-password-data", "Retrieve EC2 Password Data"),
    "ST-ec2-security-group-open-port-22-ingress": _st("aws.exfiltration.ec2-security-group-open-port-22-ingress",
                                                      "Open Ingress Port 22 on a Security Group"),
    "ST-ec2-share-ami": _st("aws.exfiltration.ec2-share-ami", "Exfiltrate an AMI by Sharing It"),
    "ST-ec2-share-ebs-snapshot": _st("aws.exfiltration.ec2-share-ebs-snapshot", "Exfiltrate EBS Snapshot by Sharing It"),
    "ST-ec2-instance-connect": _st("aws.lateral-movement.ec2-instance-connect",
                                   "Usage of EC2 Instance Connect on multiple instances"),
    "ST-ec2-serial-console-send-ssh-public-key": _st("aws.lateral-movement.ec2-serial-console-send-ssh-public-key",
                                                     "Usage of EC2 Serial Console to push SSH public key"),
    "ST-secretsmanager-retrieve-secrets": _st("aws.credential-access.secretsmanager-retrieve-secrets",
                                              "Retrieve a High Number of Secrets Manager secrets"),
    "ST-secretsmanager-batch-retrieve-secrets": _st("aws.credential-access.secretsmanager-batch-retrieve-secrets",
                                                    "Retrieve a High Number of Secrets Manager secrets (Batch)"),
    "ST-ssm-retrieve-securestring-parameters": _st("aws.credential-access.ssm-retrieve-securestring-parameters",
                                                   "Retrieve And Decrypt SSM Parameters"),
    "MITRE-T1098.001": Source("MITRE ATT&CK T1098.001 Account Manipulation: Additional Cloud Credentials",
                              f"{_MITRE}T1098/001/"),
    "MITRE-T1098.003": Source("MITRE ATT&CK T1098.003 Account Manipulation: Additional Cloud Roles",
                              f"{_MITRE}T1098/003/"),
    "MITRE-T1136.003": Source("MITRE ATT&CK T1136.003 Create Account: Cloud Account", f"{_MITRE}T1136/003/"),
    "MITRE-T1555.006": Source("MITRE ATT&CK T1555.006 Credentials from Password Stores: Cloud Secrets Management "
                              "Stores (команда get-secret-value)", f"{_MITRE}T1555/006/"),
    "MITRE-T1485": Source("MITRE ATT&CK T1485 Data Destruction", f"{_MITRE}T1485/"),
}

_IAM, _STS, _CT = "iam.amazonaws.com", "sts.amazonaws.com", "cloudtrail.amazonaws.com"
_S3, _KMS, _EC2 = "s3.amazonaws.com", "kms.amazonaws.com", "ec2.amazonaws.com"
_EIC, _SM, _SSM = "ec2-instance-connect.amazonaws.com", "secretsmanager.amazonaws.com", "ssm.amazonaws.com"

_GROUPS: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("iam", _IAM, ("DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy", "PutGroupPolicy", "PutRolePolicy",
                   "PutUserPolicy", "CreatePolicy", "DeletePolicy", "CreatePolicyVersion", "DeletePolicyVersion",
                   "AttachRolePolicy", "DetachRolePolicy", "AttachUserPolicy", "DetachUserPolicy",
                   "AttachGroupPolicy", "DetachGroupPolicy"), ("SH-CloudWatch.4",)),
    ("iam", _IAM, ("UpdateAssumeRolePolicy",), ("ST-iam-backdoor-role",)),
    ("iam", _IAM, ("CreateAccessKey",), ("ST-iam-backdoor-user", "ST-iam-create-admin-user", "MITRE-T1098.001")),
    ("iam", _IAM, ("CreateUser",), ("ST-iam-create-admin-user", "MITRE-T1136.003")),
    ("iam", _IAM, ("AttachUserPolicy",), ("ST-iam-create-admin-user", "MITRE-T1098.003")),
    ("iam", _IAM, ("CreateRole", "AttachRolePolicy"), ("ST-iam-create-backdoor-role",)),
    ("iam", _IAM, ("CreateLoginProfile",), ("ST-iam-create-user-login-profile", "MITRE-T1098.001")),
    ("iam", _IAM, ("UpdateLoginProfile",), ("ST-iam-create-user-login-profile", "ST-iam-update-user-login-profile")),
    ("iam", _IAM, ("CreatePolicyVersion",), ("MITRE-T1098.003",)),
    ("iam", _STS, ("GetFederationToken",), ("ST-sts-federation-token", "MITRE-T1098.001")),
    ("cloudtrail", _CT, ("CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging"),
     ("SH-CloudWatch.5",)),
    ("cloudtrail", _CT, ("DeleteTrail",), ("ST-cloudtrail-delete",)),
    ("cloudtrail", _CT, ("StopLogging",), ("ST-cloudtrail-stop",)),
    ("cloudtrail", _CT, ("PutEventSelectors",), ("ST-cloudtrail-event-selectors",)),
    ("s3", _S3, ("PutBucketAcl", "PutBucketPolicy", "PutBucketCors", "PutBucketLifecycle", "PutBucketReplication",
                 "DeleteBucketPolicy", "DeleteBucketCors", "DeleteBucketLifecycle", "DeleteBucketReplication"),
     ("SH-CloudWatch.8",)),
    ("s3", _S3, ("PutBucketPolicy",), ("ST-s3-backdoor-bucket-policy",)),
    ("s3", _S3, ("PutBucketLifecycle",), ("ST-cloudtrail-lifecycle-rule", "MITRE-T1485")),
    ("kms", _KMS, ("DisableKey", "ScheduleKeyDeletion"), ("SH-CloudWatch.7",)),
    ("ec2", _EC2, ("AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress",
                   "RevokeSecurityGroupEgress", "CreateSecurityGroup", "DeleteSecurityGroup"), ("SH-CloudWatch.10",)),
    ("ec2", _EC2, ("AuthorizeSecurityGroupIngress",), ("ST-ec2-security-group-open-port-22-ingress",)),
    ("ec2", _EC2, ("CreateNetworkAcl", "CreateNetworkAclEntry", "DeleteNetworkAcl", "DeleteNetworkAclEntry",
                   "ReplaceNetworkAclEntry", "ReplaceNetworkAclAssociation"), ("SH-CloudWatch.11",)),
    ("ec2", _EC2, ("CreateCustomerGateway", "DeleteCustomerGateway", "AttachInternetGateway", "CreateInternetGateway",
                   "DeleteInternetGateway", "DetachInternetGateway"), ("SH-CloudWatch.12",)),
    ("ec2", _EC2, ("CreateRoute", "CreateRouteTable", "ReplaceRoute", "ReplaceRouteTableAssociation",
                   "DeleteRouteTable", "DeleteRoute", "DisassociateRouteTable"), ("SH-CloudWatch.13",)),
    ("ec2", _EC2, ("CreateVpc", "DeleteVpc", "ModifyVpcAttribute", "AcceptVpcPeeringConnection",
                   "CreateVpcPeeringConnection", "DeleteVpcPeeringConnection", "RejectVpcPeeringConnection",
                   "AttachClassicLinkVpc", "DetachClassicLinkVpc", "DisableVpcClassicLink", "EnableVpcClassicLink"),
     ("SH-CloudWatch.14",)),
    ("ec2", _EC2, ("DeleteFlowLogs",), ("ST-vpc-remove-flow-logs",)),
    ("ec2", _EC2, ("CreateKeyPair",), ("ST-ec2-create-suspicious-keypair", "MITRE-T1098.001")),
    ("ec2", _EC2, ("ImportKeyPair",), ("MITRE-T1098.001",)),
    ("ec2", _EC2, ("RunInstances",), ("ST-ec2-launch-unusual-instances",)),
    ("ec2", _EC2, ("ModifyInstanceAttribute",), ("ST-ec2-user-data",)),
    ("ec2", _EC2, ("GetPasswordData",), ("ST-ec2-get-password-data",)),
    ("ec2", _EC2, ("ModifyImageAttribute",), ("ST-ec2-share-ami",)),
    ("ec2", _EC2, ("ModifySnapshotAttribute",), ("ST-ec2-share-ebs-snapshot",)),
    ("ec2", _EIC, ("SendSSHPublicKey",), ("ST-ec2-instance-connect",)),
    ("ec2", _EIC, ("SendSerialConsoleSSHPublicKey",), ("ST-ec2-serial-console-send-ssh-public-key",)),
    ("secrets", _SM, ("GetSecretValue",), ("ST-secretsmanager-retrieve-secrets", "MITRE-T1555.006")),
    ("secrets", _SM, ("BatchGetSecretValue",), ("ST-secretsmanager-batch-retrieve-secrets",)),
    ("secrets", _SSM, ("GetParameter", "GetParameters"), ("ST-ssm-retrieve-securestring-parameters",)),
)

@dataclass(frozen=True)
class Entry:
    category: str
    sources: tuple[str, ...]

def _build(groups) -> dict[str, Entry]:
    merged: dict[str, tuple[str, set[str]]] = {}
    for category, source, names, refs in groups:
        for name in names:
            token = f"{source}:{name}"
            got = merged.setdefault(token, (category, set()))
            if got[0] != category:
                raise ValueError(f"у {token} две категории: {got[0]} и {category}")
            got[1].update(refs)
    return {t: Entry(c, tuple(sorted(r))) for t, (c, r) in sorted(merged.items())}

SENSITIVE: dict[str, Entry] = _build(_GROUPS)

def sensitive_sha256() -> str:
    data = {t: [e.category, list(e.sources)] for t, e in SENSITIVE.items()}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

def event_flags(enc: encode.Encoded, voc: vocab.Vocabulary) -> dict[str, np.ndarray]:
    n = len(enc)
    if n == 0:
        return {r: np.zeros(0, dtype=bool) for r in RULES}
    ids = voc.ids(enc.tokens)
    return {
        "r1": ids == vocab.UNK_ID,
        "r2": enc.cats[:, _ERR] == DENIED,
        "r3": (enc.cats[:, _VIA] == VIA_NONE) & np.fromiter((t in SENSITIVE for t in enc.tokens), dtype=bool,
                                                             count=n),
    }

def scores_from_counts(counts: Mapping[str, int]) -> dict[str, float]:
    fired = sum(1 for r in RULES if counts[r] >= MIN_EVENTS[r])
    return {**{r: float(counts[r]) for r in RULES}, "any": float(fired)}

def score(enc: encode.Encoded, voc: vocab.Vocabulary) -> Scored:
    n = len(enc)
    if n == 0:
        return empty(SCORES)
    flags = event_flags(enc, voc)
    session = scores_from_counts({r: int(f.sum()) for r, f in flags.items()})
    bounds = window_bounds(n)
    per_window = [scores_from_counts({r: int(f[a:b].sum()) for r, f in flags.items()}) for a, b in bounds]
    return Scored(session, {s: tuple(w[s] for w in per_window) for s in SCORES}, tuple(a for a, _ in bounds))
