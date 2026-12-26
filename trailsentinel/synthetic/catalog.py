from __future__ import annotations

import json
import random
import urllib.parse
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Mapping

__all__ = ["Ctx", "Call", "CALLS", "RESOURCE_ARNS", "PARAMS_ON_DENY", "call", "resource_arn", "deny_resource",
           "event_region", "denied_code", "iso", "ADMIN_POLICY_ARN"]

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
PARAMS_ON_DENY = frozenset({"ec2.amazonaws.com", "s3.amazonaws.com"})
_FN_NOT_FOUND = ("ResourceNotFoundException", "Function not found: arn:aws:lambda:{region}:{account}:function:{function}")
_ROLE_TEXT = "role {role}"
_USER_TEXT = "user {user}"
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")

@dataclass(frozen=True)
class Ctx:
    account: str
    region: str
    time: datetime
    rng: random.Random
    sample_params: Any = None
    sample_response: Any = None

Builder = Callable[[Mapping[str, Any], Ctx], Any]

@dataclass(frozen=True)
class Call:
    token: str
    name: str
    action: str | None
    resource: str
    read_only: bool
    data: bool = False
    scope: str = "regional"
    not_found: tuple[str, str] | None = None
    deny_resource: bool = True
    dry_run: bool = False
    params: Builder | None = None
    response: Builder | None = None
    resources: Builder | None = None
    deny_text: str | None = None
    path_style: bool = False
    resources_on_error: bool = True

    @property
    def source(self) -> str:
        return self.token.split(":", 1)[0]

RESOURCE_ARNS = {
    "*": "*",
    "bucket": "arn:aws:s3:::{bucket}",
    "object": "arn:aws:s3:::{bucket}/{key}",
    "function": "arn:aws:lambda:{region}:{account}:function:{function}",
    "role": "arn:aws:iam::{account}:role{role_path}{role}",
    "user": "arn:aws:iam::{account}:user/{user}",
    "trail": "arn:aws:cloudtrail:{region}:{account}:trail/{trail}",
    "table-all": "arn:aws:dynamodb:{region}:{account}:table/*",
    "log-group-all": "arn:aws:logs:{region}:{account}:log-group:*",
    "log-group": "arn:aws:logs:{region}:{account}:log-group:{log_group}",
    "security-group": "arn:aws:ec2:{region}:{account}:security-group/{group_id}",
    "instance-all": "arn:aws:ec2:{region}:{account}:instance/*",
    "key-pair": "arn:aws:ec2:{region}:{account}:key-pair/{key_name}",
    "parameter": "arn:aws:ssm:{region}:{account}:parameter{name}",
}

def resource_arn(c: Call, args: Mapping[str, Any], region: str, account: str) -> str:
    values = {"role_path": "/", **args, "region": region, "account": account}
    return RESOURCE_ARNS[c.resource].format(**values)

def deny_resource(c: Call, args: Mapping[str, Any], region: str, account: str) -> str:
    if c.deny_text is None:
        return resource_arn(c, args, region, account)
    return c.deny_text.format(**{"role_path": "/", **args, "region": region, "account": account})

def event_region(c: Call, client_region: str, args: Mapping[str, Any] | None = None) -> str:
    if c.scope == "global":
        return "us-east-1"
    if c.scope == "sts" and (args or {}).get("sts_global"):
        return "us-east-1"
    return client_region

def denied_code(c: Call) -> str:
    return "Client.UnauthorizedOperation" if c.source == "ec2.amazonaws.com" else "AccessDenied"

def _host(a: Mapping[str, Any], x: Ctx) -> str:
    return f"{a['bucket']}.s3.{x.region}.amazonaws.com"

def _sample(a: Mapping[str, Any], x: Ctx) -> Any:
    return x.sample_params

def _rand(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))

def _doc(statement: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]}, indent=2)

TRUST_ANY_ACCOUNT = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}

def _s3_bucket_resources(a, x):
    return [{"ARN": f"arn:aws:s3:::{a['bucket']}", "accountId": x.account, "type": "AWS::S3::Bucket"}]

def _s3_object_resources(a, x):
    return _s3_bucket_resources(a, x) + [{"ARN": f"arn:aws:s3:::{a['bucket']}/{a['key']}", "type": "AWS::S3::Object"}]

def _s3_prefix_resources(a, x):
    return _s3_bucket_resources(a, x) + [{"ARNPrefix": f"arn:aws:s3:::{a['bucket']}/{a.get('prefix', '')}",
                                          "type": "AWS::S3::Object"}]

def _function_resources(a, x):
    return [{"ARN": f"arn:aws:lambda:{x.region}:{x.account}:function:{a['function']}", "accountId": x.account,
             "type": "AWS::Lambda::Function"}]

def _trail_resources(a, x):
    return [{"ARN": f"arn:aws:cloudtrail:{x.region}:{x.account}:trail/{a['trail']}", "accountId": x.account,
             "type": "AWS::CloudTrail::Trail"}]

def _log_group_resources(a, x):
    return [{"ARN": f"arn:aws:logs:{x.region}:{x.account}:log-group:{a['log_group']}", "accountId": x.account,
             "type": "AWS::Logs::LogGroup"}]

def _user_response(a, x):
    return {"user": {"path": "/", "userName": a["user"], "userId": a["user_id"],
                     "arn": f"arn:aws:iam::{x.account}:user/{a['user']}", "createDate": iso(x.time)}}

def _access_key_response(a, x):
    return {"accessKey": {"userName": a["user"], "accessKeyId": a["access_key_id"], "status": "Active",
                          "createDate": iso(x.time)}}

def _login_profile_response(a, x):
    return {"loginProfile": {"userName": a["user"], "createDate": iso(x.time), "passwordResetRequired": False}}

def _role_response(a, x):
    return {"role": {"path": "/", "roleName": a["role"], "roleId": a["role_id"],
                     "arn": f"arn:aws:iam::{x.account}:role/{a['role']}", "createDate": iso(x.time),
                     "assumeRolePolicyDocument": urllib.parse.quote(_doc(TRUST_ANY_ACCOUNT))}}

def _update_code_response(a, x):
    base = dict(x.sample_response or {})
    base.update({"functionName": a["function"],
                 "functionArn": f"arn:aws:lambda:{x.region}:{x.account}:function:{a['function']}",
                 "codeSha256": _rand(x.rng, _B64, 43) + "=", "codeSize": int(a.get("code_size", 2048)),
                 "lastModified": x.time.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                 "revisionId": str(uuid.UUID(int=x.rng.getrandbits(128), version=4)),
                 "lastUpdateStatus": "InProgress"})
    return base

def _add_permission_response(a, x):
    statement = {"Sid": a["statement_id"], "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
                 "Resource": f"arn:aws:lambda:{x.region}:{x.account}:function:{a['function']}"}
    return {"statement": json.dumps(statement, separators=(",", ":"))}

def _run_instances_params(a, x):
    return {"instancesSet": {"items": [{"imageId": a["image_id"], "minCount": int(a.get("count", 1)),
                                        "maxCount": int(a.get("count", 1))}]},
            "instanceType": a["instance_type"], "blockDeviceMapping": {}, "monitoring": {"enabled": False},
            "disableApiTermination": False, "userData": "<sensitiveDataRemoved>"}

def _describe_images_params(a, x):
    return {"executableBySet": {}, "imagesSet": {}, "ownersSet": {"items": [{"owner": "amazon"}]},
            "filterSet": {"items": [{"name": "name", "valueSet": {"items": [{"value": a.get("image_filter",
                                                                                          "al2023-ami-*")}]}}]}}

def _sg_params(a, x):
    if a.get("group_id"):
        return {"securityGroupSet": {}, "securityGroupIdSet": {"items": [{"groupId": a["group_id"]}]},
                "filterSet": {}}
    return {"securityGroupSet": {}, "securityGroupIdSet": {}, "filterSet": {}}

_C = Call
CALLS: dict[str, Call] = {c.token: c for c in (
    _C("sts.amazonaws.com:GetCallerIdentity", "GetCallerIdentity", None, "*", True, scope="sts"),
    _C("iam.amazonaws.com:GetAccountAuthorizationDetails", "GetAccountAuthorizationDetails",
       "iam:GetAccountAuthorizationDetails", "*", True, scope="global"),
    _C("iam.amazonaws.com:ListUsers", "ListUsers", "iam:ListUsers", "*", True, scope="global",
       deny_text="arn:aws:iam::{account}:user/"),
    _C("iam.amazonaws.com:ListRoles", "ListRoles", "iam:ListRoles", "*", True, scope="global",
       deny_text="arn:aws:iam::{account}:role/"),
    _C("iam.amazonaws.com:ListPolicies", "ListPolicies", "iam:ListPolicies", "*", True, scope="global",
       params=lambda a, x: {"maxItems": 100, "onlyAttached": False, "scope": a.get("scope", "Local")},
       deny_text="policy path /"),
    _C("iam.amazonaws.com:GetAccountSummary", "GetAccountSummary", "iam:GetAccountSummary", "*", True,
       scope="global"),
    _C("iam.amazonaws.com:ListAttachedRolePolicies", "ListAttachedRolePolicies", "iam:ListAttachedRolePolicies",
       "role", True, scope="global", params=lambda a, x: {"roleName": a["role"]},
       not_found=("NoSuchEntityException", "The role with name {role} cannot be found."), deny_text=_ROLE_TEXT),
    _C("iam.amazonaws.com:ListRolePolicies", "ListRolePolicies", "iam:ListRolePolicies", "role", True,
       scope="global", params=lambda a, x: {"roleName": a["role"]},
       not_found=("NoSuchEntityException", "The role with name {role} cannot be found."), deny_text=_ROLE_TEXT),
    _C("iam.amazonaws.com:GetRolePolicy", "GetRolePolicy", "iam:GetRolePolicy", "role", True, scope="global",
       params=lambda a, x: {"roleName": a["role"], "policyName": a["policy"]},
       not_found=("NoSuchEntityException", "The role policy with name {policy} cannot be found."),
       deny_text=_ROLE_TEXT),
    _C("iam.amazonaws.com:GetRole", "GetRole", "iam:GetRole", "role", True, scope="global",
       params=lambda a, x: {"roleName": a["role"]},
       not_found=("NoSuchEntityException", "The role with name {role} cannot be found."), deny_text=_ROLE_TEXT),
    _C("iam.amazonaws.com:ListAccessKeys", "ListAccessKeys", "iam:ListAccessKeys", "user", True, scope="global",
       params=lambda a, x: {"userName": a["user"]},
       not_found=("NoSuchEntityException", "The user with name {user} cannot be found."), deny_text=_USER_TEXT),
    _C("s3.amazonaws.com:ListBuckets", "ListBuckets", "s3:ListAllMyBuckets", "*", True,
       params=lambda a, x: {"Host": f"s3.{x.region}.amazonaws.com"}),
    _C("s3.amazonaws.com:GetBucketPolicy", "GetBucketPolicy", "s3:GetBucketPolicy", "bucket", True,
       params=lambda a, x: {"bucketName": a["bucket"], "Host": _host(a, x), "policy": ""},
       resources=_s3_bucket_resources, not_found=("NoSuchBucket", "The specified bucket does not exist")),
    _C("s3.amazonaws.com:GetBucketAcl", "GetBucketAcl", "s3:GetBucketAcl", "bucket", True,
       params=lambda a, x: {"bucketName": a["bucket"], "Host": _host(a, x), "acl": ""},
       resources=_s3_bucket_resources, not_found=("NoSuchBucket", "The specified bucket does not exist")),
    _C("s3.amazonaws.com:GetBucketLocation", "GetBucketLocation", "s3:GetBucketLocation", "bucket", True,
       params=lambda a, x: {"bucketName": a["bucket"], "Host": f"s3.{x.region}.amazonaws.com", "location": ""},
       resources=_s3_bucket_resources, not_found=("NoSuchBucket", "The specified bucket does not exist"),
       path_style=True),
    _C("ec2.amazonaws.com:DescribeRegions", "DescribeRegions", "ec2:DescribeRegions", "*", True, dry_run=True,
       params=lambda a, x: {"regionSet": {}, "allRegions": True}),
    _C("ec2.amazonaws.com:DescribeInstances", "DescribeInstances", "ec2:DescribeInstances", "*", True,
       dry_run=True, deny_resource=False, params=lambda a, x: {"instancesSet": {}, "filterSet": {}}),
    _C("ec2.amazonaws.com:DescribeSecurityGroups", "DescribeSecurityGroups", "ec2:DescribeSecurityGroups", "*",
       True, dry_run=True, params=_sg_params),
    _C("ec2.amazonaws.com:DescribeVpcs", "DescribeVpcs", "ec2:DescribeVpcs", "*", True, dry_run=True,
       params=lambda a, x: {"vpcSet": {}, "filterSet": {}}),
    _C("ec2.amazonaws.com:DescribeImages", "DescribeImages", "ec2:DescribeImages", "*", True, dry_run=True,
       params=_describe_images_params),
    _C("ec2.amazonaws.com:DescribeInstanceTypes", "DescribeInstanceTypes", "ec2:DescribeInstanceTypes", "*", True,
       dry_run=True, params=lambda a, x: {"DescribeInstanceTypesRequest": ""}),
    _C("lambda.amazonaws.com:ListFunctions", "ListFunctions20150331", "lambda:ListFunctions", "*", True,
       params=lambda a, x: {"maxItems": 50}),
    _C("lambda.amazonaws.com:GetFunction", "GetFunction20150331v2", "lambda:GetFunction", "function", True,
       params=lambda a, x: {"functionName": a["function"]}, resources=_function_resources,
       not_found=_FN_NOT_FOUND),
    _C("ssm.amazonaws.com:DescribeParameters", "DescribeParameters", "ssm:DescribeParameters", "*", True,
       params=_sample, deny_text="arn:aws:ssm:{region}:{account}:*"),
    _C("secretsmanager.amazonaws.com:ListSecrets", "ListSecrets", "secretsmanager:ListSecrets", "*", True,
       deny_resource=False),
    _C("dynamodb.amazonaws.com:ListTables", "ListTables", "dynamodb:ListTables", "*", True,
       params=lambda a, x: {"limit": 20}, deny_text="arn:aws:dynamodb:{region}:{account}:table/*"),
    _C("kms.amazonaws.com:ListKeys", "ListKeys", "kms:ListKeys", "*", True, resources=lambda a, x: [],
       resources_on_error=False),
    _C("cloudtrail.amazonaws.com:DescribeTrails", "DescribeTrails", "cloudtrail:DescribeTrails", "*", True,
       deny_resource=False),
    _C("cloudtrail.amazonaws.com:GetTrailStatus", "GetTrailStatus", "cloudtrail:GetTrailStatus", "trail", True,
       params=lambda a, x: {"name": a["trail"]}, resources=_trail_resources,
       not_found=("TrailNotFoundException", "Unknown trail: arn:aws:cloudtrail:{region}:{account}:trail/{trail} "
                                            "for the user: {account}")),
    _C("logs.amazonaws.com:DescribeLogGroups", "DescribeLogGroups", "logs:DescribeLogGroups", "log-group-all",
       True, params=lambda a, x: {"limit": 50}),
    _C("logs.amazonaws.com:FilterLogEvents", "FilterLogEvents", "logs:FilterLogEvents", "log-group", True,
       params=lambda a, x: {"logGroupName": a["log_group"], "limit": 20, "unmask": False,
                            "startTime": int(x.time.timestamp() * 1000) - 3_600_000},
       resources=_log_group_resources,
       not_found=("ResourceNotFoundException", "The specified log group does not exist.")),
    _C("s3.amazonaws.com:ListObjects", "ListObjects", "s3:ListBucket", "bucket", True, data=True,
       params=lambda a, x: {"bucketName": a["bucket"], "Host": _host(a, x), "list-type": "2",
                            "prefix": a.get("prefix", ""), "encoding-type": "url", "max-keys": "1000"},
       resources=_s3_prefix_resources, not_found=("NoSuchBucket", "The specified bucket does not exist")),
    _C("s3.amazonaws.com:GetObject", "GetObject", "s3:GetObject", "object", True, data=True,
       params=lambda a, x: {"bucketName": a["bucket"], "Host": _host(a, x), "key": a["key"]},
       resources=_s3_object_resources, not_found=("NoSuchKey", "The specified key does not exist.")),
    _C("iam.amazonaws.com:CreateUser", "CreateUser", "iam:CreateUser", "user", False, scope="global",
       params=lambda a, x: {"userName": a["user"]}, response=_user_response),
    _C("iam.amazonaws.com:CreateAccessKey", "CreateAccessKey", "iam:CreateAccessKey", "user", False,
       scope="global", params=lambda a, x: {"userName": a["user"]}, response=_access_key_response,
       not_found=("NoSuchEntityException", "The user with name {user} cannot be found."), deny_text=_USER_TEXT),
    _C("iam.amazonaws.com:CreateLoginProfile", "CreateLoginProfile", "iam:CreateLoginProfile", "user", False,
       scope="global", params=lambda a, x: {"userName": a["user"], "passwordResetRequired": False},
       response=_login_profile_response,
       not_found=("NoSuchEntityException", "The user with name {user} cannot be found."), deny_text=_USER_TEXT),
    _C("iam.amazonaws.com:AttachUserPolicy", "AttachUserPolicy", "iam:AttachUserPolicy", "user", False,
       scope="global", params=lambda a, x: {"userName": a["user"], "policyArn": a.get("policy_arn",
                                                                                       ADMIN_POLICY_ARN)},
       not_found=("NoSuchEntityException", "The user with name {user} cannot be found."), deny_text=_USER_TEXT),
    _C("iam.amazonaws.com:CreateRole", "CreateRole", "iam:CreateRole", "role", False, scope="global",
       params=lambda a, x: {"roleName": a["role"], "assumeRolePolicyDocument": _doc(TRUST_ANY_ACCOUNT)},
       response=_role_response),
    _C("iam.amazonaws.com:AttachRolePolicy", "AttachRolePolicy", "iam:AttachRolePolicy", "role", False,
       scope="global", params=lambda a, x: {"roleName": a["role"], "policyArn": a.get("policy_arn",
                                                                                       ADMIN_POLICY_ARN)},
       not_found=("NoSuchEntityException", "The role with name {role} cannot be found."), deny_text=_ROLE_TEXT),
    _C("iam.amazonaws.com:UpdateAssumeRolePolicy", "UpdateAssumeRolePolicy", "iam:UpdateAssumeRolePolicy", "role",
       False, scope="global", params=lambda a, x: {"roleName": a["role"], "policyDocument": _doc(TRUST_ANY_ACCOUNT)},
       not_found=("NoSuchEntityException", "The role with name {role} cannot be found."), deny_text=_ROLE_TEXT),
    _C("lambda.amazonaws.com:UpdateFunctionCode", "UpdateFunctionCode20150331v2", "lambda:UpdateFunctionCode",
       "function", False, params=lambda a, x: {"functionName": a["function"], "publish": False, "dryRun": False,
                                               "s3Bucket": a["bucket"], "s3Key": a["key"]},
       response=_update_code_response, resources=_function_resources, not_found=_FN_NOT_FOUND),
    _C("lambda.amazonaws.com:AddPermission", "AddPermission20150331v2", "lambda:AddPermission", "function", False,
       params=lambda a, x: {"functionName": a["function"], "statementId": a["statement_id"],
                            "action": "lambda:InvokeFunction", "principal": "*"},
       response=_add_permission_response, resources=_function_resources, not_found=_FN_NOT_FOUND),
    _C("ec2.amazonaws.com:RunInstances", "RunInstances", "ec2:RunInstances", "instance-all", False, dry_run=True,
       params=_run_instances_params),
    _C("ec2.amazonaws.com:CreateKeyPair", "CreateKeyPair", "ec2:CreateKeyPair", "key-pair", False, dry_run=True,
       params=lambda a, x: {"keyName": a["key_name"]}),
)}

def call(token: str) -> Call:
    try:
        return CALLS[token]
    except KeyError:
        raise KeyError(f"вызова нет в каталоге синтетики: {token}") from None
