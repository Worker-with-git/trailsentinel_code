from __future__ import annotations

import re

from botocore.config import Config

STS_REGION = "us-east-2"
AGENT_ARN = re.compile(r":assumed-role/[^/]+/agent-[^/]+$")
LOGIN_ERROR_CODES = frozenset({"ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId",
                               "RequestExpired", "UnrecognizedClientException"})

class Skip(Exception):
    pass

class NotAgentSession(Exception):
    pass

def agent_identity(session, user_agent_extra: str) -> str:
    from botocore.exceptions import (BotoCoreError, ClientError, ConnectTimeoutError,
                                     EndpointConnectionError, ProfileNotFound)

    try:
        sts = session.client("sts", region_name=STS_REGION,
                             endpoint_url=f"https://sts.{STS_REGION}.amazonaws.com",
                             config=Config(user_agent_extra=user_agent_extra))
        arn = sts.get_caller_identity()["Arn"]
    except ProfileNotFound:
        raise
    except (EndpointConnectionError, ConnectTimeoutError) as exc:
        raise Skip("network", type(exc).__name__) from exc
    except BotoCoreError as exc:
        raise Skip("login", type(exc).__name__) from exc
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code") or "ClientError"
        if code in LOGIN_ERROR_CODES:
            raise Skip("login", code) from exc
        raise
    if not AGENT_ARN.search(arn):
        raise NotAgentSession(arn)
    return arn

def account_of(arn: str) -> str:
    return arn.split(":")[4]

def error_type(exc: BaseException) -> str:
    from botocore.exceptions import ClientError

    if isinstance(exc, ClientError):
        return f"ClientError:{(exc.response.get('Error') or {}).get('Code') or '?'}"
    return type(exc).__name__
