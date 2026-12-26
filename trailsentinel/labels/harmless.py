from __future__ import annotations

from ..cloudtrail import event_name

HARMLESS_WRITES: dict[tuple[str, str], str] = {
    ("iam.amazonaws.com", "GenerateCredentialReport"): (
        "строит отчёт об учётных данных аккаунта: AWS хранит один отчёт и новый заменяет прежний; "
        "пользователей, роли, ключи, политики и настройки аккаунта не меняет (IAM API Reference и "
        "User Guide, сверено 26.11). Вызывает auditor, цепочка credential-report"),
}

def is_harmless_write(e: dict) -> bool:
    return (e.get("eventSource"), event_name(e.get("eventName"))) in HARMLESS_WRITES
