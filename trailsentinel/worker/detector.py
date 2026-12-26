from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Sequence

from ..features import encode, slices, windows
from ..labels import actors
from ..models import base as model_base
from ..models import rules as rules_mod
from .bundle import LoadedBundle

__all__ = [
    "DetectorError",
    "SuppressionRule",
    "ActorTuning",
    "IncidentDecision",
    "SessionEvaluation",
    "canonical_principal",
    "principal_actor_pattern",
    "default_principal_label",
    "infer_entity_type",
    "events_fingerprint",
    "classify_priority",
    "resolve_incident_decision",
    "wildcard_match",
    "match_suppression_rule",
    "evaluate_session",
]

TOP_SIGNATURE_TOKENS = 3
_ASSUMED_ROLE_RE = re.compile(r"^(arn:aws:sts::[^:]+:assumed-role/[^/]+)/.+$")
_ASSUMED_ROLE_CANON_RE = re.compile(r"^arn:aws:sts::[^:]+:assumed-role/([^/]+)$")
_IAM_USER_RE = re.compile(r"^arn:aws:iam::[^:]+:user/(.+)$")
_IAM_ROOT_RE = re.compile(r"^arn:aws:iam::[^:]+:root$")

def canonical_principal(actor_key: str) -> str:
    cleaned = actor_key.strip()
    m = _ASSUMED_ROLE_RE.match(cleaned)
    if m:
        return m.group(1)
    return cleaned

def principal_actor_pattern(principal_key: str) -> str:
    canon = canonical_principal(principal_key)
    if _ASSUMED_ROLE_CANON_RE.match(canon):
        return f"{canon}/*"
    return canon

def default_principal_label(principal_key: str) -> str:
    canon = canonical_principal(principal_key)
    m_role = _ASSUMED_ROLE_CANON_RE.match(canon)
    if m_role:
        return m_role.group(1)
    m_user = _IAM_USER_RE.match(canon)
    if m_user:
        return m_user.group(1)
    if _IAM_ROOT_RE.match(canon):
        return "root"
    if canon.startswith("service:"):
        return canon.split(":", 1)[1]
    return canon

def infer_entity_type(principal_key: str) -> str:
    canon = canonical_principal(principal_key)
    low = canon.lower()
    if low.startswith("service:") or "awsservicerole" in low or "awsmanagedaccount" in low:
        return "service"
    if _IAM_ROOT_RE.match(canon) or "admin" in low or "fullaccess" in low:
        return "admin"
    if any(k in low for k in ("ci-bot", "ops-bot", "ops-runner", "ops-sandbox", "monitor", "trailsentinel-agent", "automation")):
        return "automation"
    if _IAM_USER_RE.match(canon) or any(k in low for k in ("persona-dev", "persona-devops", "persona-analyst", "persona-auditor")):
        return "human"
    return "unknown"

class DetectorError(ValueError):
    pass

@dataclass(frozen=True)
class SuppressionRule:
    id: int
    actor_pattern: str
    token_signature: str
    reason: str
    expires_at: datetime
    is_active: bool = True

@dataclass(frozen=True)
class ActorTuning:

    principal_key: str
    sensitivity_mode: str = "inherit"
    lstm_thr_override: float | None = None
    markov_thr_override: float | None = None
    tuning_reason: str | None = None
    maintenance_until: datetime | None = None
    maintenance_reason: str | None = None

@dataclass(frozen=True)
class IncidentDecision:

    create_incident: bool
    priority: str | None = None
    priority_reason: str | None = None
    threshold_tier: str = "normal"
    signature_hash: str | None = None
    signature_summary: str | None = None
    suppressed_by_maintenance: bool = False
    maintenance_note: str | None = None

@dataclass(frozen=True)
class SessionEvaluation:
    event_count: int
    filtered_event_count: int
    skipped_empty: bool
    events_fingerprint: str
    lstm_mean: float | None
    lstm_max: float | None
    lstm_thr_01: float
    lstm_thr_005: float
    lstm_alert_01: bool
    lstm_alert_005: bool
    markov_mean: float | None
    markov_max: float | None
    markov_thr_01: float
    markov_thr_005: float
    markov_alert_01: bool
    markov_alert_005: bool
    r1_count: int
    r2_count: int
    r3_count: int
    r1_alert: bool
    r2_alert: bool
    r3_alert: bool
    priority: str | None
    priority_reason: str | None
    threshold_tier: str
    signature_hash: str | None
    signature_summary: str | None
    windows_json: dict[str, Any] | None
    rules_detail_json: dict[str, Any] | None

    def to_score_row(self, session_id: str, bundle_sha256: str, dataset: str, scored_at: datetime) -> dict[str, Any]:
        return {
            "session_id": session_id,
            "bundle_sha256": bundle_sha256,
            "dataset": dataset,
            "event_count": self.event_count,
            "filtered_event_count": self.filtered_event_count,
            "skipped_empty": self.skipped_empty,
            "events_fingerprint": self.events_fingerprint,
            "scored_at": scored_at,
            "lstm_mean": self.lstm_mean,
            "lstm_max": self.lstm_max,
            "lstm_thr_01": self.lstm_thr_01,
            "lstm_thr_005": self.lstm_thr_005,
            "lstm_alert_01": self.lstm_alert_01,
            "lstm_alert_005": self.lstm_alert_005,
            "markov_mean": self.markov_mean,
            "markov_max": self.markov_max,
            "markov_thr_01": self.markov_thr_01,
            "markov_thr_005": self.markov_thr_005,
            "markov_alert_01": self.markov_alert_01,
            "markov_alert_005": self.markov_alert_005,
            "r1_count": self.r1_count,
            "r2_count": self.r2_count,
            "r3_count": self.r3_count,
            "r1_alert": self.r1_alert,
            "r2_alert": self.r2_alert,
            "r3_alert": self.r3_alert,
            "priority": self.priority,
            "priority_reason": self.priority_reason,
            "threshold_tier": self.threshold_tier,
            "signature_hash": self.signature_hash,
            "signature_summary": self.signature_summary,
            "windows_json": self.windows_json,
            "rules_detail_json": self.rules_detail_json,
        }

def events_fingerprint(
    event_rows: Sequence[tuple[int, str, str]],
    window: actors.HumanWindow | None = None,
) -> str:
    win = [slices.iso(window.start), slices.iso(window.end)] if window is not None else None
    payload = {
        "window": win,
        "events": [[int(seq), str(eid), str(raw_sha)] for seq, eid, raw_sha in event_rows],
    }
    return slices.sha256_text(slices.canonical(payload))

def classify_priority(
    *,
    lstm_alert_01: bool,
    lstm_alert_005: bool,
    markov_alert_01: bool,
    markov_alert_005: bool,
    r1_alert: bool,
    r2_alert: bool,
) -> tuple[str | None, str | None, str]:
    both_01 = lstm_alert_01 and markov_alert_01
    any_005 = lstm_alert_005 or markov_alert_005
    any_01 = lstm_alert_01 or markov_alert_01

    if both_01 or any_005:
        tier = "strict_005" if any_005 else "sensitive_01"
        if lstm_alert_005 and markov_alert_005:
            reason = "both_models_005"
        elif both_01 and any_005:
            reason = "both_models_01_and_one_005"
        elif both_01:
            reason = "both_models_01"
        elif lstm_alert_005:
            reason = "lstm_005"
        else:
            reason = "markov_005"
        return "high", reason, tier

    if any_01:
        reason = "lstm_01" if lstm_alert_01 else "markov_01"
        return "medium", reason, "sensitive_01"

    if r1_alert or r2_alert:
        if r1_alert and r2_alert:
            reason = "rules_r1_r2"
        elif r1_alert:
            reason = "rules_r1"
        else:
            reason = "rules_r2"
        return "low", reason, "rules_only"

    return None, None, "normal"

def _fallback_signature(actor_key: str, evaluation: SessionEvaluation, signals: list[str]) -> tuple[str, str]:
    tokens: list[str] = []
    if evaluation.windows_json and evaluation.windows_json.get("windows"):
        top_toks = [
            str(w.get("max_event_token"))
            for w in evaluation.windows_json["windows"]
            if w.get("max_event_token")
        ]
        tokens = sorted(set(top_toks))[:TOP_SIGNATURE_TOKENS]
    sig_summary = f"{','.join(signals)}|{','.join(tokens)}"
    sig_hash = slices.sha256_text(
        slices.canonical({"actor_key": actor_key, "token_signature": sig_summary})
    )
    return sig_hash, sig_summary

def resolve_incident_decision(
    evaluation: SessionEvaluation,
    *,
    actor_key: str,
    tuning: ActorTuning | None,
    now: datetime,
) -> IncidentDecision:
    if evaluation.skipped_empty:
        return IncidentDecision(create_incident=False)

    mode = tuning.sensitivity_mode if tuning is not None else "inherit"
    priority = evaluation.priority
    priority_reason = evaluation.priority_reason
    threshold_tier = evaluation.threshold_tier
    sig_hash = evaluation.signature_hash
    sig_summary = evaluation.signature_summary

    if mode == "strict_005":
        if priority == "medium":
            return IncidentDecision(create_incident=False)
    elif mode == "sensitive_01":
        if priority == "medium":
            priority = "high"
            priority_reason = f"{priority_reason or 'model_01'}|actor_sensitive"
    elif mode == "custom" and tuning is not None:
        eff_lstm_01 = tuning.lstm_thr_override if tuning.lstm_thr_override is not None else evaluation.lstm_thr_01
        eff_lstm_005 = max(eff_lstm_01, evaluation.lstm_thr_005) if tuning.lstm_thr_override is None else eff_lstm_01
        eff_markov_01 = tuning.markov_thr_override if tuning.markov_thr_override is not None else evaluation.markov_thr_01
        eff_markov_005 = max(eff_markov_01, evaluation.markov_thr_005) if tuning.markov_thr_override is None else eff_markov_01

        lstm_a01 = evaluation.lstm_mean is not None and evaluation.lstm_mean > eff_lstm_01
        lstm_a005 = evaluation.lstm_mean is not None and evaluation.lstm_mean > eff_lstm_005
        markov_a01 = evaluation.markov_mean is not None and evaluation.markov_mean > eff_markov_01
        markov_a005 = evaluation.markov_mean is not None and evaluation.markov_mean > eff_markov_005

        priority, base_reason, threshold_tier = classify_priority(
            lstm_alert_01=lstm_a01,
            lstm_alert_005=lstm_a005,
            markov_alert_01=markov_a01,
            markov_alert_005=markov_a005,
            r1_alert=evaluation.r1_alert,
            r2_alert=evaluation.r2_alert,
        )
        if priority is None:
            return IncidentDecision(create_incident=False)
        priority_reason = f"{base_reason}|actor_custom" if base_reason else "actor_custom"
        if sig_hash is None or sig_summary is None:
            signals: list[str] = []
            if lstm_a01:
                signals.append("lstm")
            if markov_a01:
                signals.append("markov")
            if evaluation.r1_alert:
                signals.append("r1")
            if evaluation.r2_alert:
                signals.append("r2")
            sig_hash, sig_summary = _fallback_signature(actor_key, evaluation, signals or ["custom"])

    if priority is None:
        return IncidentDecision(create_incident=False)

    assert sig_hash is not None and sig_summary is not None

    in_maintenance = (
        tuning is not None
        and tuning.maintenance_until is not None
        and tuning.maintenance_until > now
    )
    maintenance_note: str | None = None
    if in_maintenance:
        assert tuning is not None and tuning.maintenance_until is not None
        reason_part = (tuning.maintenance_reason or "плановые работы").strip()
        maintenance_note = f"[Окно обслуживания до {slices.iso(tuning.maintenance_until)}]: {reason_part}"

    return IncidentDecision(
        create_incident=True,
        priority=priority,
        priority_reason=priority_reason,
        threshold_tier=threshold_tier,
        signature_hash=sig_hash,
        signature_summary=sig_summary,
        suppressed_by_maintenance=in_maintenance,
        maintenance_note=maintenance_note,
    )

def wildcard_match(value: str, pattern: str) -> bool:
    if "*" not in pattern and "?" not in pattern:
        return value == pattern
    regex = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.match(regex, value, flags=re.DOTALL) is not None

def match_suppression_rule(
    actor_key: str,
    token_signature: str,
    active_rules: Sequence[SuppressionRule],
    now: datetime,
) -> SuppressionRule | None:
    for rule in active_rules:
        if not rule.is_active or rule.expires_at <= now:
            continue
        if wildcard_match(actor_key, rule.actor_pattern) and wildcard_match(token_signature, rule.token_signature):
            return rule
    return None

def _ensure_finite(value: float, label: str) -> float:
    val = float(value)
    if not math.isfinite(val):
        raise DetectorError(f"неконечная оценка модели ({label}): {value!r}")
    return val

def _validate_scored(
    lstm_scored: model_base.Scored,
    markov_scored: model_base.Scored,
    rules_scored: model_base.Scored,
) -> None:
    for name, val in lstm_scored.session.items():
        _ensure_finite(val, f"lstm.{name}")
    for name, vals in lstm_scored.windows.items():
        for i, val in enumerate(vals):
            _ensure_finite(val, f"lstm.windows.{name}[{i}]")
    if lstm_scored.explanations is None or len(lstm_scored.explanations) != len(lstm_scored.starts):
        raise DetectorError("отсутствует разложение ошибки LSTM-AE по окнам")
    for i, exp in enumerate(lstm_scored.explanations):
        for metric_name, groups in exp.contributions.items():
            for group_name, val in groups.items():
                _ensure_finite(val, f"lstm.exp[{i}].{metric_name}.{group_name}")

    for name, val in markov_scored.session.items():
        _ensure_finite(val, f"markov.{name}")
    for name, vals in markov_scored.windows.items():
        for i, val in enumerate(vals):
            _ensure_finite(val, f"markov.windows.{name}[{i}]")

    if not (lstm_scored.starts == markov_scored.starts == rules_scored.starts):
        raise DetectorError("границы окон моделей не совпадают")

def _rules_detail(
    enc: encode.Encoded,
    bundle: LoadedBundle,
    r1_count: int,
    r2_count: int,
    r3_count: int,
    r1_alert: bool,
    r2_alert: bool,
    r3_alert: bool,
) -> tuple[dict[str, Any], list[str], list[str]]:
    flags = rules_mod.event_flags(enc, bundle.vocab)
    r1_ids = [eid for eid, f in zip(enc.event_ids, flags["r1"]) if f]
    r1_tokens = sorted({tok for tok, f in zip(enc.tokens, flags["r1"]) if f})

    r2_ids = [eid for eid, f in zip(enc.event_ids, flags["r2"]) if f]
    r2_tokens = sorted({tok for tok, f in zip(enc.tokens, flags["r2"]) if f})

    r3_ids = [eid for eid, f in zip(enc.event_ids, flags["r3"]) if f]
    r3_counts = Counter(tok for tok, f in zip(enc.tokens, flags["r3"]) if f)
    r3_tokens = []
    for tok, cnt in sorted(r3_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        entry = rules_mod.SENSITIVE[tok]
        r3_tokens.append({
            "token": tok,
            "count": int(cnt),
            "category": entry.category,
            "sources": [
                {"id": sid, "title": rules_mod.SOURCES[sid].title, "url": rules_mod.SOURCES[sid].url}
                for sid in entry.sources
            ],
        })

    detail = {
        "r1": {"count": r1_count, "alert": r1_alert, "tokens": r1_tokens, "event_ids": r1_ids},
        "r2": {"count": r2_count, "alert": r2_alert, "tokens": r2_tokens, "event_ids": r2_ids},
        "r3": {"count": r3_count, "alert": r3_alert, "tokens": r3_tokens, "event_ids": r3_ids},
    }
    return detail, r1_tokens, r2_tokens

def _build_windows_json(
    enc: encode.Encoded,
    lstm_scored: model_base.Scored,
    markov_scored: model_base.Scored,
    rules_scored: model_base.Scored,
) -> tuple[dict[str, Any], int, int]:
    n = len(enc)
    lstm_means = lstm_scored.windows["mean_reconstruction"]
    lstm_maxes = lstm_scored.windows["max_reconstruction"]
    markov_means = markov_scored.windows["mean_nll"]
    markov_maxes = markov_scored.windows["max_nll"]
    r1_win = rules_scored.windows["r1"]
    r2_win = rules_scored.windows["r2"]
    r3_win = rules_scored.windows["r3"]

    lstm_peak_idx = lstm_means.index(lstm_scored.session["mean_reconstruction"])
    lstm_max_idx = lstm_maxes.index(lstm_scored.session["max_reconstruction"])
    markov_peak_idx = markov_means.index(markov_scored.session["mean_nll"])
    markov_max_idx = markov_maxes.index(markov_scored.session["max_nll"])

    win_list: list[dict[str, Any]] = []
    assert lstm_scored.explanations is not None
    for idx, start in enumerate(lstm_scored.starts):
        end = min(start + windows.SIZE, n)
        exp = lstm_scored.explanations[idx]
        max_ev_idx = int(exp.max_event_index)
        win_list.append({
            "index": idx,
            "start": int(start),
            "end": int(end),
            "lstm_mean": float(lstm_means[idx]),
            "lstm_max": float(lstm_maxes[idx]),
            "max_event_index": max_ev_idx,
            "max_event_id": enc.event_ids[max_ev_idx],
            "max_event_token": enc.tokens[max_ev_idx],
            "contributions": exp.contributions,
            "markov_mean": float(markov_means[idx]),
            "markov_max": float(markov_maxes[idx]),
            "r1": int(r1_win[idx]),
            "r2": int(r2_win[idx]),
            "r3": int(r3_win[idx]),
        })

    doc = {
        "size": windows.SIZE,
        "step": windows.STEP,
        "filtered_event_ids": list(enc.event_ids),
        "session_window_starts": {
            "lstm_mean": int(lstm_scored.starts[lstm_peak_idx]),
            "lstm_max": int(lstm_scored.starts[lstm_max_idx]),
            "markov_mean": int(markov_scored.starts[markov_peak_idx]),
            "markov_max": int(markov_scored.starts[markov_max_idx]),
        },
        "windows": win_list,
    }
    return doc, lstm_peak_idx, markov_peak_idx

def _build_signature(
    *,
    actor_key: str,
    enc: encode.Encoded,
    windows_doc: dict[str, Any],
    lstm_peak_idx: int,
    markov_peak_idx: int,
    lstm_alert_01: bool,
    markov_alert_01: bool,
    r1_alert: bool,
    r2_alert: bool,
    r1_tokens: list[str],
    r2_tokens: list[str],
) -> tuple[str, str]:
    signals: list[str] = []
    if lstm_alert_01:
        signals.append("lstm")
    if markov_alert_01:
        signals.append("markov")
    if r1_alert:
        signals.append("r1")
    if r2_alert:
        signals.append("r2")

    if lstm_alert_01 or markov_alert_01:
        peak_idx = lstm_peak_idx if lstm_alert_01 else markov_peak_idx
        win = windows_doc["windows"][peak_idx]
        counts = Counter(enc.tokens[win["start"]:win["end"]])
        top = [tok for tok, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_SIGNATURE_TOKENS]]
        top_tokens = sorted(top)
    else:
        rule_toks: set[str] = set()
        if r1_alert:
            rule_toks.update(r1_tokens)
        if r2_alert:
            rule_toks.update(r2_tokens)
        top_tokens = sorted(rule_toks)[:TOP_SIGNATURE_TOKENS]

    signature_summary = f"{','.join(signals)}|{','.join(top_tokens)}"
    signature_hash = slices.sha256_text(
        slices.canonical({"actor_key": actor_key, "token_signature": signature_summary})
    )
    return signature_hash, signature_summary

def evaluate_session(
    bundle: LoadedBundle,
    *,
    actor_key: str,
    raw_events: Sequence[dict[str, Any]],
    events_fp: str,
    human_window: actors.HumanWindow | None = None,
) -> SessionEvaluation:
    enc = encode.session_features(raw_events, bundle.ip_ranges, variant=bundle.variant, window=human_window)
    event_count = len(raw_events)
    filtered_count = len(enc)

    if filtered_count == 0:
        return SessionEvaluation(
            event_count=event_count,
            filtered_event_count=0,
            skipped_empty=True,
            events_fingerprint=events_fp,
            lstm_mean=None,
            lstm_max=None,
            lstm_thr_01=bundle.lstm_thr_01,
            lstm_thr_005=bundle.lstm_thr_005,
            lstm_alert_01=False,
            lstm_alert_005=False,
            markov_mean=None,
            markov_max=None,
            markov_thr_01=bundle.markov_thr_01,
            markov_thr_005=bundle.markov_thr_005,
            markov_alert_01=False,
            markov_alert_005=False,
            r1_count=0,
            r2_count=0,
            r3_count=0,
            r1_alert=False,
            r2_alert=False,
            r3_alert=False,
            priority=None,
            priority_reason=None,
            threshold_tier="normal",
            signature_hash=None,
            signature_summary=None,
            windows_json=None,
            rules_detail_json=None,
        )

    lstm_scored = bundle.lstm.score(enc)
    markov_scored = bundle.markov.score(enc)
    rules_scored = bundle.rules.score(enc)
    _validate_scored(lstm_scored, markov_scored, rules_scored)

    lstm_mean = float(lstm_scored.session["mean_reconstruction"])
    lstm_max = float(lstm_scored.session["max_reconstruction"])
    markov_mean = float(markov_scored.session["mean_nll"])
    markov_max = float(markov_scored.session["max_nll"])

    lstm_alert_01 = lstm_mean > bundle.lstm_thr_01
    lstm_alert_005 = lstm_mean > bundle.lstm_thr_005
    markov_alert_01 = markov_mean > bundle.markov_thr_01
    markov_alert_005 = markov_mean > bundle.markov_thr_005

    r1_count = int(rules_scored.session["r1"])
    r2_count = int(rules_scored.session["r2"])
    r3_count = int(rules_scored.session["r3"])
    r1_alert = r1_count >= rules_mod.MIN_EVENTS["r1"]
    r2_alert = r2_count >= rules_mod.MIN_EVENTS["r2"]
    r3_alert = r3_count >= rules_mod.MIN_EVENTS["r3"]

    priority, priority_reason, threshold_tier = classify_priority(
        lstm_alert_01=lstm_alert_01,
        lstm_alert_005=lstm_alert_005,
        markov_alert_01=markov_alert_01,
        markov_alert_005=markov_alert_005,
        r1_alert=r1_alert,
        r2_alert=r2_alert,
    )

    windows_doc, lstm_peak_idx, markov_peak_idx = _build_windows_json(
        enc, lstm_scored, markov_scored, rules_scored
    )
    rules_detail, r1_tokens, r2_tokens = _rules_detail(
        enc, bundle, r1_count, r2_count, r3_count, r1_alert, r2_alert, r3_alert
    )

    signature_hash: str | None = None
    signature_summary: str | None = None
    if priority is not None:
        signature_hash, signature_summary = _build_signature(
            actor_key=actor_key,
            enc=enc,
            windows_doc=windows_doc,
            lstm_peak_idx=lstm_peak_idx,
            markov_peak_idx=markov_peak_idx,
            lstm_alert_01=lstm_alert_01,
            markov_alert_01=markov_alert_01,
            r1_alert=r1_alert,
            r2_alert=r2_alert,
            r1_tokens=r1_tokens,
            r2_tokens=r2_tokens,
        )

    return SessionEvaluation(
        event_count=event_count,
        filtered_event_count=filtered_count,
        skipped_empty=False,
        events_fingerprint=events_fp,
        lstm_mean=lstm_mean,
        lstm_max=lstm_max,
        lstm_thr_01=bundle.lstm_thr_01,
        lstm_thr_005=bundle.lstm_thr_005,
        lstm_alert_01=lstm_alert_01,
        lstm_alert_005=lstm_alert_005,
        markov_mean=markov_mean,
        markov_max=markov_max,
        markov_thr_01=bundle.markov_thr_01,
        markov_thr_005=bundle.markov_thr_005,
        markov_alert_01=markov_alert_01,
        markov_alert_005=markov_alert_005,
        r1_count=r1_count,
        r2_count=r2_count,
        r3_count=r3_count,
        r1_alert=r1_alert,
        r2_alert=r2_alert,
        r3_alert=r3_alert,
        priority=priority,
        priority_reason=priority_reason,
        threshold_tier=threshold_tier,
        signature_hash=signature_hash,
        signature_summary=signature_summary,
        windows_json=windows_doc,
        rules_detail_json=rules_detail,
    )
