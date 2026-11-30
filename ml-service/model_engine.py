from typing import Dict, Mapping

import numpy as np
from sklearn.ensemble import IsolationForest

FEATURE_NAMES = (
    "events_last_1h",
    "signs_last_1h",
    "tamper_count_24h",
    "failure_ratio_24h",
    "off_hours_ratio",
    "unique_ips_24h",
    "unique_user_agents_24h",
    "min_inter_event_seconds",
)


def _normal_sessions() -> np.ndarray:
    rng = np.random.default_rng(42)
    sessions = np.column_stack(
        (
            rng.poisson(4, 400),
            rng.poisson(1.2, 400),
            (rng.random(400) < 0.01).astype(int),
            rng.beta(1.2, 18, 400),
            rng.beta(2, 8, 400),
            rng.choice([1, 2, 3], 400, p=[0.78, 0.18, 0.04]),
            rng.choice([1, 2, 3, 4], 400, p=[0.64, 0.25, 0.08, 0.03]),
            rng.lognormal(np.log(240), 0.65, 400),
        )
    )
    return sessions


_MODEL = IsolationForest(
    n_estimators=150,
    contamination=0.08,
    random_state=42,
)
_TRAINING_SESSIONS = _normal_sessions()
_MODEL.fit(_TRAINING_SESSIONS)
_MIN_TRAINING_DECISION = float(_MODEL.decision_function(_TRAINING_SESSIONS).min())


def _risk_level(risk_score: float) -> str:
    if risk_score >= 70:
        return "HIGH"
    if risk_score >= 40:
        return "MEDIUM"
    return "LOW"


def analyze_features(features_dict: Mapping[str, float]) -> Dict[str, object]:
    """Classify one session and explain the resulting risk assessment."""
    missing_features = [name for name in FEATURE_NAMES if name not in features_dict]
    if missing_features:
        raise ValueError(f"Missing required features: {', '.join(missing_features)}")

    values = np.asarray([features_dict[name] for name in FEATURE_NAMES], dtype=float)
    if not np.isfinite(values).all() or (values < 0).any():
        raise ValueError("Feature values must be finite and non-negative")
    if values[3] > 1 or values[4] > 1:
        raise ValueError("Failure and off-hours ratios must be between 0 and 1")

    session = values.reshape(1, -1)
    is_anomaly = bool(_MODEL.predict(session)[0] == -1)

    # Isolation Forest's decision function is negative for flagged observations.
    decision = float(_MODEL.decision_function(session)[0])
    anomaly_range = max(-_MIN_TRAINING_DECISION, np.finfo(float).eps)
    ml_anomaly_score = float(np.clip(-decision / anomaly_range * 100, 0, 100))
    risk_score = max(ml_anomaly_score, 75.0 if is_anomaly else 0.0)

    reasons = []
    if is_anomaly:
        reasons.append("The session differs substantially from learned normal activity.")
    if features_dict["tamper_count_24h"] > 0:
        reasons.append("One or more document-tampering events were recorded in the last 24 hours.")
    if features_dict["events_last_1h"] >= 30 or features_dict["signs_last_1h"] >= 10:
        reasons.append("Signing or event activity is unusually high for a one-hour period.")
    if features_dict["failure_ratio_24h"] >= 0.5:
        reasons.append("At least half of recent signing attempts failed.")
    if features_dict["unique_ips_24h"] >= 5 or features_dict["unique_user_agents_24h"] >= 6:
        reasons.append("The session used an unusually large number of IP addresses or user agents.")
    if not reasons:
        reasons.append("No significant deviations from the learned normal activity profile were detected.")

    return {
        "is_anomaly": is_anomaly,
        "ml_anomaly_score": round(ml_anomaly_score, 2),
        "risk_score": round(risk_score, 2),
        "risk_level": _risk_level(risk_score),
        "reasons": reasons,
    }
