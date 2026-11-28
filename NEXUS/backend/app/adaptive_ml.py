import math
import time
import warnings
from typing import Any, Dict, List, Optional

import numpy as np

from .database import (
    db_get_adaptive_params,
    db_insert_calibration_log,
    db_save_adaptive_params,
    fetch_false_positive_stats,
    get_connection,
)

MIN_ML_SAMPLES = 60
ALPHA_MIN = 0.70
ALPHA_MAX = 0.98
Z_MIN = 2.5
Z_MAX = 6.0


def _extract_feature_vector(window: Dict[str, Any]) -> List[float]:
    deauth = float(window.get("deauth_count", window.get("deauth", 0)) or 0)
    mgmt = float(window.get("mgmt_count", window.get("mgmt", 0)) or 0)
    ble = float(window.get("ble_count", window.get("ble", 0)) or 0)
    rogue = float(window.get("rogue_count", window.get("rogue", 0)) or 0)
    bssids = float(window.get("unique_bssids", window.get("bssid_cnt", 0)) or 0)
    raw_rssi = window.get("rssi_mean", window.get("rssi_avg", window.get("rssi")))
    rssi = float(raw_rssi) if raw_rssi is not None else -70.0
    return [deauth, mgmt, ble, rogue, bssids, rssi]


class AdaptiveRFModel:
    """Self-training poison-gated IsolationForest anomaly detector over RF window features."""

    def __init__(self, contamination: float = 0.03):
        self.contamination = float(contamination)
        self.scaler: Optional[StandardScaler] = None
        self.model: Optional[IsolationForest] = None
        self.ml_ready: bool = False
        self.sample_count: int = 0
        self.last_trained_at_ms: int = 0

    def reset(self) -> None:
        self.scaler = None
        self.model = None
        self.ml_ready = False
        self.sample_count = 0
        self.last_trained_at_ms = 0

    def fit_clean_windows(
        self,
        rows: List[Dict[str, Any]],
        contamination: float = 0.03
    ) -> Dict[str, Any]:
        count = len(rows)
        if count < MIN_ML_SAMPLES:
            return {
                "ml_ready": self.ml_ready,
                "trained": False,
                "sample_count": count,
                "min_samples": MIN_ML_SAMPLES,
                "last_trained_at_ms": self.last_trained_at_ms,
                "reason": f"Need at least {MIN_ML_SAMPLES} clean windows (have {count}).",
            }

        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler

        X = np.array([_extract_feature_vector(r) for r in rows], dtype=np.float64)
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

        safe_contam = min(max(float(contamination), 0.005), 0.25)
        model = IsolationForest(
            n_estimators=100,
            contamination=safe_contam,
            random_state=42,
            n_jobs=1,
        )
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message=".*sklearn.utils.parallel.*", category=UserWarning)
            model.fit(X_scaled)

        self.contamination = safe_contam
        self.scaler = scaler
        self.model = model
        self.ml_ready = True
        self.sample_count = count
        self.last_trained_at_ms = int(time.time() * 1000)

        return {
            "ml_ready": True,
            "trained": True,
            "sample_count": self.sample_count,
            "min_samples": MIN_ML_SAMPLES,
            "last_trained_at_ms": self.last_trained_at_ms,
        }

    def score_window(self, window: Dict[str, Any]) -> Dict[str, Any]:
        if not self.ml_ready or self.scaler is None or self.model is None:
            return {"ml_ready": False, "ml_anomaly": False, "ml_score": 0.0}

        vec = np.array([_extract_feature_vector(window)], dtype=np.float64)
        scaled = self.scaler.transform(vec)
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message=".*sklearn.utils.parallel.*", category=UserWarning)
            decision = float(self.model.decision_function(scaled)[0])
            pred = int(self.model.predict(scaled)[0])

        exponent = max(-30.0, min(30.0, 24.0 * decision))
        ml_score = round(1.0 / (1.0 + math.exp(exponent)), 4)
        ml_anomaly = bool(pred == -1 or ml_score >= 0.72)
        return {
            "ml_ready": True,
            "ml_anomaly": ml_anomaly,
            "ml_score": ml_score,
        }


def run_feedback_tuner(baseline_engine: Any, mode: Optional[str] = None) -> Dict[str, Any]:
    """Adjusts EWMA alpha and Z-score threshold from analyst FALSE_POSITIVE vs RESOLVED feedback."""
    db_mode = mode or "live"
    conn = get_connection(db_mode=db_mode)
    try:
        fp_stats = fetch_false_positive_stats(conn=conn)
        fp_count = int(fp_stats.get("false_positive_count", 0))
        resolved_row = conn.execute(
            "SELECT COUNT(incident_id) AS cnt FROM incidents WHERE status = 'RESOLVED';"
        ).fetchone()
        resolved_count = int(resolved_row["cnt"] or 0) if resolved_row else 0

        params = db_get_adaptive_params(mode=db_mode, conn=conn)
        curr_alpha = float(params.get("ewma_alpha", 0.9))
        curr_z = float(params.get("z_threshold", 3.5))
        total_reviewed = fp_count + resolved_count
        fp_rate = round(fp_count / max(1, total_reviewed), 4)

        new_alpha = curr_alpha
        new_z = curr_z
        rationale = "No parameter adjustment required."

        if total_reviewed >= 3:
            if fp_rate > 0.25:
                new_z = min(Z_MAX, round(curr_z + 0.15, 2))
                new_alpha = min(0.96, round(curr_alpha + 0.01, 2))
                rationale = (
                    f"High false-positive rate ({fp_rate:.2f} across {total_reviewed} reviewed incidents); "
                    f"raised z_threshold {curr_z}->{new_z} and ewma_alpha {curr_alpha}->{new_alpha}."
                )
            elif fp_rate < 0.05 and resolved_count >= 5:
                new_z = max(2.8, round(curr_z - 0.05, 2))
                rationale = (
                    f"Low false-positive rate ({fp_rate:.2f} with {resolved_count} resolved incidents); "
                    f"tightened z_threshold {curr_z}->{new_z}."
                )

        changed = (new_alpha != curr_alpha) or (new_z != curr_z)
        if changed:
            now_ms = int(time.time() * 1000)
            baseline_engine.update_parameters(alpha=new_alpha, z_threshold=new_z)
            updated_params = dict(params)
            updated_params["ewma_alpha"] = new_alpha
            updated_params["z_threshold"] = new_z
            updated_params["last_calibration_source"] = "feedback_tuner"
            updated_params["last_calibration_reason"] = rationale
            updated_params["updated_at_ms"] = now_ms
            db_save_adaptive_params(updated_params, mode=db_mode, conn=conn)
            db_insert_calibration_log(
                source="feedback_tuner",
                prev_alpha=curr_alpha,
                new_alpha=new_alpha,
                prev_z=curr_z,
                new_z=new_z,
                fp_rate=fp_rate,
                sample_count=int(params.get("ml_sample_count", 0)),
                rationale=rationale,
                created_at_ms=now_ms,
                mode=db_mode,
                conn=conn,
            )

        return {
            "adjusted": changed,
            "fp_count": fp_count,
            "resolved_count": resolved_count,
            "fp_rate": fp_rate,
            "ewma_alpha": new_alpha,
            "z_threshold": new_z,
            "rationale": rationale,
        }
    finally:
        conn.close()
