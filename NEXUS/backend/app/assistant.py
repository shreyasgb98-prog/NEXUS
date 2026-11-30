import asyncio
import logging
import os
import re
import json
import time
import httpx
from typing import Dict, Any, List, Optional, Tuple, AsyncGenerator, Set

logger = logging.getLogger(__name__)
from .database import (
    get_connection,
    db_get_alerts,
    db_get_window,
    db_compare_detectors,
    db_get_baseline,
    db_link_health,
    db_get_incident_summary,
    db_get_ai_config,
    db_get_encrypted_ai_key,
    query_recent_incidents as db_query_recent_incidents
)
from .ai_vault import decrypt_api_key
from .incident_manager import (
    map_reason_code_to_signature,
    categorize_rssi_proximity,
    is_mac_randomized,
    identify_hardware_profile,
    generate_remediation_advisory
)
from .config import (
    OLLAMA_DEFAULT_URL,
    OLLAMA_DEFAULT_MODEL,
    DEFAULT_LLM_TIMEOUT_SEC,
    GEMINI_DEFAULT_MODEL,
    CLAUDE_DEFAULT_MODEL,
    OPENAI_DEFAULT_MODEL,
)

SYSTEM_PROMPT = (
    "You are NEXUS AI Defensive Assistant, an embedded wireless security telemetry analyzer. "
    "Ground all reported telemetry in the provided structured database JSON: cite exact window_id, "
    "event_id, and incident_id values, and never invent IDs, packet counts, Z-scores, MAC addresses, "
    "or timestamps not present in the JSON. "
    "You may provide clear, human-readable RF/802.11/BLE technical explanations of why an observed "
    "pattern occurs (for example, mobile Wi-Fi scanning triggering Probe Requests alongside OS BLE "
    "background bursts) and practical triage guidance (such as recommending marking an incident "
    "FALSE_POSITIVE and retraining or tuning EWMA if the operator confirms benign activity)."
)

PROVIDER_FALLBACK_MODELS: Dict[str, List[str]] = {
    "gemini": [
        "gemini-3.8-flash",
        "gemini-3.5-flash-lite",
        "gemini-4-hydrogen",
    ],
    "claude": [
        "claude-sonnet-4-20250514",
        "claude-3-5-haiku-latest",
        "claude-opus-4-20250514",
    ],
    "openai": [
        "gpt-4o-mini",
        "gpt-4o",
        "gpt-4.1-mini",
        "gpt-4.1",
    ],
    "ollama": [OLLAMA_DEFAULT_MODEL],
}

RETIRED_GEMINI_MODELS = {"gemini-2.5-flash", "gemini-2.5-pro"}


def _resolve_gemini_model(model_name: Optional[str]) -> str:
    cleaned = (model_name or "").strip()
    if not cleaned or cleaned in RETIRED_GEMINI_MODELS:
        return GEMINI_DEFAULT_MODEL
    return cleaned

ALLOWED_SAFE_ACTIONS = {
    "focus_scan_channel",
    "retrain_ml",
    "acknowledge_incident",
    "mark_false_positive",
}


def _resolve_assistant_db_mode(mode: Optional[str] = None) -> str:
    if mode and "sim" in str(mode).lower():
        return "sim"
    return "live"


def execute_safe_action(
    action: str,
    params: Optional[Dict[str, Any]] = None,
    mode: Optional[str] = None,
    baseline_engine: Any = None,
    serial_manager: Any = None,
    ml_models: Optional[Dict[str, Any]] = None,
    incident_manager: Any = None,
) -> Dict[str, Any]:
    if action not in ALLOWED_SAFE_ACTIONS:
        raise ValueError(f"Unsupported safe action: {action}")

    p = params or {}
    db_mode_key = _resolve_assistant_db_mode(mode)

    if action == "focus_scan_channel":
        raw_ch = p.get("channel", p.get("primary_ch"))
        try:
            ch = int(raw_ch)
        except (TypeError, ValueError):
            raise ValueError("Channel must be an integer between 1 and 13.")
        if not (1 <= ch <= 13):
            raise ValueError("Channel must be an integer between 1 and 13.")

        dispatched = False
        if baseline_engine is not None:
            baseline_engine.set_manual_primary_channel(ch)
            plan = baseline_engine.get_optimal_scan_plan()
            if serial_manager is not None and getattr(serial_manager, "connected", False):
                try:
                    serial_manager.send_command(json.dumps(plan))
                    dispatched = True
                except Exception:
                    dispatched = False
        return {
            "ok": True,
            "action": action,
            "detail": f"Focused ESP32-S3 primary scan on channel {ch}" + (" (dispatched to UART)." if dispatched else "."),
        }

    if action == "retrain_ml":
        from .adaptive_ml import AdaptiveRFModel
        from .database import db_fetch_clean_training_windows, db_get_adaptive_params, db_save_adaptive_params

        conn = get_connection(db_mode=db_mode_key)
        try:
            clean_rows = db_fetch_clean_training_windows(limit=500, mode=db_mode_key, conn=conn)
            target_model = (ml_models or {}).get(db_mode_key) or AdaptiveRFModel()
            fit_res = target_model.fit_clean_windows(clean_rows)
            if fit_res.get("trained"):
                cfg = db_get_adaptive_params(mode=db_mode_key, conn=conn)
                cfg["ml_sample_count"] = fit_res["sample_count"]
                cfg["last_trained_at_ms"] = fit_res["last_trained_at_ms"]
                db_save_adaptive_params(cfg, mode=db_mode_key, conn=conn)
                return {
                    "ok": True,
                    "action": action,
                    "detail": f"Retrained IsolationForest ({db_mode_key}) on {fit_res['sample_count']} clean windows.",
                }
            return {
                "ok": True,
                "action": action,
                "detail": fit_res.get("reason", "Insufficient clean windows for ML retraining."),
            }
        finally:
            conn.close()

    raw_ids = p.get("incident_ids")
    target_ids: List[str] = []
    if isinstance(raw_ids, list):
        target_ids = [str(i).strip() for i in raw_ids if str(i).strip()]
    if not target_ids:
        single_id = str(p.get("incident_id") or "").strip()
        if single_id:
            target_ids = [single_id]
    if not target_ids:
        raise ValueError("incident_id or incident_ids is required for incident status actions.")

    new_status = "ACKNOWLEDGED" if action == "acknowledge_incident" else "FALSE_POSITIVE"
    updated_ids: List[str] = []
    conn = get_connection(db_mode=db_mode_key)
    try:
        for inc_id in target_ids:
            if incident_manager is not None:
                ok = incident_manager.update_status(
                    incident_id=inc_id,
                    new_status=new_status,
                    note=f"Updated via Ask NEXUS safe action ({action}).",
                    baseline_engine=baseline_engine,
                    conn=conn,
                )
            else:
                from .database import update_incident_status
                ok = update_incident_status(
                    incident_id=inc_id,
                    new_status=new_status,
                    note=f"Updated via Ask NEXUS safe action ({action}).",
                    epoch_ms=int(time.time() * 1000),
                    conn=conn,
                )
            if ok:
                updated_ids.append(inc_id)
    finally:
        conn.close()

    if not updated_ids:
        raise ValueError(f"Incident {', '.join(target_ids)} not found in {db_mode_key} database.")

    if new_status == "FALSE_POSITIVE" and baseline_engine is not None:
        from .adaptive_ml import run_feedback_tuner
        run_feedback_tuner(baseline_engine, mode=db_mode_key)

    detail = (
        f"Updated incident {updated_ids[0]} to {new_status} ({db_mode_key})."
        if len(updated_ids) == 1
        else f"Updated {len(updated_ids)} incidents ({', '.join(updated_ids)}) to {new_status} ({db_mode_key})."
    )
    return {
        "ok": True,
        "action": action,
        "detail": detail,
    }

class AskNexusAssistant:
    """Deterministic routing assistant with anti-hallucination numeric validation and Ollama streaming."""

    def __init__(self, ollama_url: str = OLLAMA_DEFAULT_URL, model: str = OLLAMA_DEFAULT_MODEL):
        self.ollama_url = ollama_url
        self.model = model
        self.timeout_sec = DEFAULT_LLM_TIMEOUT_SEC
        self._ollama_reachable_cached: Optional[bool] = None
        self._local_http_client: Optional[httpx.AsyncClient] = None
        self._local_http_client_loop: Optional[Any] = None
        self._cloud_http_client: Optional[httpx.AsyncClient] = None
        self._cloud_http_client_loop: Optional[Any] = None

    def _get_local_http_client(self) -> httpx.AsyncClient:
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        if (
            self._local_http_client is None
            or getattr(self._local_http_client, "is_closed", False)
            or (running_loop is not None and self._local_http_client_loop is not None and self._local_http_client_loop is not running_loop)
        ):
            self._local_http_client = httpx.AsyncClient(
                trust_env=False,
                timeout=httpx.Timeout(6.0, connect=2.0),
                limits=httpx.Limits(max_keepalive_connections=4, max_connections=10),
            )
            self._local_http_client_loop = running_loop
        elif running_loop is not None and self._local_http_client_loop is None:
            self._local_http_client_loop = running_loop
        return self._local_http_client

    async def _reset_local_http_client(self) -> None:
        old = self._local_http_client
        self._local_http_client = None
        self._local_http_client_loop = None
        if old is not None and not getattr(old, "is_closed", False):
            try:
                asyncio.create_task(old.aclose())
            except Exception:
                pass

    def _get_cloud_http_client(self) -> httpx.AsyncClient:
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        if (
            self._cloud_http_client is None
            or getattr(self._cloud_http_client, "is_closed", False)
            or (running_loop is not None and self._cloud_http_client_loop is not None and self._cloud_http_client_loop is not running_loop)
        ):
            self._cloud_http_client = httpx.AsyncClient(
                trust_env=False,
                timeout=httpx.Timeout(8.0, connect=3.0),
                limits=httpx.Limits(max_keepalive_connections=6, max_connections=12),
            )
            self._cloud_http_client_loop = running_loop
        elif running_loop is not None and self._cloud_http_client_loop is None:
            self._cloud_http_client_loop = running_loop
        return self._cloud_http_client

    def _normalize_local_url(self, url: str) -> str:
        return re.sub(r"://localhost\b", "://127.0.0.1", str(url or "").strip(), flags=re.IGNORECASE)

    async def is_ollama_reachable(self, url: Optional[str] = None) -> bool:
        """Probes local Ollama instance reachability and pre-warms connection cache."""
        target_url = self._normalize_local_url(url or self.ollama_url)
        if not target_url or target_url.lower() in ("offline", "none", "disabled", ""):
            self._ollama_reachable_cached = False
            return False
        for attempt in range(2):
            try:
                client = self._get_local_http_client()
                resp = await asyncio.wait_for(
                    client.get(f"{target_url.rstrip('/')}/api/tags", timeout=2.5),
                    timeout=3.0,
                )
                is_up = bool(resp.status_code == 200)
                self._ollama_reachable_cached = is_up
                return is_up
            except (httpx.ConnectError, httpx.RemoteProtocolError):
                if attempt == 0:
                    await self._reset_local_http_client()
                    continue
                self._ollama_reachable_cached = False
                return False
            except Exception:
                self._ollama_reachable_cached = False
                return False
        self._ollama_reachable_cached = False
        return False

    # -------------------------------------------------------------------------
    # Fixed Query Tools (Deterministic Pure SQL Execution)
    # -------------------------------------------------------------------------

    def tool_get_alerts(self, time_range_seconds: int = 3600, alert_type: Optional[str] = None, conn: Any = None) -> List[Dict[str, Any]]:
        return db_get_alerts(time_range_seconds=time_range_seconds, alert_type=alert_type, conn=conn)

    def tool_get_window(self, window_id: int, conn: Any = None) -> Optional[Dict[str, Any]]:
        return db_get_window(window_id=window_id, conn=conn)

    def tool_compare_detectors(self, conn: Any = None) -> Dict[str, Any]:
        return db_compare_detectors(conn=conn)

    def tool_get_baseline(self, feature: str = "deauth", conn: Any = None) -> Optional[Dict[str, Any]]:
        return db_get_baseline(feature=feature, conn=conn)

    def tool_link_health(self, conn: Any = None) -> Dict[str, Any]:
        return db_link_health(conn=conn)

    def tool_get_incident_summary(self, incident_id: Optional[str] = None, conn: Any = None) -> Dict[str, Any]:
        return db_get_incident_summary(incident_id=incident_id, conn=conn)

    def query_recent_incidents(self, limit: int = 5, conn: Any = None) -> List[Dict[str, Any]]:
        return db_query_recent_incidents(limit=limit, conn=conn)

    # -------------------------------------------------------------------------
    # Deterministic Intent & Keyword Query Router
    # -------------------------------------------------------------------------

    def route_query(
        self,
        message: str,
        selected_incident_id: Optional[str] = None,
        selected_incident_ids: Optional[List[str]] = None,
        mode: Optional[str] = None
    ) -> Tuple[str, Dict[str, Any]]:
        text = message.lower().strip()
        db_mode_key = _resolve_assistant_db_mode(mode)
        explicit_inc_match = re.search(r"\b(inc-[a-z0-9_\-]+)\b", text)
        explicit_inc_id = explicit_inc_match.group(1).upper() if explicit_inc_match else None

        target_ids: List[str] = []
        for raw_id in ([selected_incident_id] if selected_incident_id else []) + list(selected_incident_ids or []):
            norm_id = str(raw_id or "").strip().upper()
            if norm_id and norm_id not in target_ids:
                target_ids.append(norm_id)

        scoped_inc_id = explicit_inc_id or (target_ids[0] if len(target_ids) == 1 else None)

        conn = get_connection(db_mode=db_mode_key)
        try:
            if len(target_ids) > 1 and not explicit_inc_id:
                summaries = [self.tool_get_incident_summary(inc_id, conn=conn) for inc_id in target_ids[:5]]
                return "multi_incident_analysis", {
                    "incident_count": len(summaries),
                    "incidents": summaries,
                }
            # 1. Why was the last alert raised?
            if re.search(r"\b(why|last alert|recent alert|alert raised|what triggered|explain)\b", text):
                if scoped_inc_id:
                    inc_summary = self.tool_get_incident_summary(scoped_inc_id, conn=conn)
                    return "incident_lookup", {"incident_id": scoped_inc_id, "data": inc_summary}
                alerts = self.tool_get_alerts(time_range_seconds=300, conn=conn)
                incidents = self.query_recent_incidents(limit=5, conn=conn)
                inc_summary = self.tool_get_incident_summary(conn=conn)
                return "alerts_and_incident", {
                    "recent_alerts_300s": alerts[:5],
                    "recent_incidents": incidents,
                    "incident_status": inc_summary
                }

            # 2. Detector comparison / missed attacks
            if re.search(r"\b(missed|compare|detector|detectors|f1|precision|recall|benchmark)\b", text):
                comparison = self.tool_compare_detectors(conn=conn)
                return "detector_comparison", comparison

            # 3. Baseline questions (deauth, mgmt, ble, rogue)
            feat_match = re.search(r"\b(deauth|mgmt|management|ble|bluetooth|rogue|twin)\b", text)
            if re.search(r"\b(normal|baseline|rate|z-score|z_score|mean|variance|threshold)\b", text) and feat_match:
                raw_feat = feat_match.group(1)
                feat = "deauth"
                if raw_feat in ("mgmt", "management"):
                    feat = "mgmt"
                elif raw_feat in ("ble", "bluetooth"):
                    feat = "ble"
                elif raw_feat in ("rogue", "twin"):
                    feat = "rogue"

                baseline = self.tool_get_baseline(feat, conn=conn)
                health = self.tool_link_health(conn=conn)
                last_win_id = health.get("last_window_id", 1)
                window_data = self.tool_get_window(last_win_id, conn=conn) if last_win_id else None
                return "baseline_and_window", {
                    "feature": feat,
                    "baseline": baseline,
                    "latest_window": window_data
                }

            # 4. Link health / serial port status
            if re.search(r"\b(link|health|serial|buffer|overflow|dropped|dropped frames|connection|port)\b", text):
                health = self.tool_link_health(conn=conn)
                return "link_health", health

            # 5. Specific window lookup (e.g., "window 42", "window #15")
            win_match = re.search(r"\bwindow\s*(?:#|id)?\s*(\d+)\b", text)
            if win_match:
                win_id = int(win_match.group(1))
                window_data = self.tool_get_window(win_id, conn=conn)
                return "window_lookup", {"window_id": win_id, "data": window_data}

            # 6. 802.11w / Mitigation & Remediation inquiry
            if re.search(r"\b(802\.11w|pmf|mitigat|remediat|countermeasure|prevent|recommendation|wpa3|how to stop|how can we prevent)\b", text):
                inc_data = self.tool_get_incident_summary(scoped_inc_id, conn=conn)
                return "remediation_advisory", inc_data

            # 7. OUI Hardware Profile & MAC Randomization inquiry
            if re.search(r"\b(hardware|oui|device type|randomiz|spoofed laa|vendor|chipset|rig|pwnagotchi|alfa|espressif|what device)\b", text):
                inc_data = self.tool_get_incident_summary(scoped_inc_id, conn=conn)
                return "hardware_profile", inc_data

            # 8. Packet injection metrics inquiry
            if re.search(r"\b(injection|inject|packet injection|injection rate|injection metric)\b", text):
                inc_data = self.tool_get_incident_summary(scoped_inc_id, conn=conn)
                return "injection_metrics", inc_data

            # 9. Attacker proximity query
            if re.search(r"\b(how close|proximity|distance|how near|physical proximity)\b", text):
                inc_data = self.tool_get_incident_summary(scoped_inc_id, conn=conn)
                return "attacker_proximity", inc_data

            # 10. Reason code inquiry
            if re.search(r"\b(reason code|deauth reason|disassociation reason|reason was observed|what reason)\b", text):
                inc_data = self.tool_get_incident_summary(scoped_inc_id, conn=conn)
                code_match = re.search(r"\breason\s*(?:code)?\s*(\d+)\b", text)
                explicit_code = int(code_match.group(1)) if code_match else None
                return "reason_code_inquiry", {
                    "incident_summary": inc_data,
                    "explicit_code": explicit_code
                }

            # 11. Attacker attribution query
            if re.search(r"\b(who (?:was|is) attacking|who attacked|who was the attacker|who is the attacker|attacker identity|attacker mac|adversary attribution|culprit)\b", text):
                specific_id = scoped_inc_id
                if not specific_id:
                    num_match = re.search(r"\bincident\s*(?:#|id)?\s*([a-zA-Z0-9_\-]+)\b", text)
                    if num_match:
                        cand = num_match.group(1).strip()
                        if cand.upper().startswith("INC-"):
                            specific_id = cand.upper()
                        elif cand.isdigit():
                            recent_incidents = self.query_recent_incidents(limit=10, conn=conn)
                            idx = int(cand) - 1
                            if 0 <= idx < len(recent_incidents):
                                specific_id = recent_incidents[idx].get("incident_id") or recent_incidents[idx].get("id")

                inc_data = self.tool_get_incident_summary(specific_id, conn=conn)
                return "attacker_attribution", inc_data

            # 12. Specific or selected incident lookup
            if scoped_inc_id:
                inc_data = self.tool_get_incident_summary(scoped_inc_id, conn=conn)
                return "incident_lookup", {"incident_id": scoped_inc_id, "data": inc_data}

            # 13. Time range alert history
            if re.search(r"\b(hour|past hour|last hour|what happened|history|events)\b", text):
                alerts = self.tool_get_alerts(time_range_seconds=3600, conn=conn)
                return "hourly_alerts", {"time_range_seconds": 3600, "alert_count": len(alerts), "alerts": alerts[:10]}

            # Default fallback: combined recent state
            health = self.tool_link_health(conn=conn)
            alerts = self.tool_get_alerts(time_range_seconds=600, conn=conn)
            return "general_status", {
                "link_status": health.get("status"),
                "recent_alerts_count": len(alerts),
                "recent_alerts": alerts[:3]
            }
        finally:
            conn.close()

    # -------------------------------------------------------------------------
    # Anti-Hallucination Numeric Verification
    # -------------------------------------------------------------------------

    def _extract_all_numbers(self, obj: Any) -> Set[str]:
        numbers: Set[str] = set()
        if isinstance(obj, (int, float)):
            abs_val = abs(obj)
            numbers.add(f"{obj}")
            numbers.add(f"{abs_val}")
            numbers.add(f"-{abs_val}")
            if isinstance(obj, float):
                numbers.add(f"{obj:.1f}")
                numbers.add(f"{abs_val:.1f}")
                numbers.add(f"-{abs_val:.1f}")
                numbers.add(f"{obj:.2f}")
                numbers.add(f"{abs_val:.2f}")
                numbers.add(f"-{abs_val:.2f}")
                numbers.add(f"{round(obj)}")
                numbers.add(f"{round(abs_val)}")
                numbers.add(f"-{round(abs_val)}")
        elif isinstance(obj, str):
            for match in re.findall(r"-?\b\d+(?:\.\d+)?\b", obj):
                numbers.add(match)
            for match in re.findall(r"\b\d+(?:\.\d+)?\b", obj):
                numbers.add(match)
        elif isinstance(obj, dict):
            for v in obj.values():
                numbers.update(self._extract_all_numbers(v))
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                numbers.update(self._extract_all_numbers(item))
        return numbers

    def verify_numeric_hallucinations(self, generated_text: str, queried_dataset: Dict[str, Any]) -> str:
        valid_numbers = self._extract_all_numbers(queried_dataset)
        # Whitelist standard unit multipliers, small integers, and conventional constants
        whitelist = {"0", "1", "2", "3", "4", "5", "10", "24", "60", "100", "3600", "115200", "2.4", "802.11"}
        valid_numbers.update(whitelist)

        cleaned_text = re.sub(
            r"\b(?:INC|EVT)-\d+-\d+\b|\bT\d{4}(?:\.\d{3})?\b|\b802\.11\b|\b2\.4\b",
            " ",
            generated_text,
        )
        found_in_text = re.findall(r"\b\d+(?:\.\d+)?\b", cleaned_text)
        discrepancies = []
        for num in found_in_text:
            if num not in valid_numbers:
                # Check for float approximation
                try:
                    val = float(num)
                    matched = any(abs(float(vn) - val) < 0.05 for vn in valid_numbers if re.match(r"^-?\d+(?:\.\d+)?$", vn))
                    if not matched:
                        discrepancies.append(num)
                except ValueError:
                    discrepancies.append(num)

        if discrepancies:
            unique_disc = sorted(list(set(discrepancies)))
            correction_note = (
                f"\n\n[Verification Flag: Telemetry records confirm values from SQLite3 database; "
                f"unverified numeric tokens noted: {', '.join(unique_disc[:4])}]"
            )
            return generated_text + correction_note

        return generated_text

    # -------------------------------------------------------------------------
    # Deterministic Offline Summary Generator (Zero LLM Dependency)
    # -------------------------------------------------------------------------

    def generate_deterministic_response(self, intent: str, data: Dict[str, Any]) -> str:
        if intent == "alerts_and_incident":
            recent = data.get("recent_alerts_300s", [])
            recent_incidents = data.get("recent_incidents", [])
            inc_status = data.get("incident_status", {})
            if not recent and not recent_incidents and not inc_status.get("latest_incident"):
                return "No alerts were raised in the last 300 seconds. All monitored RF features remain within baseline thresholds."
            if recent:
                first = recent[0]
                win_id = first.get("window_id") or first.get("window") or 0
                inc_st = inc_status.get("latest_incident", {}).get("status", "OPEN") if inc_status else "OPEN"
                return (
                    f"Alert {first.get('event_id')} was triggered at window {win_id} for {first.get('event_type')} "
                    f"with {first.get('severity', '').upper()} severity (confidence {first.get('confidence', 0.0)}). "
                    f"Explanation: {first.get('explanation', 'Multi-signal variance surge')}. "
                    f"Active incident status: {inc_st}."
                )
            if recent_incidents:
                first_inc = recent_incidents[0]
                inc_id = first_inc.get("id") or first_inc.get("incident_id")
                return (
                    f"Incident {inc_id} was registered for {first_inc.get('primary_type') or first_inc.get('title')} "
                    f"with {first_inc.get('severity', '').upper()} severity (confidence {first_inc.get('confidence', 0.0)}). "
                    f"Status: {first_inc.get('status', 'OPEN')}, event count: {first_inc.get('event_count', 1)}."
                )

        if intent == "detector_comparison":
            counts = data.get("counts", {})
            noise = data.get("noise_suppression_rate_vs_adaptive", 0.0)
            return (
                f"Detector Benchmark Evaluation over {data.get('windows_evaluated', 0)} windows: "
                f"Fixed threshold flagged {counts.get('fixed_detector', 0)} times, "
                f"Adaptive baseline flagged {counts.get('adaptive_detector', 0)} times, and "
                f"NEXUS correlated detector flagged {counts.get('nexus_detector', 0)} times. "
                f"NEXUS noise suppression vs raw adaptive baseline is {round(noise * 100, 1)}%."
            )

        if intent == "baseline_and_window":
            feat = data.get("feature", "deauth")
            b = data.get("baseline") or {}
            w = data.get("latest_window") or {}
            mean = b.get("mean", 0.0)
            sd = b.get("std_dev", 1.0)
            obs = w.get(f"{feat}_count", 0)
            z = w.get(f"z_{feat}", 0.0)
            return (
                f"Baseline for {feat}: EWMA mean = {round(mean, 2)}, std dev = {round(sd, 2)}. "
                f"Latest window {w.get('window_id', 0)} recorded {obs} {feat} frames (z-score = {z}). "
                f"Status: {'Within normal baseline bounds' if abs(z) < 3.5 else 'Elevated above threshold'}."
            )

        if intent == "link_health":
            status = data.get("status", "HEALTHY")
            dropped = data.get("dropped_frames", 0)
            last_win = data.get("last_window_id", 0)
            continuity = data.get("continuity_gaps_detected", 0)
            return (
                f"Serial Link Health: {status}. Last ingested window ID: {last_win}. "
                f"Malformed dropped frames: {dropped}, Buffer overflows: {data.get('rx_buffer_overflows', 0)}, "
                f"Continuity sequence gaps: {continuity}."
            )

        if intent == "window_lookup":
            win_id = data.get("window_id", 0)
            w = data.get("data")
            if not w:
                return f"Window {win_id} not found in local SQLite telemetry database."
            rssi_val = w.get('rssi_mean')
            rssi_str = f"{rssi_val} dBm" if rssi_val is not None else "N/A"
            return (
                f"Window {win_id} Telemetry: Deauth={w.get('deauth_count', 0)}, Mgmt={w.get('mgmt_count', 0)}, "
                f"BLE={w.get('ble_count', 0)}, Rogue={w.get('rogue_count', 0)}, NFC={w.get('nfc_count', 0)}, "
                f"RSSI Mean={rssi_str}. Attack Labelled={w.get('is_attack_labelled', 0)}, "
                f"NEXUS Flag={w.get('flag_nexus', 0)}."
            )

        if intent == "attacker_attribution":
            target = data.get("latest_incident") if (isinstance(data, dict) and "latest_incident" in data) else data
            if not target or not isinstance(target, dict):
                return "No incident attribution record located in database."
            inc_id = target.get("incident_id") or target.get("id") or "UNKNOWN"
            atk_mac = target.get("attacker_mac") or "UNKNOWN"
            target_bssid = target.get("target_bssid") or target.get("target_mac") or "BROADCAST"
            tool_sig = target.get("tool_signature") or "UNKNOWN"

            if (tool_sig == "UNKNOWN" or not tool_sig) and target.get("deauth_reason"):
                tool_sig = map_reason_code_to_signature(int(target.get("deauth_reason")))

            return (
                f"Incident {inc_id} Attacker Attribution: "
                f"Attacker MAC: {atk_mac}, "
                f"Target BSSID: {target_bssid}, "
                f"Tool Signature: {tool_sig}."
            )

        if intent == "attacker_proximity":
            target = data.get("latest_incident") if (isinstance(data, dict) and "latest_incident" in data) else data
            if not target or not isinstance(target, dict):
                return "No proximity telemetry available for the requested incident."
            inc_id = target.get("incident_id") or target.get("id") or "UNKNOWN"
            try:
                rssi = int(target.get("attacker_rssi", 0) or 0)
            except (ValueError, TypeError):
                rssi = 0
            prox_zone = target.get("proximity_zone") or categorize_rssi_proximity(rssi)
            return (
                f"Incident {inc_id} Attacker Proximity: "
                f"Measured RSSI: {rssi} dBm. "
                f"Proximity Category: {prox_zone}."
            )

        if intent == "reason_code_inquiry":
            explicit_code = data.get("explicit_code") if isinstance(data, dict) else None
            target = data.get("incident_summary", {}) if isinstance(data, dict) else {}
            if isinstance(target, dict) and "latest_incident" in target:
                target = target["latest_incident"]

            if explicit_code is not None:
                code = explicit_code
            elif isinstance(target, dict) and target.get("deauth_reason"):
                code = int(target.get("deauth_reason", 0) or 0)
            else:
                code = 0

            sig = map_reason_code_to_signature(code)
            if code in (7, 2, 6):
                assessment = f"Reason Code {code} indicates an automated offensive tool ({sig})."
            elif code in (3, 8):
                assessment = f"Reason Code {code} indicates legitimate client roaming or station transition ({sig})."
            elif code == 1:
                assessment = f"Reason Code 1 represents an unspecified disconnection ({sig}), commonly observed during RF degradation or generic deauth."
            else:
                assessment = f"Reason Code {code} represents standard 802.11 disassociation ({sig})."

            inc_id = target.get("incident_id") or target.get("id") if isinstance(target, dict) else None
            context = f" Observed in incident {inc_id}." if inc_id else ""
            return f"802.11 Reason Code {code} ({sig}).{context} {assessment}"

        if intent == "hardware_profile":
            target = data.get("latest_incident") if (isinstance(data, dict) and "latest_incident" in data) else data
            if not target or not isinstance(target, dict):
                return "No hardware profile telemetry available for the requested incident."
            inc_id = target.get("incident_id") or target.get("id") or "UNKNOWN"
            atk_mac = target.get("attacker_mac") or "UNKNOWN"
            is_rand = is_mac_randomized(atk_mac)
            stored_prof = target.get("hardware_profile")
            if stored_prof and stored_prof != "UNKNOWN":
                hw_prof = stored_prof
            else:
                hw_prof = identify_hardware_profile(atk_mac)
            mac_desc = "Anti-Forensic MAC Randomization (Spoofed LAA)" if is_rand else "Standard Universally Administered Address"
            return (
                f"Incident {inc_id} Hardware Profile: Attacker MAC {atk_mac} ({mac_desc}). "
                f"Identified Hardware OUI Profile: {hw_prof}."
            )

        if intent == "remediation_advisory":
            target = data.get("latest_incident") if (isinstance(data, dict) and "latest_incident" in data) else data
            if not target or not isinstance(target, dict):
                return "MANDATE IEEE 802.11w (PMF / WPA3-SAE) to protect management frames."
            inc_id = target.get("incident_id") or target.get("id") or "UNKNOWN"
            ev_type = target.get("primary_type") or target.get("event_type") or "deauth"
            try:
                reason = int(target.get("deauth_reason", 7) or 7)
            except (ValueError, TypeError):
                reason = 7
            stored_advisory = target.get("remediation_advisory")
            if stored_advisory and stored_advisory != "UNKNOWN":
                advisory = stored_advisory
            else:
                advisory = generate_remediation_advisory(ev_type, reason, bool(reason in (2, 6, 7)))
            return f"Remediation Advisory for Incident {inc_id} ({ev_type}): {advisory}"

        if intent == "injection_metrics":
            target = data.get("latest_incident") if (isinstance(data, dict) and "latest_incident" in data) else data
            if not target or not isinstance(target, dict):
                return "No packet injection telemetry recorded for this interval."
            inc_id = target.get("incident_id") or target.get("id") or "UNKNOWN"
            try:
                reason = int(target.get("deauth_reason", 0) or 0)
            except (ValueError, TypeError):
                reason = 0
            sig = target.get("tool_signature") or map_reason_code_to_signature(reason)
            ev_count = target.get("event_count", 1)
            is_inj = reason in (2, 6, 7) or "aireplay" in sig.lower() or "mdk" in sig.lower()
            inj_status = "CONFIRMED (Adversary frame injection detected)" if is_inj else "STANDARD (No offensive injection signature detected)"
            return (
                f"Incident {inc_id} Packet Injection Metrics: "
                f"Burst volume = {ev_count} events. Observed Reason Code = {reason} ({sig}). "
                f"Packet Injection: {inj_status}."
            )

        if intent == "hourly_alerts":
            cnt = data.get("alert_count", 0)
            return f"In the past 3600 seconds, {cnt} alert events were registered. Monitored link remains operational."

        return f"Telemetry query processed. Current link status: {data.get('link_status', 'HEALTHY')} with {data.get('recent_alerts_count', 0)} recent alerts."

    # -------------------------------------------------------------------------
    # Streaming Chat Generator (Ollama with Deterministic Fallback)
    # -------------------------------------------------------------------------

    def _fallback_rule_based_response(self, text: str) -> Optional[str]:
        return _fallback_rule_based_response(text)

    def generate_compliance_report(self, incidents: List[Dict[str, Any]], baseline: Dict[str, Any]) -> str:
        """
        Generates a formal executive defensive RF compliance and incident audit report in Markdown.
        Uses local Ollama with Llama 3.2 if available, or falls back to a deterministic structured template.
        """
        # 1. Structured prompt for Llama 3.2
        system_prompt = (
            "You are the NEXUS AI Chief Information Security Officer and Lead Defensive Wireless Engineer. "
            "Write a formal 'NEXUS AI - DEFENSIVE RF INCIDENT & COMPLIANCE REPORT' in clean GitHub-flavored Markdown. "
            "STRICT CONSTRAINT: You must adhere strictly to the supplied dataset. Do not invent or fabricate unrecorded "
            "incidents, attacker MACs, reason codes, MITRE IDs, or SHA-256 evidence digests. Cite only facts present in the dataset."
        )
        user_prompt = (
            f"Generate a formal defensive audit report structured into exactly these 6 sections:\n"
            f"1. Executive Summary & Assessment\n"
            f"2. Physical & Spectral Attack Forensics\n"
            f"3. Threat Classification (MITRE ATT&CK Mapping)\n"
            f"4. Statistical Anomaly Verification (EWMA Mean/Variance Deviation)\n"
            f"5. Actionable Countermeasures & Remediation (IEEE 802.11w PMF Guidance)\n"
            f"6. Chain of Custody & Cryptographic Evidence Ledger\n\n"
            f"Baseline Configuration:\n{json.dumps(baseline, indent=2)}\n\n"
            f"Incidents Telemetry Dataset ({len(incidents)} incidents):\n{json.dumps(incidents, indent=2)}"
        )

        url = self.ollama_url
        if url and url.lower() not in ("offline", "none", "disabled", ""):
            try:
                with httpx.Client(timeout=httpx.Timeout(2.0, connect=1.0)) as client:
                    resp = client.post(
                        f"{url.rstrip('/')}/api/generate",
                        json={
                            "model": self.model,
                            "prompt": f"{system_prompt}\n\n{user_prompt}",
                            "stream": False,
                            "options": {
                                "temperature": 0.2
                            }
                        }
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        text = data.get("response", "").strip()
                        if text:
                            return text
            except Exception:
                pass

        # 2. Deterministic offline markdown generation
        gen_time_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        inc_count = len(incidents)

        # Section 1: Executive Summary & Assessment
        if inc_count == 0:
            exec_summary = (
                "During the evaluated operational window, zero security incidents were registered. "
                "All monitored physical and spectral telemetry features (deauthentication frames, management traffic, "
                "BLE advertisements, and rogue access points) remained within calibrated EWMA baseline thresholds. "
                "The wireless medium is categorized as NORMAL with zero uncontained threat vectors."
            )
        else:
            types = list({inc.get("primary_type") or inc.get("event_type", "ANOMALY") for inc in incidents})
            severities = list({inc.get("severity", "MEDIUM") for inc in incidents})
            exec_summary = (
                f"During the evaluated operational window, NEXUS AI recorded and correlated {inc_count} security incident(s). "
                f"Observed threat vectors encompass: {', '.join(types)}. Highest severity recorded: {', '.join(severities)}. "
                "Automated detection engines isolated transmitter hardware anomalies and enforced baseline parameter protection."
            )

        # Section 2: Physical & Spectral Attack Forensics
        forensics_lines = []
        if inc_count == 0:
            forensics_lines.append("No active or historical incident forensics available in local telemetry storage.")
        else:
            forensics_lines.append("| Incident ID | Attacker MAC | Target MAC / BSSID | Reason Code | Proximity Zone | Attacker RSSI | Hardware Profile |")
            forensics_lines.append("|---|---|---|---|---|---|---|")
            for inc in incidents:
                inc_id = inc.get("incident_id") or inc.get("id", "UNKNOWN")
                atk_mac = inc.get("attacker_mac") or "UNKNOWN"
                tgt_mac = inc.get("target_mac") or inc.get("target_bssid") or "BROADCAST"
                code = inc.get("deauth_reason", 0)
                prox = inc.get("proximity_zone", "NONE")
                rssi = f"{inc.get('attacker_rssi', 0)} dBm"
                hw = inc.get("hardware_profile", "UNKNOWN")
                forensics_lines.append(f"| {inc_id} | {atk_mac} | {tgt_mac} | {code} | {prox} | {rssi} | {hw} |")

        # Section 3: Threat Classification (MITRE ATT&CK Mapping)
        mitre_lines = []
        if inc_count == 0:
            mitre_lines.append("No active threats classified against the MITRE ATT&CK framework.")
        else:
            mitre_lines.append("| Incident ID | Event Type | MITRE Technique ID | Technique Name | Tactic |")
            mitre_lines.append("|---|---|---|---|---|")
            from .incident_manager import map_incident_to_mitre
            for inc in incidents:
                inc_id = inc.get("incident_id") or inc.get("id", "UNKNOWN")
                ev_type = inc.get("event_type") or inc.get("primary_type", "ANOMALY")
                m_default = map_incident_to_mitre(ev_type)
                raw_mid = inc.get("mitre_technique_id")
                m_id = raw_mid if (raw_mid and (raw_mid != "T1200" or "HARDWARE" in str(ev_type).upper())) else m_default["technique_id"]
                m_name = inc.get("mitre_technique_name") or m_default["technique_name"]
                m_tactic = inc.get("mitre_tactic") or m_default["tactic"]
                mitre_lines.append(f"| {inc_id} | {ev_type} | {m_id} | {m_name} | {m_tactic} |")

        # Section 4: Statistical Anomaly Verification (EWMA Mean/Variance Deviation)
        alpha = baseline.get("alpha", 0.12)
        z_cutoff = baseline.get("z_cutoff", 3.5)
        stat_lines = [
            f"- **Smoothing Factor (alpha):** {alpha}",
            f"- **Anomaly Decision Threshold:** Z >= {z_cutoff} standard deviations",
            f"- **Baseline Memory Management:** Freeze on Z > {z_cutoff} to prevent adversarial model poisoning."
        ]
        feats = baseline.get("features", {})
        if feats:
            stat_lines.append("\n**Learned Feature Statistics:**")
            for f_name, f_data in feats.items():
                stat_lines.append(f"- Feature `{f_name}`: Moving Mean = {f_data.get('mean', 0.0)}, Std Dev = {f_data.get('std_dev', 1.0)}")

        # Section 5: Actionable Countermeasures & Remediation (IEEE 802.11w PMF Guidance)
        remediation_lines = [
            "1. **MANDATE IEEE 802.11w Protected Management Frames (PMF / WPA3-SAE):**",
            "   Enforce PMF across all managed wireless infrastructure. Protected Management Frames append an AES-128 CMAC (BIP) "
            "to broadcast deauthentication and disassociation frames, causing client station PHY/MAC layers to discard spoofed frames.",
            "2. **Deploy IEEE 802.1X EAP-TLS with Root Certificate Pinning:**",
            "   Eliminate preshared keys (WPA2-PSK) to neutralize rogue access points and evil-twin RADIUS proxies.",
            "3. **Enforce Peripheral BLE Observation Limits:**",
            "   Apply sliding-window advertising rate limits and dynamic IRK address rotation on Bluetooth controllers."
        ]

        # Section 6: Chain of Custody & Cryptographic Evidence Ledger
        ledger_lines = []
        if inc_count == 0:
            ledger_lines.append("Cryptographic ledger contains no active incident records for this interval.")
        else:
            ledger_lines.append("| Incident ID | Event Type | Attacker MAC | Reason Code | MITRE Technique | SHA-256 Evidence Digest |")
            ledger_lines.append("|---|---|---|---|---|---|")
            from .incident_manager import map_incident_to_mitre
            for inc in incidents:
                inc_id = inc.get("incident_id") or inc.get("id", "UNKNOWN")
                ev_type = inc.get("event_type") or inc.get("primary_type", "ANOMALY")
                atk_mac = inc.get("attacker_mac") or "UNKNOWN"
                code = inc.get("deauth_reason", 0)
                raw_mid = inc.get("mitre_technique_id")
                m_id = raw_mid if (raw_mid and (raw_mid != "T1200" or "HARDWARE" in str(ev_type).upper())) else map_incident_to_mitre(ev_type)["technique_id"]
                h = inc.get("evidence_hash") or "N/A"
                ledger_lines.append(f"| {inc_id} | {ev_type} | {atk_mac} | {code} | {m_id} | `{h}` |")

        report = f"""# NEXUS AI - DEFENSIVE RF INCIDENT & COMPLIANCE REPORT

**Generated:** {gen_time_str}  
**Classification:** TLP:AMBER - STRICT INTERNAL AUDIT USE  
**Total Incidents Evaluated:** {inc_count}  

---

## 1. Executive Summary & Assessment
{exec_summary}

---

## 2. Physical & Spectral Attack Forensics
{chr(10).join(forensics_lines)}

---

## 3. Threat Classification (MITRE ATT&CK Mapping)
{chr(10).join(mitre_lines)}

---

## 4. Statistical Anomaly Verification (EWMA Mean/Variance Deviation)
{chr(10).join(stat_lines)}

---

## 5. Actionable Countermeasures & Remediation (IEEE 802.11w PMF Guidance)
{chr(10).join(remediation_lines)}

---

## 6. Chain of Custody & Cryptographic Evidence Ledger
{chr(10).join(ledger_lines)}
"""
        return report.strip()

    def generate_chat(
        self,
        message: str,
        history: Optional[List[Dict[str, str]]] = None,
        ollama_url: Optional[str] = None,
        model: Optional[str] = None
    ) -> str:
        fallback_text = self._fallback_rule_based_response(message)
        if fallback_text:
            return fallback_text
        intent, queried_data = self.route_query(message)
        return self.generate_deterministic_response(intent, queried_data)

    def _default_model_for_provider(self, provider: str) -> str:
        p = (provider or "ollama").strip().lower()
        if p == "gemini":
            return GEMINI_DEFAULT_MODEL
        if p == "claude":
            return CLAUDE_DEFAULT_MODEL
        if p == "openai":
            return OPENAI_DEFAULT_MODEL
        return self.model

    def _resolve_provider_key(self, provider: str) -> Optional[str]:
        p = (provider or "").strip().lower()
        if p not in ("gemini", "claude", "openai"):
            return None
        try:
            enc = db_get_encrypted_ai_key(p)
            if enc:
                return decrypt_api_key(enc)
        except Exception:
            pass
        env_map = {
            "gemini": "NEXUS_GEMINI_API_KEY",
            "claude": "NEXUS_CLAUDE_API_KEY",
            "openai": "NEXUS_OPENAI_API_KEY",
        }
        env_val = os.getenv(env_map[p], "").strip()
        return env_val or None

    async def _stream_online_provider(
        self,
        provider: str,
        chosen_model: str,
        api_key: str,
        prompt_content: str
    ) -> AsyncGenerator[str, None]:
        client = self._get_cloud_http_client()
        if provider == "gemini":
            endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{chosen_model}:streamGenerateContent?alt=sse"
            headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}
            gen_cfg: Dict[str, Any] = {"temperature": 0.1, "maxOutputTokens": 1024}
            if "2.5" in chosen_model:
                gen_cfg["thinkingConfig"] = {"thinkingBudget": 0}
            body = {
                "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                "contents": [{"role": "user", "parts": [{"text": prompt_content}]}],
                "generationConfig": gen_cfg,
            }
            async with client.stream("POST", endpoint, headers=headers, json=body) as resp:
                if resp.status_code != 200:
                    err_body = (await resp.aread()).decode("utf-8", errors="replace")[:200]
                    raise RuntimeError(f"Gemini HTTP {resp.status_code}: {err_body}")
                async for line in resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    try:
                        chunk = json.loads(raw)
                        parts = chunk.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                        for part in parts:
                            txt = part.get("text", "")
                            if txt:
                                yield txt
                    except Exception:
                        continue
        elif provider == "claude":
            endpoint = "https://api.anthropic.com/v1/messages"
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            }
            body = {
                "model": chosen_model,
                "max_tokens": 400,
                "temperature": 0.1,
                "system": SYSTEM_PROMPT,
                "messages": [{"role": "user", "content": prompt_content}],
                "stream": True,
            }
            async with client.stream("POST", endpoint, headers=headers, json=body) as resp:
                if resp.status_code != 200:
                    raise RuntimeError(f"Claude HTTP {resp.status_code}")
                async for line in resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    try:
                        chunk = json.loads(raw)
                        if chunk.get("type") == "content_block_delta":
                            txt = chunk.get("delta", {}).get("text", "")
                            if txt:
                                yield txt
                    except Exception:
                        continue
        elif provider == "openai":
            endpoint = "https://api.openai.com/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            body = {
                "model": chosen_model,
                "temperature": 0.1,
                "max_tokens": 400,
                "stream": True,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt_content},
                ],
            }
            async with client.stream("POST", endpoint, headers=headers, json=body) as resp:
                if resp.status_code != 200:
                    raise RuntimeError(f"OpenAI HTTP {resp.status_code}")
                async for line in resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    try:
                        chunk = json.loads(raw)
                        txt = chunk.get("choices", [{}])[0].get("delta", {}).get("content", "")
                        if txt:
                            yield txt
                    except Exception:
                        continue

    async def test_provider_connection(
        self,
        provider: str,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        ollama_url: Optional[str] = None
    ) -> Dict[str, Any]:
        p = (provider or "ollama").strip().lower()
        chosen_model = (model or self._default_model_for_provider(p)).strip()
        if p == "gemini":
            chosen_model = _resolve_gemini_model(chosen_model)
        if p == "ollama":
            raw_url = self._normalize_local_url(ollama_url or self.ollama_url or "")
            if not raw_url:
                return {"available": False, "status": "offline", "provider": "ollama", "error": "No Ollama URL provided."}
            try:
                t0 = time.perf_counter()
                async with httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(3.5, connect=1.5)) as probe_client:
                    resp = await asyncio.wait_for(
                        probe_client.get(f"{raw_url.rstrip('/')}/api/tags"),
                        timeout=4.0,
                    )
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                if resp.status_code == 200:
                    data = resp.json()
                    models = [
                        str(m.get("name") or m.get("model"))
                        for m in data.get("models", [])
                        if isinstance(m, dict) and (m.get("name") or m.get("model"))
                    ]
                    model_found = any(
                        m == chosen_model or m.split(":")[0] == chosen_model.split(":")[0]
                        for m in models
                    )
                    return {
                        "available": True,
                        "status": "online",
                        "provider": "ollama",
                        "endpoint": raw_url,
                        "model": chosen_model,
                        "model_found": model_found,
                        "latency_ms": elapsed_ms,
                        "models": models,
                    }
                return {"available": False, "status": "offline", "provider": "ollama", "error": f"HTTP {resp.status_code}"}
            except Exception as exc:
                err_msg = str(exc).strip() or type(exc).__name__
                return {"available": False, "status": "offline", "provider": "ollama", "error": err_msg}

        if p not in ("gemini", "claude", "openai"):
            return {"available": False, "status": "error", "provider": p, "error": f"Unsupported provider: {p}"}

        key_to_use = (api_key or "").strip() or self._resolve_provider_key(p)
        if not key_to_use:
            return {"available": False, "status": "unconfigured", "provider": p, "error": "No API key configured."}

        try:
            t0 = time.perf_counter()
            client = self._get_cloud_http_client()
            if p == "gemini":
                coro = client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{chosen_model}:generateContent",
                    headers={"x-goog-api-key": key_to_use, "Content-Type": "application/json"},
                    json={
                        "contents": [{"role": "user", "parts": [{"text": "ping"}]}],
                        "generationConfig": {"maxOutputTokens": 1},
                    },
                )
            elif p == "claude":
                coro = client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": key_to_use,
                        "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": chosen_model,
                        "max_tokens": 1,
                        "messages": [{"role": "user", "content": "ping"}],
                    },
                )
            else:
                coro = client.get(
                    f"https://api.openai.com/v1/models/{chosen_model}",
                    headers={"Authorization": f"Bearer {key_to_use}"},
                )
            resp = await asyncio.wait_for(coro, timeout=6.0)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            if resp.status_code == 200:
                return {
                    "available": True,
                    "status": "online",
                    "provider": p,
                    "model": chosen_model,
                    "latency_ms": elapsed_ms,
                }
            return {
                "available": False,
                "status": "offline",
                "provider": p,
                "model": chosen_model,
                "error": f"HTTP {resp.status_code}: {resp.text[:200]}",
            }
        except Exception as exc:
            err_msg = str(exc).strip() or type(exc).__name__
            return {"available": False, "status": "offline", "provider": p, "model": chosen_model, "error": err_msg}

    async def list_provider_models(
        self,
        provider: Optional[str] = None,
        ollama_url: Optional[str] = None
    ) -> Dict[str, Any]:
        try:
            ai_cfg = await asyncio.to_thread(db_get_ai_config)
        except Exception:
            ai_cfg = {}

        p = (provider or ai_cfg.get("active_provider") or "ollama").strip().lower()
        fallback = list(PROVIDER_FALLBACK_MODELS.get(p, []))

        if p == "ollama":
            raw_url = self._normalize_local_url(ollama_url or ai_cfg.get("ollama_url") or self.ollama_url or "")
            if not raw_url:
                return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": "No Ollama URL configured."}
            try:
                async with httpx.AsyncClient(timeout=httpx.Timeout(3.0, connect=0.8)) as client:
                    resp = await client.get(f"{raw_url.rstrip('/')}/api/tags")
                if resp.status_code != 200:
                    return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": f"HTTP {resp.status_code}"}
                data = resp.json()
                models = sorted({str(m["name"]) for m in data.get("models", []) if isinstance(m, dict) and m.get("name")})
                if not models:
                    return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": "No models returned by Ollama."}
                return {"ok": True, "provider": p, "models": models, "source": "live", "error": None}
            except Exception as exc:
                return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": str(exc)}

        if p not in ("gemini", "claude", "openai"):
            return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": f"Unsupported provider: {p}"}

        key = self._resolve_provider_key(p)
        if not key:
            return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": "No API key configured."}

        try:
            client = self._get_cloud_http_client()
            if p == "gemini":
                resp = await client.get(
                    "https://generativelanguage.googleapis.com/v1beta/models",
                    headers={"x-goog-api-key": key},
                )
                if resp.status_code != 200:
                    return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": f"HTTP {resp.status_code}"}
                data = resp.json()
                models = sorted({
                    str(m["name"]).removeprefix("models/")
                    for m in data.get("models", [])
                    if isinstance(m, dict)
                    and m.get("name")
                    and "generateContent" in m.get("supportedGenerationMethods", [])
                })
            elif p == "claude":
                resp = await client.get(
                    "https://api.anthropic.com/v1/models",
                    headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                )
                if resp.status_code != 200:
                    return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": f"HTTP {resp.status_code}"}
                data = resp.json()
                models = sorted({
                    str(m["id"])
                    for m in data.get("data", [])
                    if isinstance(m, dict) and m.get("id")
                })
            else:
                resp = await client.get(
                    "https://api.openai.com/v1/models",
                    headers={"Authorization": f"Bearer {key}"},
                )
                if resp.status_code != 200:
                    return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": f"HTTP {resp.status_code}"}
                data = resp.json()
                models = sorted({
                    str(m["id"])
                    for m in data.get("data", [])
                    if isinstance(m, dict) and str(m.get("id", "")).startswith(("gpt-", "o1", "o3", "o4"))
                })

            if not models:
                return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": "No compatible models returned."}
            return {"ok": True, "provider": p, "models": models, "source": "live", "error": None}
        except Exception as exc:
            return {"ok": False, "provider": p, "models": fallback, "source": "fallback", "error": str(exc)}

    async def propose_calibration_audit(self, summary_payload: Dict[str, Any]) -> Dict[str, Any]:
        curr_alpha = float(summary_payload.get("ewma_alpha", 0.9))
        curr_z = float(summary_payload.get("z_threshold", 3.5))
        fp_rate = float(summary_payload.get("fp_rate", 0.0))
        sample_count = int(summary_payload.get("sample_count", 0))

        # Deterministic baseline fallback
        if fp_rate > 0.25:
            det_alpha = min(0.98, round(curr_alpha + 0.02, 2))
            det_z = min(6.0, round(curr_z + 0.25, 2))
            det_rationale = (
                f"Elevated false-positive rate ({fp_rate:.2f}) indicates transient spikes; "
                f"raising Z-threshold to {det_z} and alpha to {det_alpha} stabilizes alerts."
            )
        elif fp_rate < 0.05 and sample_count >= 60:
            det_alpha = curr_alpha
            det_z = max(2.5, round(curr_z - 0.1, 2))
            det_rationale = (
                f"Low false-positive rate ({fp_rate:.2f}) across {sample_count} clean samples; "
                f"tightening Z-threshold to {det_z} improves early anomaly sensitivity."
            )
        else:
            det_alpha = curr_alpha
            det_z = curr_z
            det_rationale = (
                f"Current calibration (alpha={curr_alpha}, z={curr_z}) aligns with observed FP rate ({fp_rate:.2f})."
            )

        try:
            ai_cfg = await asyncio.to_thread(db_get_ai_config)
        except Exception:
            ai_cfg = {}

        active_provider = str(ai_cfg.get("active_provider") or "ollama").strip().lower()
        chosen_model = str(ai_cfg.get("active_model") or self._default_model_for_provider(active_provider)).strip()
        if active_provider == "gemini":
            chosen_model = _resolve_gemini_model(chosen_model)
        ollama_url = self._normalize_local_url(ai_cfg.get("ollama_url") or self.ollama_url)
        ollama_model = str(ai_cfg.get("ollama_model") or self.model).strip()

        audit_prompt = (
            "You are a wireless IDS statistical calibration auditor. "
            "Given the telemetry and false-positive summary JSON below, return ONLY a valid JSON object "
            "with exact keys: \"recommended_alpha\" (float in [0.70, 0.98]), "
            "\"recommended_z_threshold\" (float in [2.5, 6.0]), and \"rationale\" (1-2 concise sentences).\n\n"
            f"Summary JSON:\n{json.dumps(summary_payload, indent=2)}"
        )

        raw_text = ""
        used_source = "deterministic"
        if active_provider in ("gemini", "claude", "openai"):
            api_key = await asyncio.to_thread(self._resolve_provider_key, active_provider)
            if api_key:
                try:
                    chunks: List[str] = []
                    async for tok in self._stream_online_provider(active_provider, chosen_model, api_key, audit_prompt):
                        chunks.append(tok)
                    raw_text = "".join(chunks).strip()
                    if raw_text:
                        used_source = active_provider
                except Exception:
                    raw_text = ""

        if not raw_text and ollama_url and ollama_url.lower() not in ("offline", "none", "disabled", ""):
            can_try_ollama = True
            if self._ollama_reachable_cached is False:
                can_try_ollama = await self.is_ollama_reachable(ollama_url)
            if can_try_ollama:
                try:
                    client = self._get_local_http_client()
                    resp = await asyncio.wait_for(
                        client.post(
                            f"{ollama_url.rstrip('/')}/api/generate",
                            json={
                                "model": ollama_model,
                                "prompt": audit_prompt,
                                "system": "Output ONLY valid JSON.",
                                "keep_alive": "10m",
                                "format": "json",
                                "stream": False,
                                "options": {"temperature": 0.1, "num_predict": 64},
                            },
                            timeout=5.0,
                        ),
                        timeout=5.0,
                    )
                    if resp.status_code == 200:
                        raw_text = str(resp.json().get("response", "")).strip()
                        if raw_text:
                            used_source = "ollama"
                            self._ollama_reachable_cached = True
                except (asyncio.TimeoutError, httpx.ConnectError, Exception):
                    self._ollama_reachable_cached = False
                    raw_text = ""

        if raw_text:
            cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text, flags=re.IGNORECASE | re.DOTALL).strip()
            match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
            if match:
                cleaned = match.group(0)
            try:
                parsed = json.loads(cleaned)
                rec_alpha = min(0.98, max(0.70, round(float(parsed.get("recommended_alpha", det_alpha)), 3)))
                rec_z = min(6.0, max(2.5, round(float(parsed.get("recommended_z_threshold", det_z)), 2)))
                rationale = str(parsed.get("rationale") or det_rationale).strip()
                return {
                    "recommended_alpha": rec_alpha,
                    "recommended_z_threshold": rec_z,
                    "rationale": rationale,
                    "source": used_source,
                    "engine_used": used_source,
                }
            except Exception:
                pass

        return {
            "recommended_alpha": round(min(0.98, max(0.70, det_alpha)), 3),
            "recommended_z_threshold": round(min(6.0, max(2.5, det_z)), 2),
            "rationale": det_rationale,
            "source": "deterministic",
            "engine_used": "deterministic",
        }

    def _suggest_safe_action(
        self,
        queried_data: Dict[str, Any],
        message: str = "",
        selected_incident_ids: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        if not isinstance(queried_data, dict):
            return None

        msg_lower = str(message or "").lower()
        fp_intent = (
            "false positive" in msg_lower
            or "false_positive" in msg_lower
            or bool(re.search(r"\bmark\b.*\b(fp|benign)\b", msg_lower))
        )
        if fp_intent:
            target_ids: List[str] = []
            seen_ids: Set[str] = set()
            fp_status_ids: Set[str] = set()

            def _collect_from_inc(inc: Any) -> None:
                if not isinstance(inc, dict):
                    return
                inc_id = str(inc.get("incident_id") or inc.get("id") or "").strip()
                if not inc_id:
                    return
                status = str(inc.get("status") or "").upper()
                if status == "FALSE_POSITIVE":
                    fp_status_ids.add(inc_id)
                    return
                if inc_id not in seen_ids:
                    seen_ids.add(inc_id)
                    target_ids.append(inc_id)

            sel_incs = queried_data.get("selected_incidents")
            if isinstance(sel_incs, list):
                for item in sel_incs:
                    _collect_from_inc(item)

            if selected_incident_ids:
                for sid in selected_incident_ids:
                    s_clean = str(sid or "").strip()
                    if s_clean and s_clean not in seen_ids and s_clean not in fp_status_ids:
                        seen_ids.add(s_clean)
                        target_ids.append(s_clean)

            if not target_ids:
                recent_incs = queried_data.get("recent_incidents")
                if isinstance(recent_incs, list):
                    for item in recent_incs:
                        _collect_from_inc(item)
                for key in ("incident_status", "latest_incident", "data"):
                    _collect_from_inc(queried_data.get(key))
                _collect_from_inc(queried_data)

            if len(target_ids) == 1:
                return {
                    "action": "mark_false_positive",
                    "params": {"incident_id": target_ids[0]},
                    "label": f"Mark {target_ids[0]} False Positive",
                }
            if len(target_ids) > 1:
                return {
                    "action": "mark_false_positive",
                    "params": {"incident_ids": target_ids},
                    "label": f"Mark {len(target_ids)} Incidents False Positive",
                }

        candidates: List[Dict[str, Any]] = [queried_data]
        for key in ("data", "incident_status", "incident_summary", "latest_incident"):
            sub = queried_data.get(key)
            if isinstance(sub, dict):
                candidates.append(sub)
        recent_incs = queried_data.get("recent_incidents")
        if isinstance(recent_incs, list) and recent_incs and isinstance(recent_incs[0], dict):
            candidates.append(recent_incs[0])

        for inc in candidates:
            raw_ch = inc.get("channel")
            if raw_ch is not None:
                try:
                    ch = int(raw_ch)
                    if 1 <= ch <= 13:
                        return {
                            "action": "focus_scan_channel",
                            "params": {"channel": ch},
                            "label": f"Focus ESP32-S3 Scan on Ch {ch}",
                        }
                except (TypeError, ValueError):
                    pass

        for inc in candidates:
            inc_id = inc.get("incident_id") or inc.get("id")
            status = str(inc.get("status") or "").upper()
            if inc_id and status == "OPEN":
                return {
                    "action": "acknowledge_incident",
                    "params": {"incident_id": str(inc_id)},
                    "label": f"Acknowledge Incident {inc_id}",
                }

        return None

    async def stream_chat(
        self,
        message: str,
        history: Optional[List[Dict[str, str]]] = None,
        ollama_url: Optional[str] = None,
        model: Optional[str] = None,
        provider: Optional[str] = None,
        selected_incident_id: Optional[str] = None,
        selected_incident_ids: Optional[List[str]] = None,
        mode: Optional[str] = None,
        action_permission: str = "ask",
        action_executor: Optional[Any] = None
    ) -> AsyncGenerator[str, None]:
        try:
            ai_cfg = await asyncio.to_thread(db_get_ai_config)
        except Exception:
            ai_cfg = {}

        active_provider = (provider or ai_cfg.get("active_provider") or "ollama").strip().lower()
        url = self._normalize_local_url(ollama_url or ai_cfg.get("ollama_url") or self.ollama_url)
        ollama_model = ai_cfg.get("ollama_model") or self.model
        chosen_model = (
            model
            or (ai_cfg.get("active_model") if active_provider == ai_cfg.get("active_provider") else None)
            or self._default_model_for_provider(active_provider)
        )
        if active_provider == "gemini":
            chosen_model = _resolve_gemini_model(chosen_model)

        # 1. Deterministically route query to pure SQL tools (mode-isolated + incident-scoped)
        intent, queried_data = await asyncio.to_thread(
            self.route_query,
            message,
            selected_incident_id=selected_incident_id,
            selected_incident_ids=selected_incident_ids,
            mode=mode,
        )

        # 2. Build structured ground-truth prompt payload
        prompt_content = (
            f"User Question: {message}\n"
            f"Query Intent: {intent}\n"
            f"Queried SQLite Telemetry Dataset:\n{json.dumps(queried_data, indent=2)}\n\n"
            f"Answer the user question concisely citing exact numbers from the dataset. "
            f"State only facts present in the dataset."
        )

        llm_connected = False
        accumulated_chunks: List[str] = []
        fell_back_from_online = False
        online_error = ""
        stream_completed = False

        # Tier 1: Online Cloud Provider (Gemini, Claude, OpenAI)
        if active_provider in ("gemini", "claude", "openai"):
            api_key = await asyncio.to_thread(self._resolve_provider_key, active_provider)
            if api_key:
                try:
                    async for token in self._stream_online_provider(
                        active_provider, chosen_model, api_key, prompt_content
                    ):
                        llm_connected = True
                        accumulated_chunks.append(token)
                        yield token
                    if llm_connected and accumulated_chunks:
                        full_response = "".join(accumulated_chunks)
                        verified = self.verify_numeric_hallucinations(full_response, queried_data)
                        if len(verified) > len(full_response):
                            yield verified[len(full_response):]
                        stream_completed = True
                except Exception as exc:
                    logger.warning("Online provider %s/%s failed: %s", active_provider, chosen_model, exc)
                    online_error = str(exc)[:120]
                    llm_connected = False
                    if active_provider == "gemini" and "HTTP 404" in str(exc) and not accumulated_chunks:
                        try:
                            listed = await asyncio.wait_for(self.list_provider_models("gemini"), timeout=4.0)
                            candidates = [m for m in listed.get("models", []) if m != chosen_model]
                            alt_model = next(
                                (
                                    m for m in candidates
                                    if "flash" in m.lower()
                                    and "thinking" not in m.lower()
                                    and "pro" not in m.lower()
                                ),
                                candidates[0] if candidates else None,
                            )
                            if alt_model:
                                logger.info("Retrying Gemini stream with available model %s", alt_model)
                                async for token in self._stream_online_provider(
                                    active_provider, alt_model, api_key, prompt_content
                                ):
                                    llm_connected = True
                                    accumulated_chunks.append(token)
                                    yield token
                                if llm_connected and accumulated_chunks:
                                    full_response = "".join(accumulated_chunks)
                                    verified = self.verify_numeric_hallucinations(full_response, queried_data)
                                    if len(verified) > len(full_response):
                                        yield verified[len(full_response):]
                                    stream_completed = True
                                    online_error = ""
                        except Exception as retry_exc:
                            logger.warning("Gemini fallback model retry failed: %s", retry_exc)
                            online_error = str(retry_exc)[:120]
                            llm_connected = False
            if not stream_completed:
                fell_back_from_online = True
                accumulated_chunks = []

        # Tier 2: Offline Backup (Local Ollama)
        skip_llm = False
        if not stream_completed and url and url.lower() not in ("offline", "none", "disabled", ""):
            if ollama_url is None and self._ollama_reachable_cached is False:
                skip_llm = not await self.is_ollama_reachable(url)
        else:
            skip_llm = True

        if not stream_completed and not skip_llm:
            if fell_back_from_online:
                if online_error:
                    yield f"[FALLBACK: OLLAMA ({online_error})] "
                else:
                    yield "[FALLBACK: OLLAMA] "
            client_timeout = httpx.Timeout(min(self.timeout_sec, 10.0), connect=1.0)
            req_payload = {
                "model": ollama_model if fell_back_from_online else chosen_model,
                "prompt": prompt_content,
                "system": SYSTEM_PROMPT,
                "stream": True,
                "options": {
                    "temperature": 0.1,
                    "num_predict": 300
                }
            }
            for attempt in range(2):
                try:
                    client = self._get_local_http_client()
                    async with client.stream(
                        "POST",
                        f"{url.rstrip('/')}/api/generate",
                        json=req_payload,
                        timeout=client_timeout,
                    ) as response:
                        if response.status_code == 200:
                            llm_connected = True
                            async for line in response.aiter_lines():
                                if not line:
                                    continue
                                try:
                                    chunk_json = json.loads(line)
                                    token = chunk_json.get("response", "")
                                    if token:
                                        accumulated_chunks.append(token)
                                        yield token
                                    if chunk_json.get("done", False):
                                        break
                                except Exception:
                                    continue

                            # Verify numeric accuracy of full stream
                            full_response = "".join(accumulated_chunks)
                            verified = self.verify_numeric_hallucinations(full_response, queried_data)
                            if len(verified) > len(full_response):
                                diff = verified[len(full_response):]
                                yield diff
                    break
                except (httpx.ConnectError, httpx.RemoteProtocolError):
                    if attempt == 0 and not accumulated_chunks:
                        await self._reset_local_http_client()
                        continue
                    llm_connected = False
                    break
                except Exception:
                    llm_connected = False
                    break

        # Tier 3: Deterministic SQL/Rule-Based Fallback
        if not stream_completed and (not llm_connected or not accumulated_chunks):
            fallback_text = self._fallback_rule_based_response(message)
            if not fallback_text:
                fallback_text = self.generate_deterministic_response(intent, queried_data)
            words = fallback_text.split(" ")
            for i, w in enumerate(words):
                yield w + (" " if i < len(words) - 1 else "")

        # Permissioned Safe Action emission
        perm = str(action_permission or "ask").strip().lower()
        if perm != "read_only":
            suggestion = self._suggest_safe_action(
                queried_data,
                message=message,
                selected_incident_ids=selected_incident_ids,
            )
            if suggestion:
                if perm == "auto" and suggestion["action"] in ("focus_scan_channel", "retrain_ml"):
                    try:
                        if action_executor is not None:
                            res = action_executor(suggestion["action"], suggestion["params"], mode)
                        else:
                            res = execute_safe_action(suggestion["action"], suggestion["params"], mode=mode)
                        done_payload = {"action": suggestion["action"], "detail": res.get("detail", "Executed.")}
                        yield f"\n\n[[ACTION_DONE:{json.dumps(done_payload)}]]"
                    except Exception:
                        pass
                elif perm == "ask":
                    yield f"\n\n[[ACTION:{json.dumps(suggestion)}]]"

def _fallback_rule_based_response(text: str) -> Optional[str]:
    """Generates detailed technical explanations for architectural, protocol, and detector evaluation prompts when Ollama is offline."""
    query = str(text or "").strip()

    # 1. BLE flood inquiries
    if re.search(r"\b(ble|bluetooth)\b.*\b(flood|indicator|advertisement|burst)\b", query, re.IGNORECASE):
        return (
            "BLE Advertisement Flood Indicators: Ambient Bluetooth Low Energy (BLE) peripheral devices "
            "transmit advertising packets at regular intervals between 100ms and 1024ms (with 0ms–10ms pseudo-random jitter) "
            "across primary advertising channels 37, 38, and 39. In contrast, adversarial flooding tools inject rapid bursts "
            "of thousands of randomized or malformed advertising PDUs per second, overwhelming controller HCI packet buffers "
            "and inducing receiver stack buffer exhaustion. Defensive mitigation: Deploy sliding-window rate limiters, calculate "
            "recursive EWMA baseline statistics on advertising packet frequency, and flag anomalous bursts when z-scores exceed "
            "3.5 sigma to isolate or throttle offending transmitter MAC addresses."
        )

    # 2. PMF / 802.11w inquiries
    if re.search(r"\b(802\.11w|pmf|protected management frames)\b", query, re.IGNORECASE):
        return (
            "IEEE 802.11w Protected Management Frames (PMF): 802.11w establishes cryptographic encapsulation for management frames. "
            "Unicast management frames are encrypted and authenticated using the negotiated pairwise transient key (CCMP/GCMP). "
            "Broadcast and multicast management frames (such as deauthentication and disassociation frames) append a Broadcast "
            "Integrity Protocol (BIP) Information Element verified via an AES-128 CMAC (Cipher-based Message Authentication Code). "
            "Receiving station PHY/MAC layers inspect the cryptographic CMAC signature and discard spoofed deauthentication frames "
            "without terminating the authenticated association state, rendering unauthenticated injection attacks completely invalid."
        )

    # 3. Detector comparison / benchmark inquiries
    if re.search(r"\b(compare|comparison|detector|fixed threshold|ewma|missed attacks)\b", query, re.IGNORECASE):
        return (
            "Detector Comparison (EWMA Baseline vs Fixed Static Threshold): Static cutoffs apply rigid frame thresholds "
            "that fail in dynamic wireless environments, either missing stealthy low-rate deauthentication floods (false negatives) "
            "or triggering excessive false alarms during diurnal traffic peaks and shift changes (false positives). "
            "In contrast, the NEXUS recursive Exponentially Weighted Moving Average (EWMA) continuously tracks moving mean "
            "and variance (alpha = 0.12) to adapt to diurnal shifts. When an attack surge occurs (Z > 3.5 sigma), the baseline "
            "update is frozen to prevent adversary model poisoning, ensuring reliable anomaly isolation and high noise suppression."
        )

    # 4. Sequence number / raw injection inquiries
    if re.search(r"\b(sequence|seq|discontinuity|raw packet|injection)\b", query, re.IGNORECASE):
        return (
            "Sequence Control Discontinuity & Raw Injection Rationale: Legitimate 802.11 hardware transceivers increment the "
            "12-bit sequence counter (ranging from 0 to 4095) sequentially on the radio chipset for every transmitted frame. "
            "In contrast, software-based injection tools (such as Scapy, aireplay-ng, or raw C sockets) transmit frames with "
            "static sequence numbers (frequently static zero values) or step jumps exceeding normal increment deltas. "
            "By monitoring per-transmitter sequence deltas and delta discontinuities ((seq_curr - seq_prev) % 4096), the detector "
            "exposes raw packet injection and flags spoofed transmitter activity with high confidence."
        )

    return None

def query_recent_incidents(limit: int = 5) -> List[Dict[str, Any]]:
    return db_query_recent_incidents(limit=limit)
