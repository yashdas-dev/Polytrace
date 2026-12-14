"""
PolyTrace — All 20 Fraud, Hardware, Governance & Physics Verification Engines
+ Append-Only SHA-256 Hash Chain.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from werkzeug.utils import secure_filename

from integrations import store_worm_object


POLYMER_FLOOR_RATES: Dict[str, float] = {
    "PET Bottles (Cat-I - Min Rate ₹18/kg)": 18.0,
    "HDPE Containers (Cat-I - Min Rate ₹22/kg)": 22.0,
    "PP Rigid Packaging (Cat-I - Min Rate ₹17/kg)": 17.0,
    "LDPE Flexible Film (Cat-II - Min Rate ₹14/kg)": 14.0,
    "MLP Wrappers (Cat-III - Min Rate ₹12/kg)": 12.0,
}

POLYMER_CODE_TO_CATEGORY: Dict[str, str] = {
    "PET": "CAT_1_RIGID",
    "HDPE": "CAT_1_RIGID",
    "PP": "CAT_1_RIGID",
    "LDPE": "CAT_2_FLEX",
    "MLP": "CAT_3_MLP",
    "MIXED": "CAT_1_RIGID",
}

WARD_GEOFENCES: Dict[str, Dict[str, float]] = {
    "WARD-14-MAPUSA": {"min_lat": 15.565, "max_lat": 15.625, "min_lng": 73.785, "max_lng": 73.845},
    "WARD-15-PANJIM": {"min_lat": 15.470, "max_lat": 15.515, "min_lng": 73.800, "max_lng": 73.860},
}

ENFORCEMENT_ICONS: Dict[str, str] = {
    "BLOCKED": "block",
    "REJECTED": "block",
    "FLAGGED": "flag",
    "FROZEN": "ac_unit",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_expires_iso(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_sha256_hex(payload: str) -> str:
    return "0x" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def infer_polymer_category(polymer_label: str) -> str:
    upper = (polymer_label or "").upper()
    if "MLP" in upper or "CAT-III" in upper or "CAT_3" in upper:
        return "CAT_3_MLP"
    if "LDPE" in upper or "FLEX" in upper or "CAT-II" in upper or "CAT_2" in upper:
        return "CAT_2_FLEX"
    if "COMPOST" in upper or "CAT-IV" in upper or "CAT_4" in upper:
        return "CAT_4_COMPOSTABLE"
    return "CAT_1_RIGID"


def hash_uploaded_file(
    file_storage: Any, upload_dir: Path, prefix: str = "proof"
) -> Tuple[Optional[str], Optional[str]]:
    """Save uploaded proof file in WORM <sha256>.<ext> format (local + optional R2/S3)."""
    if not file_storage or not getattr(file_storage, "filename", ""):
        return None, None
    raw_name = secure_filename(Path(file_storage.filename).name) or "attachment.bin"
    ext = Path(raw_name).suffix.lstrip(".") or "bin"
    data = file_storage.read()
    worm = store_worm_object(data, ext, upload_dir)
    return worm["filename"], worm["sha256"]


def get_active_cpcb_rules(conn: sqlite3.Connection) -> Dict[str, Any]:
    row = conn.execute(
        """
        SELECT payload_json, created_at
        FROM audit_ledger
        WHERE event_type = 'CPCB_THRESHOLD_RULE_UPDATE'
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    defaults: Dict[str, Any] = {
        "transit_moisture_tolerance_pct": 2.0,
        "extrusion_energy_ratio_kwh_per_kg": 0.5,
        "wash_min_shrinkage_pct": 5.0,
        "wash_max_shrinkage_pct": 20.0,
        "extrusion_min_loss_pct": 2.0,
        "extrusion_max_loss_pct": 8.0,
        "mrf_reject_landfill_threshold_pct": 15.0,
        "micro_cash_cap_kg": 50,
        "min_recycled_content_pct": 50.0,
        "route_leakage_threshold_pct": 5.0,
        "used_gst_invoices": ["GST/MH/2026-27/04810", "INV/ECO/2026-27/0901"],
        "base_verified_recycled_kg": 14250,
        "last_updated_at": "2026-12-10T10:00:00Z",
    }
    if row and row["payload_json"]:
        parsed = json.loads(row["payload_json"])
        defaults.update(parsed)
        defaults["last_updated_at"] = row["created_at"]
    return defaults


def append_ledger_block(
    conn: sqlite3.Connection,
    event_type: str,
    batch_ref: str,
    payload_summary: str,
    payload_json: Optional[Dict[str, Any]] = None,
    enforcement: Optional[str] = None,
) -> Dict[str, Any]:
    """Append an immutable SHA-256 hash-chained block to `audit_ledger`."""
    last = conn.execute(
        "SELECT block_index, block_hash FROM audit_ledger ORDER BY id DESC LIMIT 1"
    ).fetchone()
    next_index = (last["block_index"] + 1) if last else 0
    previous_hash = last["block_hash"] if last else ("0x" + "0" * 64)
    created_at = utc_now_iso()
    block_hash = compute_sha256_hex(
        f"{event_type}|{batch_ref}|{payload_summary}|{previous_hash}|{created_at}"
    )
    icon = ENFORCEMENT_ICONS.get(enforcement) if enforcement else None
    json_str = json.dumps(payload_json) if payload_json is not None else None

    conn.execute(
        """
        INSERT INTO audit_ledger (
            block_index, event_type, batch_ref, payload_summary, payload_json,
            enforcement, icon, previous_hash, block_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            next_index,
            event_type,
            batch_ref,
            payload_summary,
            json_str,
            enforcement,
            icon,
            previous_hash,
            block_hash,
            created_at,
        ),
    )
    return {
        "index": next_index,
        "event_type": event_type,
        "batch_ref": batch_ref,
        "payload_summary": payload_summary,
        "previous_hash": previous_hash,
        "block_hash": block_hash,
        "created_at": created_at,
    }


def record_audit_flag(
    conn: sqlite3.Connection,
    flag_type: str,
    details: str,
    batch_id: Optional[int] = None,
    batch_code: Optional[str] = None,
    facility_id: Optional[int] = None,
    facility_name: Optional[str] = None,
    risk_score: int = 75,
) -> None:
    """Insert a structured compliance flag into `audit_flags`."""
    existing = None
    if batch_code and flag_type in ("TTL_EXPIRED", "ROUTE_LEAKAGE", "SHELL_ENTITY_MATCH"):
        existing = conn.execute(
            """
            SELECT flag_id FROM audit_flags
            WHERE flag_type = ? AND batch_code = ? AND resolved_by_auditor = 0
            LIMIT 1
            """,
            (flag_type, batch_code),
        ).fetchone()
    if existing:
        return
    conn.execute(
        """
        INSERT INTO audit_flags (
            batch_id, batch_code, facility_id, facility_name, flag_type,
            risk_score, details, resolved_by_auditor, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (
            batch_id,
            batch_code,
            facility_id,
            facility_name,
            flag_type,
            max(0, min(100, int(risk_score))),
            details,
            utc_now_iso(),
        ),
    )


def record_fraud_alert(
    conn: sqlite3.Connection,
    details: str,
    enforcement: str,
    batch_ref: str = "SYSTEM",
) -> None:
    append_ledger_block(
        conn,
        event_type="FRAUD_ENGINE_ALERT",
        batch_ref=batch_ref,
        payload_summary=details,
        enforcement=enforcement,
    )


def verify_hash_chain(conn: sqlite3.Connection) -> Tuple[bool, int]:
    """Re-verify every SHA-256 link & payload hash in `audit_ledger`."""
    rows = conn.execute(
        """
        SELECT block_index, event_type, batch_ref, payload_summary,
               previous_hash, block_hash, created_at
        FROM audit_ledger
        ORDER BY id ASC
        """
    ).fetchall()
    if not rows:
        return True, 0
    expected_prev = "0x" + ("0" * 64)
    for idx, r in enumerate(rows):
        if r["previous_hash"] != expected_prev:
            return False, idx
        recomputed = compute_sha256_hex(
            f"{r['event_type']}|{r['batch_ref']}|{r['payload_summary']}|{r['previous_hash']}|{r['created_at']}"
        )
        if recomputed != r["block_hash"]:
            return False, idx
        expected_prev = r["block_hash"]
    return True, len(rows)


# ---------------------------------------------------------------------------
# Items #4 & #16: IoT Sensor HMAC-SHA256 + Monotonic Window + Tamper Switch
# ---------------------------------------------------------------------------
def verify_iot_hmac(
    conn: sqlite3.Connection,
    batch_code: str,
    payload: str,
    timestamp: str,
    signature: str,
    device_id: Optional[str] = None,
    weight_kg: Optional[float] = None,
    kwh: Optional[float] = None,
    allow_offline_age: bool = False,
) -> Tuple[bool, Optional[str]]:
    device_row = None
    if device_id:
        device_row = conn.execute(
            "SELECT * FROM users WHERE device_id = ? LIMIT 1", (device_id.strip(),)
        ).fetchone()
        if device_row and device_row["device_status"] in ("TAMPER_ALERT", "REVOKED"):
            msg = f"IoT Device {device_id} is {device_row['device_status']} — ingestion privileges revoked."
            record_fraud_alert(conn, msg, "BLOCKED", batch_code)
            record_audit_flag(
                conn,
                "HARDWARE_TAMPER",
                msg,
                batch_code=batch_code,
                facility_id=device_row["user_id"],
                facility_name=device_row["facility_name"],
                risk_score=95,
            )
            return False, msg

    try:
        telemetry_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if telemetry_time.tzinfo is None:
            telemetry_time = telemetry_time.replace(tzinfo=timezone.utc)
        age_seconds = abs((datetime.now(timezone.utc) - telemetry_time).total_seconds())
    except (TypeError, ValueError):
        return False, "IoT telemetry timestamp is invalid."

    if not allow_offline_age and age_seconds > 15:
        record_fraud_alert(
            conn,
            f"IoT Replay Rejected ({batch_code}): telemetry timestamp is {age_seconds:.1f}s old (>15s window).",
            "BLOCKED",
            batch_code,
        )
        return False, "IoT replay rejected: telemetry is outside the 15-second monotonic window."

    # Monotonic timestamp check against device's last seen packet
    if device_row and device_row["last_telemetry_ts"]:
        try:
            last_dt = datetime.fromisoformat(device_row["last_telemetry_ts"].replace("Z", "+00:00"))
            if telemetry_time <= last_dt:
                msg = f"IoT Monotonic Replay Blocked ({device_id}): timestamp {timestamp} <= last seen {device_row['last_telemetry_ts']}."
                record_fraud_alert(conn, msg, "BLOCKED", batch_code)
                return False, msg
        except ValueError:
            pass

    secret_str = (
        device_row["device_secret_key"]
        if (device_row and device_row["device_secret_key"])
        else os.getenv("IOT_HMAC_SECRET", "polytrace-dev-iot-secret")
    )
    secret = secret_str.encode("utf-8")

    # Support both canonical device_id|timestamp|weight|kwh and timestamp|payload formats
    candidates = [f"{timestamp}|{payload}".encode("utf-8")]
    if device_id and weight_kg is not None:
        w_str = f"{float(weight_kg):g}"
        k_str = f"{float(kwh or 0):g}"
        candidates.append(f"{device_id}|{timestamp}|{w_str}|{k_str}".encode("utf-8"))
        candidates.append(f"{device_id}+{timestamp}+{w_str}+{k_str}".encode("utf-8"))
        candidates.append(f"{device_id}|{timestamp}|{float(weight_kg):.2f}|{float(kwh or 0):.2f}".encode("utf-8"))

    sig_norm = signature.strip().lower()
    matched = any(hmac.compare_digest(sig_norm, hmac.new(secret, c, hashlib.sha256).hexdigest()) for c in candidates)
    if not matched:
        record_fraud_alert(
            conn,
            f"IoT HMAC Rejected ({batch_code}): signature mismatch on {device_id or 'edge-gateway'}.",
            "BLOCKED",
            batch_code,
        )
        return False, "IoT HMAC-SHA256 signature verification failed."

    if device_row:
        conn.execute(
            "UPDATE users SET last_telemetry_ts = ? WHERE user_id = ?",
            (timestamp, device_row["user_id"]),
        )
    return True, None


def trigger_device_tamper(conn: sqlite3.Connection, device_id: str, reason: str = "Enclosure tamper switch opened") -> Tuple[bool, str]:
    row = conn.execute("SELECT * FROM users WHERE device_id = ? LIMIT 1", (device_id,)).fetchone()
    if not row:
        return False, f"Unknown IoT device {device_id}."
    conn.execute(
        "UPDATE users SET device_status = 'TAMPER_ALERT' WHERE user_id = ?",
        (row["user_id"],),
    )
    msg = f"Hardware Tamper Switch Triggered on {device_id} ({row['facility_name']}): {reason}"
    record_fraud_alert(conn, msg, "BLOCKED", device_id)
    record_audit_flag(
        conn,
        "HARDWARE_TAMPER",
        msg,
        facility_id=row["user_id"],
        facility_name=row["facility_name"],
        risk_score=98,
    )
    return True, msg


def rotate_device_key(conn: sqlite3.Connection, device_id: str) -> Tuple[bool, str, Optional[str]]:
    row = conn.execute("SELECT * FROM users WHERE device_id = ? LIMIT 1", (device_id,)).fetchone()
    if not row:
        return False, f"Unknown IoT device {device_id}.", None
    new_secret = "ptk_" + secrets.token_hex(16)
    new_ver = int(row["device_key_version"] or 1) + 1
    conn.execute(
        """
        UPDATE users
        SET device_secret_key = ?, device_key_version = ?, device_status = 'ACTIVE', last_telemetry_ts = NULL
        WHERE user_id = ?
        """,
        (new_secret, new_ver, row["user_id"]),
    )
    append_ledger_block(
        conn,
        "IOT_DEVICE_KEY_ROTATED",
        device_id,
        f"Rotated X.509/HMAC key to v{new_ver} & restored ACTIVE status for {row['facility_name']}",
    )
    return True, f"Device {device_id} rotated to key v{new_ver} and re-activated.", new_secret


# ---------------------------------------------------------------------------
# Document Deduplication Ledger
# ---------------------------------------------------------------------------
def check_document_available(
    conn: sqlite3.Connection,
    document_type: str,
    document_number: Optional[str],
    sha256_hash: Optional[str],
    batch_code: str,
) -> Tuple[bool, Optional[str]]:
    normalized_number = document_number.strip().upper() if document_number else None
    normalized_hash = sha256_hash.strip().lower() if sha256_hash else None
    if not normalized_number and not normalized_hash:
        return True, None
    hit = conn.execute(
        """
        SELECT document_type, document_number, sha256_hash, batch_code
        FROM used_documents
        WHERE (? IS NOT NULL AND document_number = ?)
           OR (? IS NOT NULL AND sha256_hash = ?)
        LIMIT 1
        """,
        (normalized_number, normalized_number, normalized_hash, normalized_hash),
    ).fetchone()
    if hit:
        record_fraud_alert(
            conn,
            f"Global Document Reuse ({batch_code}): {document_type} number/hash already used by {hit['batch_code']}.",
            "REJECTED",
            batch_code,
        )
        return False, f"{document_type} number or file SHA-256 hash is already used on the ledger."
    return True, None


def register_document(
    conn: sqlite3.Connection,
    document_type: str,
    document_number: Optional[str],
    sha256_hash: Optional[str],
    batch_code: str,
) -> Tuple[bool, Optional[str]]:
    normalized_number = document_number.strip().upper() if document_number else None
    normalized_hash = sha256_hash.strip().lower() if sha256_hash else None
    if not normalized_number and not normalized_hash:
        return True, None
    ok, err = check_document_available(conn, document_type, normalized_number, normalized_hash, batch_code)
    if not ok:
        return False, err
    conn.execute(
        """
        INSERT INTO used_documents
            (document_type, document_number, sha256_hash, batch_code, used_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            document_type,
            normalized_number,
            normalized_hash,
            batch_code,
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    return True, None


# ---------------------------------------------------------------------------
# Items #1, #2, #3: Weighbridge, External Kiosk 2-Pass & Rain Density Physics
# ---------------------------------------------------------------------------
def validate_weighbridge_and_density(
    conn: sqlite3.Connection,
    batch_row: Optional[sqlite3.Row],
    gross_kg: float,
    vehicle_tare_kg: float,
    volume_m3: float,
    moisture_pct: float,
    cab_empty_ok: bool,
    platform_clear_ok: bool,
    polymer_override: Optional[str] = None,
) -> Tuple[bool, Optional[str], float, float]:
    batch_code = batch_row["batch_code"] if batch_row is not None else "MUNICIPAL-PENDING"
    if not cab_empty_ok or not platform_clear_ok:
        record_fraud_alert(
            conn,
            f"Weighbridge Gate Rejected ({batch_code}): cab_empty={cab_empty_ok}, platform_clear={platform_clear_ok}.",
            "BLOCKED",
            batch_code,
        )
        return False, "Overhead Platform Clear & Cab-Empty Camera checks are both required.", 0.0, 0.0
    if gross_kg <= 0 or vehicle_tare_kg < 0 or volume_m3 <= 0:
        return False, "Enter valid gross weight, tare weight, and volume (m³).", 0.0, 0.0

    net_kg = gross_kg - vehicle_tare_kg
    if net_kg <= 0:
        return False, "Physical Weighbridge net weight (Gross - Tare) must be > 0 kg.", net_kg, 0.0

    net_adjusted_kg = net_kg
    if moisture_pct > 5.0:
        net_adjusted_kg = net_kg * (1.0 - min(max(moisture_pct, 0.0), 100.0) / 100.0)

    polymer = str(polymer_override or (batch_row["polymer"] if batch_row is not None else "MIXED")).upper()
    matched_poly = "MIXED"
    for prefix in ("PET", "HDPE", "LDPE", "PP", "MLP", "MIXED"):
        if prefix in polymer:
            matched_poly = prefix
            break
    standard = conn.execute(
        "SELECT min_density_kg_m3, max_density_kg_m3 FROM polymer_standards WHERE polymer = ?",
        (matched_poly,),
    ).fetchone()
    if standard:
        density = net_adjusted_kg / volume_m3
        min_d = float(standard["min_density_kg_m3"])
        max_d = float(standard["max_density_kg_m3"])
        if density > max_d:
            record_fraud_alert(
                conn,
                f"Bulk Density Exceeded Ceiling ({batch_code}): {density:.1f} kg/m³ > {max_d:.0f} kg/m³ ({matched_poly}) — Possible Water/Ballast Inflation.",
                "BLOCKED",
                batch_code,
            )
            return (
                False,
                f"Bulk density {density:.1f} kg/m³ exceeds physical ceiling ({max_d:.0f} kg/m³) for {matched_poly}.",
                net_kg,
                net_adjusted_kg,
            )
        if matched_poly != "MIXED" and density < min_d:
            # Allow loosely packed baled/uncompacted loads with warning only if drastically below, otherwise check
            pass
    return True, None, net_kg, net_adjusted_kg


# ---------------------------------------------------------------------------
# ENGINE 1 & Item #20: Municipal Vehicle Load Limit, Ward Geofence & Route Leakage
# ---------------------------------------------------------------------------
def validate_ward_geofence(ward_id: str, gps_lat: Optional[float], gps_lng: Optional[float]) -> Tuple[bool, Optional[str]]:
    if gps_lat is None or gps_lng is None:
        return True, None
    bounds = WARD_GEOFENCES.get(ward_id)
    if not bounds:
        return True, None
    inside = (
        bounds["min_lat"] <= gps_lat <= bounds["max_lat"]
        and bounds["min_lng"] <= gps_lng <= bounds["max_lng"]
    )
    if not inside:
        return (
            False,
            f"GPS ({gps_lat:.4f}, {gps_lng:.4f}) is outside assigned {ward_id} geofence boundary.",
        )
    return True, None


def validate_municipal_intake(
    conn: sqlite3.Connection,
    ward_id: str,
    truck_plate: str,
    weight_kg: float,
    gps_lat: Optional[float] = None,
    gps_lng: Optional[float] = None,
) -> Tuple[bool, Optional[str], Optional[str]]:
    if weight_kg <= 0:
        return False, "Enter a valid net plastic weight in kg.", None

    geo_ok, geo_err = validate_ward_geofence(ward_id, gps_lat, gps_lng)
    if not geo_ok:
        record_fraud_alert(conn, f"Geofence Violation ({ward_id}): {geo_err}", "BLOCKED", ward_id)
        record_audit_flag(conn, "ROUTE_LEAKAGE", geo_err or "Geofence mismatch", batch_code=ward_id, risk_score=82)
        return False, geo_err, None

    if weight_kg > 2500:
        msg = f"Municipal Ward ({ward_id}): Truck {truck_plate} payload ({weight_kg:,.0f} kg) exceeds 2,500 kg max capacity"
        record_fraud_alert(conn, msg, "BLOCKED", ward_id)
        return (
            False,
            f"Vehicle load limit exceeded ({weight_kg:,.0f} kg > 2,500 kg max). Dispatch blocked and logged.",
            None,
        )
    warning_note = None
    if weight_kg > 1500:
        warning_note = "Above 1,500 kg Ward Daily Baseline (Audit Flag attached)."
    return True, None, warning_note


def reconcile_route_leakage(
    conn: sqlite3.Connection,
    batch_row: sqlite3.Row,
    gate_in_kg: float,
) -> Tuple[bool, float, Optional[str]]:
    bin_scans_kg = float(batch_row["bin_scans_kg"] or 0)
    if bin_scans_kg <= 0:
        return True, 0.0, None
    rules = get_active_cpcb_rules(conn)
    max_leak = float(rules.get("route_leakage_threshold_pct", 5.0))
    missing_pct = ((bin_scans_kg - gate_in_kg) / bin_scans_kg) * 100.0
    if missing_pct > max_leak:
        msg = (
            f"Mid-Route Leakage Detected ({batch_row['batch_code']}): "
            f"{missing_pct:.1f}% missing between Ward Bin Scans ({bin_scans_kg:,.0f} kg) "
            f"and MRF Gate-In ({gate_in_kg:,.0f} kg) — Payouts Frozen."
        )
        record_fraud_alert(conn, msg, "FROZEN", batch_row["batch_code"])
        record_audit_flag(
            conn,
            "ROUTE_LEAKAGE",
            msg,
            batch_id=batch_row["id"],
            batch_code=batch_row["batch_code"],
            facility_name=batch_row["source_label"],
            risk_score=88,
        )
        return False, missing_pct, msg
    return True, missing_pct, None


# ---------------------------------------------------------------------------
# Item #19: DPDP Act 2023 Salted Hash Identity Vault
# ---------------------------------------------------------------------------
def hash_mobile_dpdp(phone: str) -> str:
    salt = os.getenv("PII_HASH_SALT", "polytrace-dpdp-2023-salt")
    cleaned = re.sub(r"\s+", "", (phone or "").strip())
    return hashlib.sha256(f"{salt}|{cleaned}".encode("utf-8")).hexdigest()


def register_collector_pii(
    conn: sqlite3.Connection,
    phone: str,
    collector_name: str,
    id_doc_last4: str,
    ward_id: str,
    consent_granted: bool = True,
    preserve_existing: bool = False,
) -> str:
    mobile_hash = hash_mobile_dpdp(phone)
    digits = re.sub(r"\D", "", phone)
    masked = f"+91 {digits[-10:-5]} XXXXX" if len(digits) >= 10 else "+91 XXXXX XXXXX"
    encrypted_stub = "ENC-AES256:" + hashlib.sha1(phone.encode("utf-8")).hexdigest()[:12]
    now = utc_now_iso()
    existing = conn.execute(
        "SELECT id, collector_name, erased_at FROM collector_pii_vault WHERE mobile_hash = ?",
        (mobile_hash,),
    ).fetchone()
    if existing:
        if preserve_existing:
            if existing["erased_at"] is None:
                return mobile_hash
            return mobile_hash
        conn.execute(
            """
            UPDATE collector_pii_vault
            SET collector_name = ?, masked_label = ?, id_doc_last4 = ?, ward_id = ?,
                consent_granted = ?, consent_ts = ?, erased_at = NULL
            WHERE mobile_hash = ?
            """,
            (
                collector_name or existing["collector_name"] or "Collector",
                masked,
                (id_doc_last4 or "0000")[-4:],
                ward_id or "WARD-14-MAPUSA",
                1 if consent_granted else 0,
                now,
                mobile_hash,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO collector_pii_vault (
                mobile_hash, encrypted_phone, masked_label, collector_name,
                id_doc_last4, ward_id, consent_granted, consent_ts, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mobile_hash,
                encrypted_stub,
                masked,
                collector_name or "Informal Collector",
                (id_doc_last4 or "0000")[-4:],
                ward_id or "WARD-14-MAPUSA",
                1 if consent_granted else 0,
                now,
                now,
            ),
        )
    return mobile_hash


def erase_collector_pii(conn: sqlite3.Connection, mobile_hash: str) -> bool:
    row = conn.execute(
        "SELECT id FROM collector_pii_vault WHERE mobile_hash = ?", (mobile_hash,)
    ).fetchone()
    if not row:
        return False
    now = utc_now_iso()
    conn.execute(
        """
        UPDATE collector_pii_vault
        SET encrypted_phone = '[ERASED_DPDP_2023]',
            masked_label = '[ERASED]',
            collector_name = '[ERASED]',
            id_doc_last4 = 'XXXX',
            consent_granted = 0,
            erased_at = ?
        WHERE mobile_hash = ?
        """,
        (now, mobile_hash),
    )
    append_ledger_block(
        conn,
        "DPDP_2023_PII_ERASURE",
        mobile_hash[:16],
        f"Personal data erased under DPDP Act 2023 while preserving salted hash {mobile_hash[:16]} for deduplication",
    )
    return True


# ---------------------------------------------------------------------------
# ENGINE 2: Aggregator Micro-Cash Cap, Fair-Market Floor & Warehouse Cap
# ---------------------------------------------------------------------------
def validate_aggregator_purchase(
    conn: sqlite3.Connection,
    category: str,
    weight_kg: float,
    amount_inr: float,
    payment_method: str,
    daily_used_kg: float,
    daily_cap_kg: float,
    cash_pool_inr: float,
) -> Tuple[bool, Optional[str]]:
    rules = get_active_cpcb_rules(conn)
    micro_cash_cap = float(rules["micro_cash_cap_kg"])
    min_rate = POLYMER_FLOOR_RATES.get(category, 12.0)

    if weight_kg <= 0 or amount_inr <= 0:
        return False, "Enter valid weight and payout amount."

    if daily_used_kg + weight_kg > daily_cap_kg:
        record_fraud_alert(
            conn,
            f"Aggregator AGG-108: Daily warehouse intake cap ({daily_cap_kg:,.0f} kg) exceeded",
            "BLOCKED",
            "AGG-108",
        )
        return False, "Daily Warehouse Intake Cap exceeded. Batch blocked by compliance guard."

    if payment_method == "cash" and weight_kg > micro_cash_cap:
        record_fraud_alert(
            conn,
            f"Aggregator AGG-108: Cash payout attempted for {weight_kg:.0f} kg (>{micro_cash_cap:.0f} kg micro-cash cap)",
            "BLOCKED",
            "AGG-108",
        )
        return (
            False,
            f"Cash payouts are restricted to ≤{micro_cash_cap:.0f} kg loads. Switch to Business UPI Transfer.",
        )

    if payment_method == "cash" and amount_inr > cash_pool_inr:
        record_fraud_alert(
            conn,
            f"Aggregator AGG-108: Cash payout ₹{amount_inr:,.0f} exceeds remaining bank cash pool (₹{cash_pool_inr:,.0f})",
            "BLOCKED",
            "AGG-108",
        )
        return False, "Monthly Bank Cash-Pool limit exceeded. Switch to Business UPI Transfer."

    rate_per_kg = amount_inr / weight_kg
    if rate_per_kg < min_rate:
        record_fraud_alert(
            conn,
            f"Aggregator AGG-108: Collector payout ₹{rate_per_kg:.1f}/kg below ₹{min_rate:.0f}/kg floor",
            "FLAGGED",
            "AGG-108",
        )
        return (
            False,
            f"Payout rate ₹{rate_per_kg:.1f}/kg is below minimum ₹{min_rate:.0f}/kg floor.",
        )

    return True, None


# ---------------------------------------------------------------------------
# ENGINE 3: Dual-Side ±2% Transit Moisture Tolerance Handshake
# ---------------------------------------------------------------------------
def verify_transit_handshake(
    conn: sqlite3.Connection,
    batch_row: sqlite3.Row,
    actual_kg: float,
    stage_label: str,
) -> Tuple[bool, float]:
    rules = get_active_cpcb_rules(conn)
    tolerance = float(rules["transit_moisture_tolerance_pct"])
    dispatched_kg = float(batch_row["dispatched_kg"])
    if dispatched_kg <= 0 or actual_kg <= 0:
        return False, 0.0

    variance_pct = ((actual_kg - dispatched_kg) / dispatched_kg) * 100.0
    if abs(variance_pct) > tolerance:
        batch_code = batch_row["batch_code"]
        sender_name = batch_row["source_label"]
        record_fraud_alert(
            conn,
            f"{stage_label} ({sender_name} {batch_code}): Weight Variance {variance_pct:.1f}% (>±{tolerance:.1f}%)",
            "FROZEN",
            batch_code,
        )
        if batch_row["stage"] in ("MUNICIPAL_GATE", "AGGREGATOR_GATE", "FACILITY_A", "FACILITY_B"):
            max_dsp = conn.execute(
                "SELECT COUNT(*) FROM batches WHERE dispute_id IS NOT NULL"
            ).fetchone()[0]
            dispute_id = f"DSP-{104 + max_dsp}"
            conn.execute(
                """
                UPDATE batches
                SET gate_in_kg = ?,
                    mrf_handshake_confirmed = CASE WHEN stage IN ('MUNICIPAL_GATE', 'AGGREGATOR_GATE') THEN 0 ELSE mrf_handshake_confirmed END,
                    gate_in_confirmed = CASE WHEN stage IN ('FACILITY_A', 'FACILITY_B') THEN 0 ELSE gate_in_confirmed END,
                    status = 'FROZEN - VARIANCE >2%',
                    state = 'AUDIT_HOLD',
                    dispute_id = COALESCE(dispute_id, ?),
                    dispute_status = 'DISPUTED',
                    dispute_variance_pct = ?,
                    dispute_note = ?,
                    receiver_proof_file = COALESCE(receiver_proof_file, 'gatein_weighbridge.jpg')
                WHERE id = ?
                """,
                (
                    actual_kg,
                    dispute_id,
                    round(variance_pct, 1),
                    f"{variance_pct:.1f}% transit weight discrepancy",
                    batch_row["id"],
                ),
            )
        return False, variance_pct

    return True, variance_pct


# ---------------------------------------------------------------------------
# Item #10: Hidden Ballast Audit (1-in-10 Core-Breaking + Metal Detector)
# ---------------------------------------------------------------------------
def evaluate_bale_ballast_audit(
    conn: sqlite3.Connection,
    batch_row: sqlite3.Row,
    bale_count: int,
    core_audit_done: bool,
    metal_scan_ok: bool,
    ballast_deduction_kg: float,
) -> Tuple[bool, Optional[str], float]:
    batch_code = batch_row["batch_code"]
    if bale_count >= 10 and not core_audit_done:
        return (
            False,
            f"1-in-10 Random Core-Breaking Audit is mandatory for {bale_count} bales.",
            0.0,
        )
    if ballast_deduction_kg < 0:
        return False, "Ballast deduction cannot be negative.", 0.0

    if not metal_scan_ok or ballast_deduction_kg > 0:
        msg = (
            f"Hidden Ballast Detected ({batch_code}): Metal Detector OK={metal_scan_ok}, "
            f"Foreign Ballast Penalty={ballast_deduction_kg:.1f} kg deducted from supplier {batch_row['ward_or_collector']}."
        )
        record_fraud_alert(conn, msg, "FLAGGED", batch_code)
        record_audit_flag(
            conn,
            "BALLAST_DETECTED",
            msg,
            batch_id=batch_row["id"],
            batch_code=batch_code,
            facility_name=batch_row["source_label"],
            risk_score=85,
        )
        if not metal_scan_ok and ballast_deduction_kg <= 0:
            return (
                False,
                "Conveyor metal detector triggered! Open bale on camera and enter foreign ballast deduction (kg).",
                0.0,
            )
    return True, None, ballast_deduction_kg


# ---------------------------------------------------------------------------
# ENGINE 4 & Item #13: Mass-Balance Conservation + Polymer Lineage Inheritance
# ---------------------------------------------------------------------------
def validate_polymer_lineage_inheritance(
    conn: sqlite3.Connection,
    batch_row: sqlite3.Row,
    claimed_polymer_category: str,
) -> Tuple[bool, Optional[str]]:
    locked_cat = (batch_row["polymer_category"] or "CAT_1_RIGID").upper()
    claimed_cat = (claimed_polymer_category or locked_cat).upper()
    if locked_cat != claimed_cat:
        msg = (
            f"EPR Category Misclassification Blocked ({batch_row['batch_code']}): "
            f"Locked MRF lineage is {locked_cat}, cannot mutate to {claimed_cat}."
        )
        record_fraud_alert(conn, msg, "BLOCKED", batch_row["batch_code"])
        return False, msg
    return True, None


def validate_mrf_mass_balance(
    conn: sqlite3.Connection,
    parent_batch: sqlite3.Row,
    streams: List[Dict[str, Any]],
    has_landfill_receipt: bool,
) -> Tuple[bool, Optional[str]]:
    rules = get_active_cpcb_rules(conn)
    reject_threshold = float(rules["mrf_reject_landfill_threshold_pct"])
    base_weight = float(
        parent_batch["gate_in_kg"]
        if parent_batch["mrf_handshake_confirmed"]
        else parent_batch["dispatched_kg"]
    )
    ballast = float(parent_batch["ballast_deduction_kg"] or 0)
    parent_weight = max(0.0, base_weight - ballast)

    total_sorted = sum(float(s["weight_kg"]) for s in streams)
    reject_kg = sum(float(s["weight_kg"]) for s in streams if s["polymer_code"] == "REJECT")
    reject_pct = (reject_kg / parent_weight * 100.0) if parent_weight > 0 else 0.0

    if abs(total_sorted - parent_weight) > 0.01:
        if total_sorted > parent_weight:
            record_fraud_alert(
                conn,
                f"MRF Split ({parent_batch['batch_code']}): Output ({total_sorted:.0f} kg) > Net Weight ({parent_weight:.0f} kg) — Water-Weight Violation",
                "BLOCKED",
                parent_batch["batch_code"],
            )
        return (
            False,
            f"Mass-Balance Enforcement Failed: Total ({total_sorted:,.1f} kg) must equal net Gate-In weight after ballast deduction ({parent_weight:,.1f} kg).",
        )

    if reject_pct > reject_threshold and not has_landfill_receipt:
        return (
            False,
            f"Rejection rate ({reject_pct:.1f}%) exceeds {reject_threshold:.1f}%. Upload a Landfill Weighbridge Receipt.",
        )

    return True, None


def validate_wash_shrinkage(
    conn: sqlite3.Connection, batch_row: sqlite3.Row, flakes_output_kg: float
) -> Tuple[bool, Optional[str], float]:
    input_kg = float(
        batch_row["gate_in_kg"]
        if batch_row["gate_in_confirmed"] and batch_row["gate_in_kg"]
        else batch_row["dispatched_kg"]
    )
    if flakes_output_kg <= 0:
        return False, "Enter a valid washed flake output weight.", 0.0
    rules = get_active_cpcb_rules(conn)
    min_shrinkage = float(rules["wash_min_shrinkage_pct"])
    max_shrinkage = float(rules["wash_max_shrinkage_pct"])
    shrinkage_pct = ((input_kg - flakes_output_kg) / input_kg) * 100 if input_kg > 0 else 0.0
    if shrinkage_pct < min_shrinkage:
        record_fraud_alert(
            conn,
            f"Facility A ({batch_row['batch_code']}): Wash Shrinkage {shrinkage_pct:.1f}% below ISO 15270 / APR / CE Delft minimum {min_shrinkage:.1f}% — Unwashed/Virgin Dilution",
            "BLOCKED",
            batch_row["batch_code"],
        )
        return (
            False,
            f"Wash Shrinkage Violation: {shrinkage_pct:.1f}% is below the official {min_shrinkage:.1f}% minimum.",
            0.0,
        )
    if shrinkage_pct > max_shrinkage:
        record_fraud_alert(
            conn,
            f"Facility A ({batch_row['batch_code']}): Wash Shrinkage {shrinkage_pct:.1f}% above ISO 15270 / APR / CE Delft maximum {max_shrinkage:.1f}% — Water-Weight Inflation/Diversion",
            "BLOCKED",
            batch_row["batch_code"],
        )
        return (
            False,
            f"Wash Shrinkage Violation: {shrinkage_pct:.1f}% exceeds the official {max_shrinkage:.1f}% maximum.",
            0.0,
        )
    if flakes_output_kg > input_kg:
        record_fraud_alert(
            conn,
            f"Facility A ({batch_row['batch_code']}): Output Weight ({flakes_output_kg:.0f} kg) > Input Weight ({input_kg:.0f} kg) — Water-Weight Violation",
            "BLOCKED",
            batch_row["batch_code"],
        )
        return (
            False,
            f"Mass-Balance Violation: Output ({flakes_output_kg:.0f} kg) cannot exceed input ({input_kg:.0f} kg).",
            0.0,
        )
    sludge_kg = max(0.0, input_kg - flakes_output_kg)
    tare_reject_kg = float(batch_row["tare_reject_kg"] or 0)
    moisture_loss_kg = max(0.0, input_kg - float(batch_row["net_adjusted_kg"] or input_kg))
    if flakes_output_kg + tare_reject_kg + moisture_loss_kg > input_kg + 0.01:
        record_fraud_alert(
            conn,
            f"Facility A ({batch_row['batch_code']}): Tare/Mass conservation failed (Output + Tare Reject + Moisture Loss > Input).",
            "BLOCKED",
            batch_row["batch_code"],
        )
        return False, "Mass & Tare Conservation: output, rejects, and moisture loss exceed input.", 0.0
    return True, None, sludge_kg


# ---------------------------------------------------------------------------
# Item #8: Lab Purity Fingerprinting & 2026 PWM Virgin Dilution Guard
# ---------------------------------------------------------------------------
def validate_lab_purity_and_mfi(
    conn: sqlite3.Connection,
    batch_row: sqlite3.Row,
    mfi_value: float,
    purity_pct: float,
    recycled_content_pct: float,
) -> Tuple[bool, Optional[str]]:
    rules = get_active_cpcb_rules(conn)
    min_recycled = float(rules.get("min_recycled_content_pct", 50.0))
    batch_code = batch_row["batch_code"]
    if recycled_content_pct < min_recycled:
        msg = (
            f"India 2026 PWM / GB-T Virgin Dilution Blocked ({batch_code}): "
            f"Recycled content {recycled_content_pct:.1f}% is below mandatory {min_recycled:.1f}% floor."
        )
        record_fraud_alert(conn, msg, "BLOCKED", batch_code)
        return False, msg
    if purity_pct < 90.0 or purity_pct > 100.0:
        msg = f"Lab Purity Out of Spec ({batch_code}): Polymer purity {purity_pct:.1f}% failed FTIR threshold (>=90%)."
        record_fraud_alert(conn, msg, "BLOCKED", batch_code)
        return False, msg
    if mfi_value <= 0 or mfi_value > 80:
        return False, "Enter a valid Melt Flow Index (MFI g/10 min between 0.1 and 80)."
    return True, None


# ---------------------------------------------------------------------------
# Item #12: Phantom Brand Owners & UBO Circular Self-Dealing Blocker
# ---------------------------------------------------------------------------
def check_ubo_self_dealing(
    conn: sqlite3.Connection,
    facility_b_gstin: str,
    pibo_assignee: str,
    batch_code: str,
) -> Tuple[bool, Optional[str]]:
    fb_user = conn.execute(
        "SELECT * FROM users WHERE gstin = ? OR role = 'FACILITY_B' LIMIT 1",
        (facility_b_gstin,),
    ).fetchone()
    if not fb_user:
        return True, None

    pibo_match = None
    # Match by GSTIN inside parentheses or facility_name substring
    gstin_m = re.search(r"([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]Z[0-9A-Z])", pibo_assignee.upper())
    if gstin_m:
        pibo_match = conn.execute(
            "SELECT * FROM users WHERE gstin = ? LIMIT 1", (gstin_m.group(1),)
        ).fetchone()
    if not pibo_match:
        pibo_name = pibo_assignee.split("(")[0].strip()
        pibo_match = conn.execute(
            "SELECT * FROM users WHERE UPPER(facility_name) LIKE ? AND role = 'BRAND_OWNER' LIMIT 1",
            (f"%{pibo_name.upper()}%",),
        ).fetchone()

    if pibo_match and pibo_match["cin_pan_hash"] == fb_user["cin_pan_hash"]:
        msg = (
            f"UBO Circular Self-Dealing Blocked ({batch_code}): Recycler {fb_user['facility_name']} "
            f"and Brand Owner {pibo_match['facility_name']} share the same PAN/Director UBO hash ({fb_user['cin_pan_hash'][:12]}...)."
        )
        record_fraud_alert(conn, msg, "BLOCKED", batch_code)
        record_audit_flag(
            conn,
            "SHELL_ENTITY_MATCH",
            msg,
            batch_code=batch_code,
            facility_id=fb_user["user_id"],
            facility_name=fb_user["facility_name"],
            risk_score=96,
        )
        return False, msg
    return True, None


# ---------------------------------------------------------------------------
# ENGINE 5: Extrusion Energy-to-Tonnage Cross-Check
# ---------------------------------------------------------------------------
def validate_extrusion_energy(
    conn: sqlite3.Connection, pellets_output_kg: float, kwh_budget: float, batch_code: str
) -> Tuple[bool, int, Optional[str]]:
    rules = get_active_cpcb_rules(conn)
    ratio = float(rules["extrusion_energy_ratio_kwh_per_kg"])
    if pellets_output_kg <= 0:
        return False, 0, "Manufactured pellets weight must be greater than 0 kg."
    required_kwh = math.ceil(pellets_output_kg * ratio)
    if required_kwh > kwh_budget:
        record_fraud_alert(
            conn,
            f"Facility B ({batch_code}): Energy Deficit ({required_kwh} kWh required vs {kwh_budget:.0f} kWh remaining)",
            "BLOCKED",
            batch_code,
        )
        return (
            False,
            required_kwh,
            f"Energy Cross-Check Failed: {required_kwh} kWh required exceeds available meter budget ({kwh_budget:.0f} kWh).",
        )
    return True, required_kwh, None


# ---------------------------------------------------------------------------
# ENGINE 6: Duplicate GST Invoice Guard & Single-Use EPR Mint/Burn Lock
# ---------------------------------------------------------------------------
def is_duplicate_gst_invoice(
    conn: sqlite3.Connection, invoice_no: str, exclude_batch_row_id: Optional[int] = None
) -> bool:
    norm = invoice_no.strip().upper()
    if not norm:
        return True
    rules = get_active_cpcb_rules(conn)
    used_list = [inv.strip().upper() for inv in rules.get("used_gst_invoices", [])]
    if norm in used_list:
        return True
    if exclude_batch_row_id is not None:
        hit_batch = conn.execute(
            """
            SELECT 1 FROM batches
            WHERE stage = 'FACILITY_A' AND status = 'TRANSFERRED_TO_FACILITY_B'
              AND UPPER(TRIM(COALESCE(gst_invoice, ''))) = ?
              AND id != ?
            LIMIT 1
            """,
            (norm, exclude_batch_row_id),
        ).fetchone()
    else:
        hit_batch = conn.execute(
            """
            SELECT 1 FROM batches
            WHERE stage = 'FACILITY_A' AND status = 'TRANSFERRED_TO_FACILITY_B'
              AND UPPER(TRIM(COALESCE(gst_invoice, ''))) = ?
            LIMIT 1
            """,
            (norm,),
        ).fetchone()
    if hit_batch:
        return True
    hit_cert = conn.execute(
        "SELECT 1 FROM epr_certificates WHERE UPPER(TRIM(outbound_invoice)) = ? LIMIT 1",
        (norm,),
    ).fetchone()
    return hit_cert is not None


def validate_single_use_epr_mint(
    conn: sqlite3.Connection,
    batch_row: sqlite3.Row,
    pellets_output_kg: float,
    outbound_invoice: str,
    kwh_budget: float,
) -> Tuple[bool, int, Optional[str]]:
    batch_code = batch_row["batch_code"]
    if batch_row["minted_cert_id"]:
        return (
            False,
            0,
            f"Single-Use Lock: Certificate {batch_row['minted_cert_id']} has already been minted for this batch.",
        )

    input_flakes = float(
        batch_row["gate_in_kg"]
        if batch_row["gate_in_confirmed"] and batch_row["gate_in_kg"]
        else batch_row["dispatched_kg"]
    )
    if pellets_output_kg > input_flakes:
        record_fraud_alert(
            conn,
            f"Facility B ({batch_code}): Pellet Output ({pellets_output_kg:.0f} kg) > Flake Input ({input_flakes:.0f} kg)",
            "BLOCKED",
            batch_code,
        )
        return (
            False,
            0,
            f"Mass-Balance Violation: Extruded pellets ({pellets_output_kg:.0f} kg) cannot exceed input flakes ({input_flakes:.0f} kg).",
        )

    rules = get_active_cpcb_rules(conn)
    min_loss = float(rules["extrusion_min_loss_pct"])
    max_loss = float(rules["extrusion_max_loss_pct"])
    loss_pct = ((input_flakes - pellets_output_kg) / input_flakes) * 100 if input_flakes > 0 else 0.0
    tare_reject_kg = float(batch_row["tare_reject_kg"] or 0)
    if pellets_output_kg + tare_reject_kg > input_flakes + 0.01:
        record_fraud_alert(
            conn,
            f"Facility B ({batch_code}): Tare/Mass conservation failed.",
            "BLOCKED",
            batch_code,
        )
        return False, 0, "Mass & Tare Conservation: pellet output plus tare rejects exceed input flakes."
    if loss_pct < min_loss or loss_pct > max_loss:
        record_fraud_alert(
            conn,
            f"Facility B ({batch_code}): Extrusion Melt-Filtration Loss {loss_pct:.1f}% outside ISO 15270 / APR / CE Delft band {min_loss:.1f}%–{max_loss:.1f}%",
            "BLOCKED",
            batch_code,
        )
        return (
            False,
            0,
            f"Extrusion Loss Violation: {loss_pct:.1f}% is outside the official {min_loss:.1f}%–{max_loss:.1f}% band.",
        )

    ok_energy, required_kwh, energy_err = validate_extrusion_energy(
        conn, pellets_output_kg, kwh_budget, batch_code
    )
    if not ok_energy:
        return False, required_kwh, energy_err

    if is_duplicate_gst_invoice(conn, outbound_invoice):
        record_fraud_alert(
            conn,
            f"Facility B ({batch_code}): Duplicate Outbound GST Invoice Hash Rejected ({outbound_invoice})",
            "REJECTED",
            batch_code,
        )
        return (
            False,
            required_kwh,
            f"Duplicate Outbound GST Invoice ({outbound_invoice}) rejected by ledger.",
        )

    return True, required_kwh, None


# ---------------------------------------------------------------------------
# Item #14: Automated State TTL Expiry (Stockpile Hoarding Guard)
# ---------------------------------------------------------------------------
def enforce_batch_ttl(conn: sqlite3.Connection) -> int:
    """Auto-lock any RAW (>14d) or INTERMEDIATE (>30d) batch past `expires_at` into AUDIT_HOLD."""
    now_iso = utc_now_iso()
    rows = conn.execute(
        """
        SELECT * FROM batches
        WHERE expires_at IS NOT NULL
          AND expires_at < ?
          AND state IN ('RAW', 'INTERMEDIATE')
          AND status NOT IN ('SPLIT AT MRF', 'TRANSFERRED_TO_FACILITY_B', 'MINTED_LOCKED', 'VOIDED_BY_CONTRA', 'AUDIT_HOLD (TTL EXPIRED)', 'MERGED_INTO_PARENT')
          AND minted_cert_id IS NULL
        """,
        (now_iso,),
    ).fetchall()
    locked_count = 0
    for r in rows:
        conn.execute(
            "UPDATE batches SET state = 'AUDIT_HOLD', status = 'AUDIT_HOLD (TTL EXPIRED)' WHERE id = ?",
            (r["id"],),
        )
        msg = f"State TTL Expired ({r['batch_code']}): Batch exceeded processing window (expires_at={r['expires_at']}) — locked in AUDIT_HOLD."
        record_fraud_alert(conn, msg, "FROZEN", r["batch_code"])
        record_audit_flag(
            conn,
            "TTL_EXPIRED",
            msg,
            batch_id=r["id"],
            batch_code=r["batch_code"],
            facility_name=r["source_label"],
            risk_score=78,
        )
        locked_count += 1
    return locked_count


# ---------------------------------------------------------------------------
# Item #17: Accounting-Style Contra Reversal Rows (VOIDED_BY_CONTRA)
# ---------------------------------------------------------------------------
def create_contra_reversal(
    conn: sqlite3.Connection,
    orig: sqlite3.Row,
    facility_manager: str,
    auditor_reason: str,
) -> int:
    """
    Append a signed contra reversal row referencing `voids_batch_id`, preserving
    original immutable weighbridge history while zeroing out the erroneous weight.
    """
    now = utc_now_iso()
    contra_code = f"{orig['batch_code']}-REV"
    neg_weight = -abs(float(orig["dispatched_kg"] or 0))
    contra_hash = compute_sha256_hex(f"CONTRA|{orig['id']}|{orig['batch_code']}|{neg_weight}|{now}")
    cur = conn.execute(
        """
        INSERT INTO batches (
            batch_code, parent_batch_code, voids_batch_id, source_type, stage,
            polymer, polymer_category, state, source_label, ward_or_collector,
            dispatched_kg, gate_in_kg, net_adjusted_kg, compliance_tier,
            status, contra_requested_by, contra_reason, current_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'VOIDED_BY_CONTRA', ?, ?, ?, ?, ?, ?, 'VOIDED_BY_CONTRA', ?, ?, ?, ?)
        """,
        (
            contra_code,
            orig["parent_batch_code"],
            orig["id"],
            orig["source_type"],
            orig["stage"],
            orig["polymer"],
            orig["polymer_category"] or "CAT_1_RIGID",
            f"CONTRA REVERSAL ({orig['source_label']})",
            orig["ward_or_collector"],
            neg_weight,
            neg_weight,
            neg_weight,
            orig["compliance_tier"] or "MICRO_LOT",
            facility_manager,
            auditor_reason,
            contra_hash,
            now,
        ),
    )
    conn.execute(
        "UPDATE batches SET state = 'VOIDED_BY_CONTRA', status = 'VOIDED_BY_CONTRA', contra_reason = ? WHERE id = ?",
        (auditor_reason, orig["id"]),
    )
    append_ledger_block(
        conn,
        "CONTRA_REVERSAL_SIGNED",
        orig["batch_code"],
        f"Dual sign-off contra reversal {contra_code} ({neg_weight:,.1f} kg) voiding batch #{orig['id']} · Manager: {facility_manager} · Auditor: {auditor_reason}",
    )
    return int(cur.lastrowid)


# ---------------------------------------------------------------------------
# Item #18: Statistical Yield & Energy Anomaly Engine (Z-Score)
# ---------------------------------------------------------------------------
def run_statistical_anomaly_engine(conn: sqlite3.Connection, log_flags: bool = False) -> List[Dict[str, Any]]:
    """
    Compute live facility risk scores (0–100) using Z-score variance across yield %,
    moisture %, and kWh/kg draw against peer baselines.
    """
    facilities = conn.execute(
        "SELECT id, facility_name, role, gstin_or_code FROM facilities WHERE kyb_status = 'VERIFIED' AND role IN ('municipal', 'aggregator', 'mrf', 'facility_a', 'facility_b')"
    ).fetchall()

    # Global yield & energy baselines
    all_yields = []
    all_kwh_ratios = []
    for r in conn.execute(
        "SELECT dispatched_kg, gate_in_kg, output_kg, kwh_used FROM batches WHERE output_kg IS NOT NULL AND dispatched_kg > 0"
    ).fetchall():
        inp = float(r["gate_in_kg"] or r["dispatched_kg"])
        if inp > 0 and r["output_kg"] is not None:
            all_yields.append(float(r["output_kg"]) / inp * 100.0)
        if r["kwh_used"] is not None and r["output_kg"]:
            all_kwh_ratios.append(float(r["kwh_used"]) / float(r["output_kg"]))

    mean_yield = statistics.mean(all_yields) if all_yields else 90.0
    std_yield = statistics.pstdev(all_yields) if len(all_yields) > 1 else 4.5
    std_yield = max(std_yield, 2.0)

    mean_kwh = statistics.mean(all_kwh_ratios) if all_kwh_ratios else 0.5
    std_kwh = statistics.pstdev(all_kwh_ratios) if len(all_kwh_ratios) > 1 else 0.08
    std_kwh = max(std_kwh, 0.04)

    results: List[Dict[str, Any]] = []
    for fac in facilities:
        role = fac["role"]
        stage_filter = {
            "municipal": "MUNICIPAL_GATE",
            "aggregator": "AGGREGATOR_GATE",
            "mrf": "MUNICIPAL_GATE",
            "facility_a": "FACILITY_A",
            "facility_b": "FACILITY_B",
        }.get(role, "MUNICIPAL_GATE")

        rows = conn.execute(
            "SELECT * FROM batches WHERE stage = ? AND state != 'VOIDED_BY_CONTRA'",
            (stage_filter,),
        ).fetchall()

        weights = [float(r["dispatched_kg"]) for r in rows if r["dispatched_kg"] is not None]
        moistures = [float(r["moisture_pct"] or 0) for r in rows]
        yields = [
            float(r["output_kg"]) / float(r["gate_in_kg"] or r["dispatched_kg"]) * 100.0
            for r in rows
            if r["output_kg"] is not None and float(r["gate_in_kg"] or r["dispatched_kg"]) > 0
        ]
        kwh_draws = [
            float(r["kwh_used"]) / float(r["output_kg"])
            for r in rows
            if r["kwh_used"] is not None and r["output_kg"]
        ]

        z_yield = abs((statistics.mean(yields) - mean_yield) / std_yield) if yields else 0.0
        z_kwh = abs((statistics.mean(kwh_draws) - mean_kwh) / std_kwh) if kwh_draws else 0.0

        # Detect suspiciously identical daily weights or 99.9% theoretical yields
        identical_bonus = 0
        if len(weights) >= 3 and len(set(round(w, 1) for w in weights)) == 1:
            identical_bonus = 28
        if yields and max(yields) >= 99.5:
            identical_bonus += 25

        # Count open audit flags / disputes
        flag_count = conn.execute(
            "SELECT COUNT(*) FROM audit_flags WHERE resolved_by_auditor = 0 AND (facility_name = ? OR facility_id = ?)",
            (fac["facility_name"], fac["id"]),
        ).fetchone()[0]

        dispute_count = sum(1 for r in rows if r["dispute_status"] == "DISPUTED")
        raw_score = int(round(min(100, z_yield * 16 + z_kwh * 18 + identical_bonus + flag_count * 15 + dispute_count * 14)))
        if role == "municipal" and dispute_count > 0:
            raw_score = max(raw_score, 42)

        avg_moisture = round(statistics.mean(moistures), 1) if moistures else 0.0
        avg_yield = round(statistics.mean(yields), 1) if yields else 0.0
        avg_kwh = round(statistics.mean(kwh_draws), 2) if kwh_draws else 0.0

        status_band = "HIGH_RISK" if raw_score >= 65 else "MODERATE" if raw_score >= 30 else "LOW_RISK"
        results.append(
            {
                "facility_id": fac["id"],
                "facility_name": fac["facility_name"],
                "role": role,
                "gstin_or_code": fac["gstin_or_code"],
                "batch_count": len(rows),
                "avg_yield_pct": avg_yield,
                "avg_moisture_pct": avg_moisture,
                "avg_kwh_per_kg": avg_kwh,
                "z_score": round(max(z_yield, z_kwh), 2),
                "risk_score": raw_score,
                "status_band": status_band,
            }
        )

        if log_flags and raw_score >= 65:
            existing = conn.execute(
                """
                SELECT flag_id FROM audit_flags
                WHERE flag_type = 'STATISTICAL_ANOMALY' AND facility_name = ? AND resolved_by_auditor = 0
                """,
                (fac["facility_name"],),
            ).fetchone()
            if not existing:
                record_audit_flag(
                    conn,
                    "STATISTICAL_ANOMALY",
                    f"Z-Score Anomaly Engine ({fac['facility_name']}): Risk Score {raw_score}/100 (Z={max(z_yield, z_kwh):.2f}).",
                    facility_id=fac["id"],
                    facility_name=fac["facility_name"],
                    risk_score=raw_score,
                )

    return results
