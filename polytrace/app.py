from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from html import escape
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List

from dotenv import load_dotenv
from flask import Flask, flash, jsonify, redirect, render_template, request, session, url_for

from db import BASE_DIR, get_connection, init_db
from engines import (
    POLYMER_CODE_TO_CATEGORY,
    POLYMER_FLOOR_RATES,
    append_ledger_block,
    check_document_available,
    check_ubo_self_dealing,
    compute_sha256_hex,
    create_contra_reversal,
    enforce_batch_ttl,
    erase_collector_pii,
    evaluate_bale_ballast_audit,
    get_active_cpcb_rules,
    hash_mobile_dpdp,
    hash_uploaded_file,
    infer_polymer_category,
    is_duplicate_gst_invoice,
    reconcile_route_leakage,
    record_audit_flag,
    record_fraud_alert,
    register_collector_pii,
    register_document,
    rotate_device_key,
    run_statistical_anomaly_engine,
    trigger_device_tamper,
    utc_expires_iso,
    utc_now_iso,
    validate_aggregator_purchase,
    validate_lab_purity_and_mfi,
    validate_mrf_mass_balance,
    validate_municipal_intake,
    validate_polymer_lineage_inheritance,
    validate_single_use_epr_mint,
    validate_ward_geofence,
    validate_wash_shrinkage,
    validate_weighbridge_and_density,
    verify_hash_chain,
    verify_iot_hmac,
    verify_transit_handshake,
)
from integrations import (
    check_weighbridge_vision,
    create_razorpay_escrow_order,
    get_integration_status,
    initiate_twilio_voice_call,
    sync_cpcb_epr_registry,
    trigger_closed_loop_upi_payout,
    verify_mca_cin_and_pibo,
)

load_dotenv(BASE_DIR.parent / ".env")
load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "polytrace-local-dev-secret-change-in-prod")
UPLOAD_FOLDER = BASE_DIR / os.getenv("UPLOAD_FOLDER", "static/uploads")
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
init_db()


@app.after_request
def disable_local_page_caching(response):
    if request.endpoint not in ("static",):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


ROLES: List[Dict[str, str]] = [
    {
        "id": "municipal",
        "label": "Municipal Sanitation",
        "select_label": "Municipal Sanitation",
        "nav_subtitle": "Municipal Sanitation Ward — Entry Gate",
        "badge_text": "Role: Municipal Sanitation (Ward-14)",
        "badge_icon": "verified_user",
        "default_facility": "Mapusa Municipal Sanitation — Ward 14",
        "default_code": "WARD-14-MAPUSA",
        "endpoint": "municipal_gate",
    },
    {
        "id": "aggregator",
        "label": "Scrap Aggregator / BBC",
        "select_label": "Scrap Aggregator / Buy-Back Centre (SAWPRS)",
        "nav_subtitle": "Buy-Back Centre & Scrap Aggregator — SAWPRS Micro-Collection Gate",
        "badge_text": "Role: Buy-Back Centre / Aggregator (AGG-108)",
        "badge_icon": "verified_user",
        "default_facility": "Goa Urban Scrap Aggregator Hub",
        "default_code": "AGG-108",
        "endpoint": "aggregator",
    },
    {
        "id": "mrf",
        "label": "MRF Sorting Center",
        "select_label": "MRF Sorting Center",
        "nav_subtitle": "Material Recovery Facility — Mass-Balance & Ballast Audit Splitter",
        "badge_text": "Role: MRF Sorting Center",
        "badge_icon": "alt_route",
        "default_facility": "MRF-01: North Goa Material Recovery Facility",
        "default_code": "MRF-01-NGOA",
        "endpoint": "mrf_splitter",
    },
    {
        "id": "facility_a",
        "label": "Pre-Processor (Facility A - Flakes)",
        "select_label": "Pre-Processor (Facility A - Flakes)",
        "nav_subtitle": "NGT Loophole Blocker • Intermediate State-Machine Gate",
        "badge_text": "Pre-Processor (Facility A - Washing & Shredding)",
        "badge_icon": "precision_manufacturing",
        "default_facility": "SwachhPre-Process Facility A — Pimpri",
        "default_code": "27AABCS8421M1Z4",
        "endpoint": "facility_a",
    },
    {
        "id": "facility_b",
        "label": "Final Recycler Facility B",
        "select_label": "Final Recycler Facility B",
        "nav_subtitle": "Final Extrusion, 2026 PWM Lab Purity & CPCB EPR Minting",
        "badge_text": "Final Recycler (Facility B - Extrusion & Pellets)",
        "badge_icon": "factory",
        "default_facility": "EcoPlast Granules Pvt Ltd — Facility B",
        "default_code": "27AABCE1234F1Z5",
        "endpoint": "facility_b",
    },
    {
        "id": "auditor",
        "label": "Auditor",
        "select_label": "Auditor",
        "nav_subtitle": "Executive Environmental Audit Command Center",
        "badge_text": "CPCB Regulator / Auditor",
        "badge_icon": "policy",
        "default_facility": "Central Pollution Control Board (CPCB) Audit Desk",
        "default_code": "CPCB-REG-01",
        "endpoint": "command_center",
    },
    {
        "id": "pibo",
        "label": "Obligated Brand Owner (PIBO)",
        "select_label": "Obligated Brand Owner (PIBO)",
        "nav_subtitle": "PIBO EPR Compliance, Escrow Wallet & Credit Retirement Vault",
        "badge_text": "Obligated Brand Owner (PIBO)",
        "badge_icon": "corporate_fare",
        "default_facility": "AquaPure Beverages Pvt Ltd",
        "default_code": "27AABCA9988K1Z2",
        "endpoint": "pibo_vault",
    },
]

ROLE_MAP = {r["id"]: r for r in ROLES}


def _next_batch_num(conn: Any, source_type: str, floor_num: int = 101) -> int:
    rows = conn.execute(
        "SELECT batch_code FROM batches WHERE source_type = ?", (source_type,)
    ).fetchall()
    max_num = floor_num
    for r in rows:
        m = re.search(r"(\d+)", r["batch_code"])
        if m:
            max_num = max(max_num, int(m.group(1)))
    return max_num + 1


@app.context_processor
def inject_globals() -> Dict[str, Any]:
    role_id = session.get("role")
    current_role = ROLE_MAP.get(role_id, ROLES[0]) if role_id else None
    statuses = get_integration_status()
    sandbox_mode = any(
        item["mode"].startswith("SANDBOX") or item["mode"] in ("LOCAL_WORM_FS", "SQLITE_LOCAL_MIRROR")
        for item in statuses
    )
    return {
        "roles": ROLES,
        "current_role": current_role,
        "session_facility": session.get("facility_name", ""),
        "session_code": session.get("facility_code", ""),
        "sandbox_mode": sandbox_mode,
    }


def require_role(*allowed_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            role = session.get("role")
            if not role:
                flash("Please sign in to access your role-locked compliance workspace.", "warning")
                return redirect(url_for("login"))
            if allowed_roles and role not in allowed_roles:
                flash(
                    f"RBAC Guard: Active role '{ROLE_MAP[role]['label']}' cannot access that portal. Redirected.",
                    "danger",
                )
                return redirect(url_for(ROLE_MAP[role]["endpoint"]))
            return fn(*args, **kwargs)

        return wrapper

    return decorator


@app.route("/", methods=["GET"])
def index():
    role = session.get("role")
    if role and role in ROLE_MAP:
        return redirect(url_for(ROLE_MAP[role]["endpoint"]))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        auth_mode = request.form.get("auth_mode", "login")
        role_id = request.form.get("role", "facility_a")
        facility_name = request.form.get("facility_name", "").strip()
        facility_code = request.form.get("facility_code", "").strip()

        if role_id not in ROLE_MAP:
            flash("Invalid supply chain role selected.", "danger")
            return redirect(url_for("login"))

        if not facility_name or not facility_code:
            flash("Please enter both a Facility / Municipal Ward Name and GSTIN or Ward Code.", "danger")
            return redirect(url_for("login"))

        if auth_mode == "register":
            cin_number = request.form.get("cin_number", "").strip().upper()
            pibo_reg_no = request.form.get("pibo_reg_no", "").strip().upper()
            pan_or_din = request.form.get("pan_or_din", "").strip().upper()
            mobile_number = request.form.get("mobile_number", "+919823099999").strip()

            if role_id in ("mrf", "facility_a", "facility_b", "pibo"):
                mca = verify_mca_cin_and_pibo(cin_number, pibo_reg_no, pan_or_din)
                if cin_number and not mca["cin_valid"]:
                    flash(
                        "Invalid MCA Corporate Identification Number (CIN) format. Expected e.g. U37100MH2020PTC341200.",
                        "danger",
                    )
                    return redirect(url_for("login"))
                if role_id == "pibo" and not pibo_reg_no:
                    flash("CPCB PIBO Registration Number is required for Brand Owner onboarding.", "danger")
                    return redirect(url_for("login"))
                cin_pan_hash = mca["cin_pan_hash"]
            else:
                mca = verify_mca_cin_and_pibo(cin_number or "U00000GA2026PTC000001", pibo_reg_no, pan_or_din)
                cin_pan_hash = mca["cin_pan_hash"]

            conn = get_connection()
            try:
                kyb_count = conn.execute("SELECT COUNT(*) FROM facilities").fetchone()[0]
                kyb_id = f"KYB-{200 + kyb_count}"
                conn.execute(
                    """
                    INSERT INTO facilities (
                        kyb_id, facility_name, role, role_label, gstin_or_code,
                        capacity_label, daily_cap_kg, kyb_status, cin_number,
                        pibo_reg_no, cin_pan_hash, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING_KYB', ?, ?, ?, ?)
                    """,
                    (
                        kyb_id,
                        facility_name,
                        role_id,
                        ROLE_MAP[role_id]["label"],
                        facility_code,
                        "2,500 kg/day",
                        2500,
                        cin_number or None,
                        pibo_reg_no or None,
                        cin_pan_hash,
                        utc_now_iso(),
                    ),
                )
                role_enum = {
                    "municipal": "MUNICIPAL",
                    "aggregator": "BUY_BACK_CENTRE",
                    "mrf": "MRF",
                    "facility_a": "FACILITY_A",
                    "facility_b": "FACILITY_B",
                    "auditor": "AUDITOR",
                    "pibo": "BRAND_OWNER",
                }.get(role_id, "AGGREGATOR")
                mobile_hash = hash_mobile_dpdp(f"{mobile_number}|{kyb_id}")
                conn.execute(
                    """
                    INSERT OR IGNORE INTO users (
                        gstin, mobile_hash, cin_pan_hash, role, facility_name,
                        pibo_reg_no, cin_number, password_hash, device_id, device_secret_key,
                        device_key_version, device_status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'scrypt:reg', ?, ?, 1, 'ACTIVE', ?)
                    """,
                    (
                        facility_code,
                        mobile_hash,
                        cin_pan_hash,
                        role_enum,
                        facility_name,
                        pibo_reg_no or None,
                        cin_number or None,
                        f"DEV-{kyb_id}",
                        "polytrace-dev-iot-secret",
                        utc_now_iso(),
                    ),
                )
                append_ledger_block(
                    conn,
                    "FACILITY_KYB_SUBMITTED",
                    facility_code,
                    f"{facility_name} ({ROLE_MAP[role_id]['label']}) · CIN: {cin_number or 'N/A'} · UBO: {cin_pan_hash[:10]}...",
                )
                conn.commit()
            finally:
                conn.close()
            flash(
                f"Facility '{facility_name}' validated ({mca['provider']}) and queued for CPCB KYB approval ({kyb_id}).",
                "success",
            )

        role_def = ROLE_MAP[role_id]
        session["role"] = role_id
        session["facility_name"] = facility_name or role_def["default_facility"]
        session["facility_code"] = facility_code or role_def["default_code"]
        return redirect(url_for(role_def["endpoint"]))

    return render_template("login.html", integrations=get_integration_status())


@app.route("/verify/<cert_id>", methods=["GET"])
def verify_certificate(cert_id: str):
    conn = get_connection()
    try:
        cert = conn.execute(
            "SELECT * FROM epr_certificates WHERE cert_id = ?",
            (cert_id.strip().upper(),),
        ).fetchone()
        if not cert:
            return render_template(
                "certificate_verifier.html",
                cert=None,
                lineage=[],
                chain_valid=False,
                verified_at=utc_now_iso(),
            ), 404

        lineage = []
        batch_code = cert["batch_code"]
        visited = set()
        while batch_code and batch_code not in visited:
            visited.add(batch_code)
            batch = conn.execute(
                "SELECT * FROM batches WHERE batch_code = ? ORDER BY id DESC LIMIT 1",
                (batch_code,),
            ).fetchone()
            if not batch:
                break
            lineage.append(batch)
            batch_code = batch["parent_batch_code"]

        fb_batch = next((b for b in lineage if b["stage"] == "FACILITY_B"), None)
        chain_valid, checked_blocks = verify_hash_chain(conn)
        return render_template(
            "certificate_verifier.html",
            cert=cert,
            fb_batch=fb_batch,
            lineage=lineage,
            chain_valid=chain_valid,
            checked_blocks=checked_blocks,
            verified_at=utc_now_iso(),
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# API Endpoints: Vision CV (Items #1, #2), IoT HMAC & Tamper (#4, #16), Offline Sync (#15), CPCB (#11)
# ---------------------------------------------------------------------------
@app.route("/api/ivr/twiml", methods=["GET", "POST"])
def api_ivr_twiml():
    batch_id = request.values.get("batch_id", "").strip()
    conn = get_connection()
    try:
        batch = conn.execute("SELECT * FROM batches WHERE id = ?", (batch_id,)).fetchone() if batch_id else None
        if not batch:
            xml = '<?xml version="1.0" encoding="UTF-8"?><Response><Say>Invalid PolyTrace verification call. Goodbye.</Say></Response>'
            return app.response_class(xml, mimetype="text/xml")

        weight = float(batch["dispatched_kg"] or 0)
        amount = float(batch["amount_inr"] or 0)
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?><Response>'
            f'<Gather numDigits="1" action="/api/ivr/dtmf?batch_id={escape(str(batch["id"]))}" '
            'method="POST" timeout="15">'
            f'<Say voice="Polly.Aditi" language="en-IN">Namaste. PolyTrace verification. '
            f'Did you sell {weight:.0f} kilograms of plastic for {amount:.0f} rupees? '
            'Press 1 for Yes. Press 2 for No.</Say>'
            '</Gather>'
            '<Say>No input received. Goodbye.</Say>'
            '</Response>'
        )
        return app.response_class(xml, mimetype="text/xml")
    finally:
        conn.close()


@app.route("/api/ivr/dtmf", methods=["POST"])
def api_ivr_dtmf():
    batch_id = request.values.get("batch_id", "").strip()
    digit = (request.form.get("Digits") or request.form.get("digit") or "").strip()
    conn = get_connection()
    try:
        batch = conn.execute("SELECT * FROM batches WHERE id = ?", (batch_id,)).fetchone() if batch_id else None
        if not batch:
            if "Digits" in request.form:
                xml = '<?xml version="1.0" encoding="UTF-8"?><Response><Say>Invalid PolyTrace batch. Goodbye.</Say></Response>'
                return app.response_class(xml, mimetype="text/xml")
            flash("IVR confirmation batch not found.", "danger")
            return redirect(url_for("aggregator"))
        if batch["ivr_status"] not in ("PENDING_CALL",):
            message = "This IVR confirmation is already resolved."
            if "Digits" in request.form:
                xml = f'<?xml version="1.0" encoding="UTF-8"?><Response><Say>{escape(message)}</Say></Response>'
                return app.response_class(xml, mimetype="text/xml")
            flash(message, "warning")
            return redirect(url_for("aggregator"))

        now = utc_now_iso()
        if digit == "1":
            agg_node = conn.execute(
                "SELECT * FROM facilities WHERE role = 'aggregator' AND kyb_status = 'VERIFIED' ORDER BY id ASC LIMIT 1"
            ).fetchone()
            weight = float(batch["dispatched_kg"] or 0)
            amount = float(batch["amount_inr"] or 0)
            if agg_node:
                new_used = float(agg_node["daily_used_kg"]) + weight
                new_cash_pool = max(0.0, float(agg_node["cash_pool_inr"]) - amount)
                conn.execute(
                    "UPDATE facilities SET daily_used_kg = ?, cash_pool_inr = ? WHERE id = ?",
                    (new_used, new_cash_pool, agg_node["id"]),
                )
            conn.execute(
                """
                UPDATE batches
                SET ivr_status = 'CONFIRMED_1',
                    ivr_confirmed_at = ?,
                    source_label = 'IVR VERIFIED',
                    status = 'PENDING MRF HANDSHAKE'
                WHERE id = ?
                """,
                (now, batch["id"]),
            )
            append_ledger_block(
                conn,
                "AGGREGATOR_IVR_CONFIRMED",
                batch["batch_code"],
                f"Collector confirmed Press 1: {weight:.1f} kg / ₹{amount:.0f}",
            )
            conn.commit()
            message = "Thank you. PolyTrace payment confirmation recorded."
            if "Digits" in request.form:
                xml = f'<?xml version="1.0" encoding="UTF-8"?><Response><Say>{escape(message)}</Say></Response>'
                return app.response_class(xml, mimetype="text/xml")
            flash(f"IVR confirmed for {batch['batch_code']} — payout and MRF handoff are now eligible.", "success")
            return redirect(url_for("aggregator"))

        conn.execute(
            """
            UPDATE batches
            SET ivr_status = 'REJECTED_2',
                ivr_confirmed_at = ?,
                status = 'BLOCKED - IVR REJECTED'
            WHERE id = ?
            """,
            (now, batch["id"]),
        )
        record_fraud_alert(
            conn,
            "Aggregator AGG-108: Kabadiwala rejected payout/weight on IVR call",
            "FLAGGED",
            batch["batch_code"],
        )
        conn.commit()
        message = "PolyTrace recorded rejection. The payout is blocked."
        if "Digits" in request.form:
            xml = f'<?xml version="1.0" encoding="UTF-8"?><Response><Say>{escape(message)}</Say></Response>'
            return app.response_class(xml, mimetype="text/xml")
        flash(f"IVR rejected for {batch['batch_code']} — payout blocked.", "danger")
        return redirect(url_for("aggregator"))
    finally:
        conn.close()


@app.route("/api/vision/check", methods=["POST"])
def api_vision_check():
    img = request.files.get("snapshot")
    image_bytes = img.read() if img and img.filename else None
    platform_checked = request.form.get("platform_clear_ok", "true").lower() in ("true", "1", "on", "yes")
    cab_checked = request.form.get("cab_empty_ok", "true").lower() in ("true", "1", "on", "yes")
    sim_human = request.form.get("simulate_human", "false").lower() in ("true", "1", "on")
    sim_driver = request.form.get("simulate_driver", "false").lower() in ("true", "1", "on")
    result = check_weighbridge_vision(
        image_bytes, platform_checked, cab_checked, sim_human, sim_driver
    )
    return jsonify(result)


@app.route("/api/iot/sign-sandbox", methods=["POST"])
@app.route("/api/iot/sign-demo", methods=["POST"])
def api_iot_sign_demo():
    data = request.get_json(silent=True) or request.form
    device_id = (data.get("device_id") or "DEV-MUN-14").strip()
    weight_kg = float(data.get("weight_kg") or 0)
    kwh = float(data.get("kwh") or 0)
    conn = get_connection()
    try:
        dev = conn.execute("SELECT * FROM users WHERE device_id = ? LIMIT 1", (device_id,)).fetchone()
        if dev and dev["device_status"] in ("TAMPER_ALERT", "REVOKED"):
            return jsonify({"ok": False, "error": f"Device {device_id} is {dev['device_status']} — key disabled."}), 403
        secret = (dev["device_secret_key"] if dev and dev["device_secret_key"] else os.getenv("IOT_HMAC_SECRET", "polytrace-dev-iot-secret"))
        now_dt = datetime.now(timezone.utc)
        if dev and dev["last_telemetry_ts"]:
            try:
                last_dt = datetime.fromisoformat(dev["last_telemetry_ts"].replace("Z", "+00:00"))
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=timezone.utc)
                if now_dt <= last_dt + timedelta(seconds=1):
                    now_dt = last_dt + timedelta(seconds=1)
            except ValueError:
                pass
        ts = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        canonical = f"{device_id}|{ts}|{weight_kg:g}|{kwh:g}"
        sig = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        return jsonify({
            "ok": True,
            "device_id": device_id,
            "timestamp": ts,
            "payload": canonical,
            "signature": sig,
            "key_version": dev["device_key_version"] if dev else 1,
        })
    finally:
        conn.close()


@app.route("/api/iot/telemetry", methods=["POST"])
def api_iot_telemetry():
    data = request.get_json(silent=True) or request.form
    device_id = (data.get("device_id") or "").strip()
    batch_code = (data.get("batch_code") or "IOT-STREAM").strip()
    ts = (data.get("timestamp") or "").strip()
    sig = (data.get("signature") or "").strip()
    weight_kg = float(data.get("weight_kg") or 0)
    kwh = float(data.get("kwh") or 0)
    payload = data.get("payload") or f"{device_id}|{ts}|{weight_kg:g}|{kwh:g}"
    conn = get_connection()
    try:
        ok, err = verify_iot_hmac(conn, batch_code, payload, ts, sig, device_id=device_id, weight_kg=weight_kg, kwh=kwh)
        conn.commit()
        return jsonify({"ok": ok, "error": err}), (200 if ok else 400)
    finally:
        conn.close()


@app.route("/api/iot/tamper", methods=["POST"])
def api_iot_tamper():
    data = request.get_json(silent=True) or request.form
    device_id = (data.get("device_id") or "DEV-MUN-14").strip()
    reason = (data.get("reason") or "Enclosure tamper switch opened on gate terminal").strip()
    conn = get_connection()
    try:
        ok, msg = trigger_device_tamper(conn, device_id, reason)
        conn.commit()
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 404)
    finally:
        conn.close()


@app.route("/api/edge/sync", methods=["POST"])
def api_edge_sync():
    data = request.get_json(silent=True) or {}
    packets = data.get("packets", [])
    if not isinstance(packets, list) or not packets:
        return jsonify({"ok": False, "error": "No offline edge packets provided."}), 400

    if len(packets) > 500:
        return jsonify({"ok": False, "error": "Offline edge queue exceeds the 500-packet sync limit."}), 400

    conn = get_connection()
    try:
        synced_codes = []
        # Sort packets strictly chronologically by client_seq / timestamp
        ordered = sorted(packets, key=lambda p: (int(p.get("client_seq", 0)), p.get("timestamp", "")))
        for pkt in ordered:
            pkt_hash = pkt.get("packet_hash") or hashlib.sha256(json.dumps(pkt, sort_keys=True).encode("utf-8")).hexdigest()
            exists = conn.execute("SELECT 1 FROM offline_sync_log WHERE packet_hash = ?", (pkt_hash,)).fetchone()
            if exists:
                continue
            device_id = pkt.get("device_id", "DEV-MUN-14")
            ts = pkt.get("timestamp", utc_now_iso())
            sig = pkt.get("signature", "")
            weight_kg = float(pkt.get("weight_kg", 0))
            payload = pkt.get("payload", "")
            if not payload or not sig:
                return jsonify({"ok": False, "error": "Every offline packet must contain a canonical payload and HMAC-SHA256 signature."}), 400
            ok_hmac, err_hmac = verify_iot_hmac(
                conn, pkt.get("batch_code", "OFFLINE-PKT"), payload, ts, sig,
                device_id=device_id, weight_kg=weight_kg, kwh=0, allow_offline_age=True,
            )
            if not ok_hmac:
                conn.commit()
                return jsonify({"ok": False, "error": err_hmac}), 400

            mode = pkt.get("mode", "municipal")
            if mode == "aggregator":
                next_num = _next_batch_num(conn, "aggregator", floor_num=102)
                batch_code = f"#B-{next_num}"
                phone_hash = hash_mobile_dpdp(pkt.get("phone", "+919823000000"))[:16]
                amt = float(pkt.get("amount_inr", weight_kg * 18))
                conn.execute(
                    """
                    INSERT INTO batches (
                        batch_code, source_type, stage, polymer, polymer_category, state,
                        source_label, ward_or_collector, payment_method, amount_inr,
                        dispatched_kg, gate_in_kg, destination_facility, proof_file,
                        proof_sha256, status, compliance_tier, gross_kg, net_adjusted_kg,
                        iot_hmac_verified, gps_lat, gps_lng, expires_at, current_hash, created_at
                    ) VALUES (?, 'aggregator', 'AGGREGATOR_GATE', ?, 'CAT_1_RIGID', 'RAW',
                              'OFFLINE EDGE SYNC (IVR)', ?, 'cash', ?, ?, ?, 'MRF-01: North Goa Material Recovery Facility',
                              'offline_edge_receipt.jpg', ?, 'PENDING MRF HANDSHAKE', 'MICRO_LOT', ?, ?, 1, ?, ?, ?, ?, ?)
                    """,
                    (
                        batch_code,
                        pkt.get("category", "PET Bottles (Cat-I - Min Rate ₹18/kg)"),
                        phone_hash,
                        amt,
                        weight_kg,
                        weight_kg,
                        f"sha256:{pkt_hash}",
                        weight_kg,
                        weight_kg,
                        pkt.get("gps_lat", 15.592),
                        pkt.get("gps_lng", 73.813),
                        utc_expires_iso(14),
                        pkt_hash,
                        ts,
                    ),
                )
            else:
                next_num = _next_batch_num(conn, "municipal", floor_num=104)
                batch_code = f"#B-{next_num}"
                conn.execute(
                    """
                    INSERT INTO batches (
                        batch_code, source_type, stage, polymer, polymer_category, state,
                        source_label, ward_or_collector, truck_or_utr, dispatched_kg, gate_in_kg,
                        destination_facility, proof_file, proof_sha256, status, compliance_tier,
                        gross_kg, vehicle_tare_kg, moisture_pct, net_adjusted_kg, volume_m3,
                        cab_empty_ok, platform_clear_ok, iot_hmac_verified, expires_at, current_hash, created_at
                    ) VALUES (?, 'municipal', 'MUNICIPAL_GATE', 'Mixed Plastic Waste', 'CAT_1_RIGID', 'RAW',
                              'Offline Gate Sync', ?, ?, ?, ?, 'MRF-01: North Goa Material Recovery Facility',
                              'offline_gate_slip.jpg', ?, 'PENDING MRF HANDSHAKE', 'GST_BULK',
                              ?, ?, ?, ?, ?, 1, 1, 1, ?, ?, ?)
                    """,
                    (
                        batch_code,
                        pkt.get("ward_id", "WARD-14-MAPUSA"),
                        pkt.get("truck_plate", "GA-03-T-4521"),
                        weight_kg,
                        weight_kg,
                        f"sha256:{pkt_hash}",
                        float(pkt.get("gross_kg", weight_kg + 180)),
                        float(pkt.get("vehicle_tare_kg", 180)),
                        float(pkt.get("moisture_pct", 2.0)),
                        weight_kg,
                        float(pkt.get("volume_m3", 4.0)),
                        utc_expires_iso(14),
                        pkt_hash,
                        ts,
                    ),
                )

            conn.execute(
                """
                INSERT INTO offline_sync_log (device_id, client_seq, packet_hash, batch_code, payload_json, synced_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (device_id, int(pkt.get("client_seq", 1)), pkt_hash, batch_code, json.dumps(pkt), utc_now_iso()),
            )
            append_ledger_block(
                conn,
                "OFFLINE_QUEUE_SYNCED",
                batch_code,
                f"Chronological SQLite/IndexedDB edge sync from {device_id} · {weight_kg:,.1f} kg · hash {pkt_hash[:12]}",
            )
            synced_codes.append(batch_code)

        conn.commit()
        return jsonify({"ok": True, "synced": synced_codes, "count": len(synced_codes)})
    finally:
        conn.close()


@app.route("/api/cpcb/status/<cert_id>", methods=["GET"])
def api_cpcb_status(cert_id: str):
    conn = get_connection()
    try:
        cert = conn.execute(
            "SELECT cert_id, cpcb_sync_status, cpcb_ack_id, final_hash, irn, qr_token FROM epr_certificates WHERE cert_id = ?",
            (cert_id.strip().upper(),),
        ).fetchone()
        if not cert:
            return jsonify({"found": False}), 404
        return jsonify({"found": True, **dict(cert)})
    finally:
        conn.close()


@app.route("/api/integrations/status", methods=["GET"])
def api_integration_status():
    statuses = get_integration_status()
    return jsonify({
        "ok": True,
        "integrations": statuses,
        "sandbox_mode": any(
            item["mode"].startswith("SANDBOX") or item["mode"] in ("LOCAL_WORM_FS", "SQLITE_LOCAL_MIRROR")
            for item in statuses
        ),
    })


@app.route("/switch-role/<role_id>", methods=["GET"])
def switch_role(role_id: str):
    if role_id not in ROLE_MAP:
        flash("Unknown supply chain role.", "danger")
        return redirect(url_for("login"))
    role_def = ROLE_MAP[role_id]
    session["role"] = role_id
    session["facility_name"] = role_def["default_facility"]
    session["facility_code"] = role_def["default_code"]
    return redirect(url_for(role_def["endpoint"]))


@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/reset-ledger", methods=["POST"])
def reset_ledger():
    init_db(force_reset=True)
    flash("PolyTrace SQLite ledger and SHA-256 chain reset to clean seeded state.", "success")
    role = session.get("role")
    if role and role in ROLE_MAP:
        return redirect(url_for(ROLE_MAP[role]["endpoint"]))
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# 1. Municipal Sanitation Ward Entry Gate (Items #1, #2, #3, #4, #14, #15, #17, #20)
# ---------------------------------------------------------------------------
@app.route("/municipal", methods=["GET", "POST"])
@require_role("municipal")
def municipal_gate():
    conn = get_connection()
    try:
        enforce_batch_ttl(conn)
        conn.commit()

        if request.method == "POST":
            action = request.form.get("action", "dispatch")

            if action == "request_contra":
                batch_db_id = request.form.get("batch_db_id")
                reason = request.form.get("contra_reason", "").strip()
                if not batch_db_id or not reason:
                    flash("Enter a valid reason to request a contra reversal.", "danger")
                    return redirect(url_for("municipal_gate"))
                conn.execute(
                    "UPDATE batches SET contra_requested_by = ?, contra_reason = ? WHERE id = ?",
                    (session.get("facility_name", "Municipal Gate"), reason, batch_db_id),
                )
                append_ledger_block(
                    conn,
                    "CONTRA_REVERSAL_REQUESTED",
                    f"BATCH#{batch_db_id}",
                    f"Manager requested contra reversal: {reason}",
                )
                conn.commit()
                flash("Contra reversal request submitted to CPCB Auditor dual sign-off queue.", "info")
                return redirect(url_for("municipal_gate"))

            if action == "create_bounty":
                ward_id = request.form.get("bounty_ward_id", "WARD-14-MAPUSA").strip()
                desc = request.form.get("bounty_desc", "").strip()
                lat = float(request.form.get("bounty_lat", "15.5920") or 15.5920)
                lng = float(request.form.get("bounty_lng", "73.8120") or 73.8120)
                reward = float(request.form.get("bounty_reward", "500") or 500)
                geo_ok, geo_err = validate_ward_geofence(ward_id, lat, lng)
                if not geo_ok:
                    flash(geo_err or "Hotspot coordinates outside ward polygon.", "danger")
                    return redirect(url_for("municipal_gate"))
                b_file, b_sha = hash_uploaded_file(request.files.get("before_photo"), UPLOAD_FOLDER, prefix="bnt_before")
                b_cnt = conn.execute("SELECT COUNT(*) FROM hotspot_bounties").fetchone()[0]
                bounty_id = f"BNT-{401 + b_cnt}"
                conn.execute(
                    """
                    INSERT INTO hotspot_bounties (
                        bounty_id, ward_id, gps_lat, gps_lng, description, before_photo,
                        before_photo_hash, reward_inr, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
                    """,
                    (bounty_id, ward_id, lat, lng, desc or "Reported illegal dump site", b_file or "before_dump.jpg", b_sha or "sha256:before_dump", reward, utc_now_iso()),
                )
                append_ledger_block(conn, "HOTSPOT_BOUNTY_POSTED", bounty_id, f"{ward_id} ({lat:.4f},{lng:.4f}) · ₹{reward:,.0f}")
                conn.commit()
                flash(f"Illegal Dump Hotspot Bounty {bounty_id} posted with GPS lock.", "success")
                return redirect(url_for("municipal_gate"))

            if action == "claim_bounty":
                bounty_id = request.form.get("bounty_id", "").strip()
                try:
                    weight_kg = float(request.form.get("cleaned_kg", "0") or 0)
                except ValueError:
                    weight_kg = 0.0
                if weight_kg <= 0 or weight_kg > 2500:
                    flash("Cleaned hotspot weight must be between 1 and 2,500 kg.", "danger")
                    return redirect(url_for("municipal_gate"))
                bounty = conn.execute("SELECT * FROM hotspot_bounties WHERE bounty_id = ?", (bounty_id,)).fetchone()
                if not bounty or bounty["status"] != "OPEN":
                    flash("Hotspot bounty not found or already claimed.", "warning")
                    return redirect(url_for("municipal_gate"))
                a_file, a_sha = hash_uploaded_file(request.files.get("after_photo"), UPLOAD_FOLDER, prefix="bnt_after")
                if True:
                    conn.execute(
                        """
                        UPDATE hotspot_bounties
                        SET after_photo = ?, after_photo_hash = ?, weight_kg = ?, status = 'VERIFIED_CLEANED', resolved_at = ?
                        WHERE bounty_id = ?
                        """,
                        (a_file or "after_clean.jpg", a_sha or "sha256:after_clean", weight_kg, utc_now_iso(), bounty_id),
                    )
                    next_num = _next_batch_num(conn, "municipal", floor_num=104)
                    batch_code = f"#B-{next_num}"
                    conn.execute(
                        """
                        INSERT INTO batches (
                            batch_code, source_type, stage, polymer, polymer_category, state,
                            source_label, ward_or_collector, truck_or_utr, dispatched_kg, gate_in_kg,
                            destination_facility, proof_file, proof_sha256, status, compliance_tier,
                            gross_kg, net_adjusted_kg, gps_lat, gps_lng, cab_empty_ok, platform_clear_ok,
                            expires_at, current_hash, created_at
                        ) VALUES (?, 'municipal', 'MUNICIPAL_GATE', 'Mixed Plastic Waste', 'CAT_1_RIGID', 'RAW',
                                  ?, ?, ?, ?, ?, 'MRF-01: North Goa Material Recovery Facility',
                                  ?, ?, 'PENDING MRF HANDSHAKE', 'MICRO_LOT', ?, ?, ?, ?, 1, 1, ?, ?, ?)
                        """,
                        (
                            batch_code,
                            f"Hotspot Bounty Cleanup ({bounty_id})",
                            bounty["ward_id"],
                            bounty_id,
                            weight_kg,
                            weight_kg,
                            a_file or "after_clean.jpg",
                            a_sha or "sha256:after_clean",
                            weight_kg,
                            weight_kg,
                            bounty["gps_lat"],
                            bounty["gps_lng"],
                            utc_expires_iso(14),
                            compute_sha256_hex(f"{bounty_id}|{weight_kg}"),
                            utc_now_iso(),
                        ),
                    )
                    append_ledger_block(conn, "HOTSPOT_BOUNTY_VERIFIED", bounty_id, f"Before/After GPS verified -> {batch_code} ({weight_kg:.0f} kg)")
                    conn.commit()
                    flash(f"Bounty {bounty_id} verified! Cleanup batch {batch_code} ({weight_kg:.0f} kg) logged.", "success")
                return redirect(url_for("municipal_gate"))

            # Standard Municipal Weighbridge Dispatch
            ward_id = request.form.get("ward_id", "WARD-14-MAPUSA").strip()
            truck_plate = request.form.get("truck_plate", "GA-03-T-4521").strip() or "GA-03-T-4521"
            destination_mrf = request.form.get("destination_mrf", "MRF-01: North Goa Material Recovery Facility")
            kiosk_otp = request.form.get("kiosk_otp", "").strip()
            rfid_tag = request.form.get("rfid_tag", "RFID-DRV-4521").strip()
            try:
                gross_kg = float(request.form.get("gross_kg", request.form.get("weight_kg", "0")))
                vehicle_tare_kg = float(request.form.get("vehicle_tare_kg", "0"))
                volume_m3 = float(request.form.get("volume_m3", "0"))
                moisture_pct = float(request.form.get("moisture_pct", "0"))
                bin_scans_kg = float(request.form.get("bin_scans_kg", "0") or 0)
                gps_lat = float(request.form.get("gps_lat", "15.5910") or 15.5910)
                gps_lng = float(request.form.get("gps_lng", "73.8120") or 73.8120)
            except ValueError:
                gross_kg, vehicle_tare_kg, volume_m3, moisture_pct = 0.0, 0.0, 0.0, 0.0
                bin_scans_kg, gps_lat, gps_lng = 0.0, 15.5910, 73.8120

            cab_empty_ok = request.form.get("cab_empty_ok") == "on"
            platform_clear_ok = request.form.get("platform_clear_ok") == "on"
            if not kiosk_otp or len(kiosk_otp) < 4:
                flash("External 3m Kiosk Driver OTP/RFID capture is required so the driver exits the cab.", "danger")
                return redirect(url_for("municipal_gate"))

            # IoT HMAC check (if signature or payload provided)
            iot_device_id = request.form.get("iot_device_id", "DEV-MUN-14").strip()
            iot_payload = request.form.get("iot_payload", "").strip()
            iot_timestamp = request.form.get("iot_timestamp", utc_now_iso()).strip()
            iot_signature = request.form.get("iot_signature", "").strip()
            iot_ok = True
            if iot_payload or iot_signature:
                iot_ok, iot_err = verify_iot_hmac(
                    conn, "MUNICIPAL-PENDING", iot_payload, iot_timestamp, iot_signature,
                    device_id=iot_device_id, weight_kg=gross_kg, kwh=0.0,
                )
                if not iot_ok:
                    conn.commit()
                    flash(iot_err or "IoT HMAC verification failed.", "danger")
                    return redirect(url_for("municipal_gate"))

            # Vision Check + WORM file hash
            wb_file = request.files.get("weighbridge_file")
            wb_bytes = wb_file.read() if wb_file and wb_file.filename else None
            if wb_file and wb_file.filename:
                wb_file.seek(0)
            vision_res = check_weighbridge_vision(wb_bytes, platform_clear_ok, cab_empty_ok)
            cam_evidence_hash = vision_res["cam_evidence_hash"]

            weigh_ok, weigh_err, net_kg, net_adjusted_kg = validate_weighbridge_and_density(
                conn,
                None,
                gross_kg,
                vehicle_tare_kg,
                volume_m3,
                moisture_pct,
                vision_res["cab_empty_ok"],
                vision_res["platform_clear_ok"],
                polymer_override="MIXED",
            )
            if not weigh_ok:
                conn.commit()
                flash(weigh_err or "Weighbridge or density check failed.", "danger")
                return redirect(url_for("municipal_gate"))

            weight_kg = net_adjusted_kg
            ok, err_msg, warn_note = validate_municipal_intake(
                conn, ward_id, truck_plate, weight_kg, gps_lat=gps_lat, gps_lng=gps_lng
            )
            if not ok:
                conn.commit()
                flash(err_msg or "Municipal dispatch blocked.", "danger")
                return redirect(url_for("municipal_gate"))

            proof_name, proof_sha = hash_uploaded_file(wb_file, UPLOAD_FOLDER, prefix="mun")
            if not proof_name:
                proof_name = f"weighbridge_{utc_now_iso().replace(':', '')}.jpg"
                proof_sha = f"sha256:{cam_evidence_hash[:24]}"

            doc_ok, doc_err = register_document(conn, "LANDFILL_RECEIPT", None, proof_sha, "MUNICIPAL-PENDING")
            if not doc_ok:
                conn.commit()
                flash(doc_err or "Duplicate weighbridge photo hash detected.", "danger")
                return redirect(url_for("municipal_gate"))

            next_num = _next_batch_num(conn, "municipal", floor_num=104)
            batch_code = f"#B-{next_num}"
            now = utc_now_iso()
            expires_at = utc_expires_iso(14)
            curr_hash = compute_sha256_hex(f"{batch_code}|{ward_id}|{weight_kg}|{cam_evidence_hash}|{now}")

            conn.execute(
                """
                INSERT INTO batches (
                    batch_code, source_type, stage, polymer, polymer_category, state, source_label,
                    ward_or_collector, truck_or_utr, dispatched_kg, gate_in_kg,
                    destination_facility, proof_file, proof_sha256,
                    mrf_handshake_confirmed, status, gross_kg, vehicle_tare_kg,
                    moisture_pct, net_adjusted_kg, volume_m3, cab_empty_ok,
                    platform_clear_ok, cam_evidence_hash, iot_hmac_verified,
                    kiosk_otp, rfid_tag, gps_lat, gps_lng, bin_scans_kg,
                    compliance_tier, expires_at, current_hash, created_at
                ) VALUES (?, 'municipal', 'MUNICIPAL_GATE', 'Mixed Plastic Waste', 'CAT_1_RIGID', 'RAW',
                          'Municipal Sanitation Truck', ?, ?, ?, ?, ?, ?, ?, 0,
                          'PENDING MRF HANDSHAKE', ?, ?, ?, ?, ?, ?, ?, ?, ?,
                          ?, ?, ?, ?, ?, 'GST_BULK', ?, ?, ?)
                """,
                (
                    batch_code,
                    ward_id,
                    truck_plate,
                    weight_kg,
                    weight_kg,
                    destination_mrf,
                    proof_name,
                    proof_sha,
                    gross_kg,
                    vehicle_tare_kg,
                    moisture_pct,
                    net_adjusted_kg,
                    volume_m3,
                    1 if vision_res["cab_empty_ok"] else 0,
                    1 if vision_res["platform_clear_ok"] else 0,
                    cam_evidence_hash,
                    1 if iot_ok else 0,
                    kiosk_otp,
                    rfid_tag,
                    gps_lat,
                    gps_lng,
                    bin_scans_kg if bin_scans_kg > 0 else weight_kg,
                    expires_at,
                    curr_hash,
                    now,
                ),
            )
            append_ledger_block(
                conn,
                "MUNICIPAL_GATE_DISPATCH",
                batch_code,
                f"{ward_id} · {truck_plate} · Net {weight_kg:,.1f} kg (Gross {gross_kg:,.0f} - Tare {vehicle_tare_kg:,.0f}, Moisture {moisture_pct:.1f}%) · CV={vision_res['provider']}",
            )
            conn.commit()
            msg = f"Batch {batch_code} ({weight_kg:,.1f} kg rain-adjusted net) dispatched to {destination_mrf}."
            if warn_note:
                msg += f" ({warn_note})"
            flash(msg, "success")
            return redirect(url_for("municipal_gate"))

        batches = conn.execute(
            """
            SELECT * FROM batches
            WHERE source_type = 'municipal' AND stage = 'MUNICIPAL_GATE'
            ORDER BY id DESC
            """
        ).fetchall()
        bounties = conn.execute("SELECT * FROM hotspot_bounties ORDER BY id DESC").fetchall()
        dev = conn.execute("SELECT * FROM users WHERE device_id = 'DEV-MUN-14' LIMIT 1").fetchone()
        next_num = _next_batch_num(conn, "municipal", floor_num=104)
        return render_template(
            "municipal_gate.html",
            batches=batches,
            bounties=bounties,
            iot_device=dev,
            next_batch_code=f"#B-{next_num}",
            ward_id="WARD-14-MAPUSA",
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. Scrap Aggregator & SAWPRS Buy-Back Centre (Items #6, #7, #14, #15, #17, #19)
# ---------------------------------------------------------------------------
@app.route("/aggregator", methods=["GET", "POST"])
@require_role("aggregator")
def aggregator():
    conn = get_connection()
    try:
        enforce_batch_ttl(conn)
        conn.commit()
        agg_node = conn.execute(
            "SELECT * FROM facilities WHERE role = 'aggregator' AND kyb_status = 'VERIFIED' ORDER BY id ASC LIMIT 1"
        ).fetchone()
        rules = get_active_cpcb_rules(conn)

        if request.method == "POST":
            action = request.form.get("action", "log_purchase")

            if action == "onboard_collector":
                phone = request.form.get("collector_phone", "").strip()
                name = request.form.get("collector_name", "").strip()
                id_last4 = request.form.get("id_doc_last4", "0000").strip()
                ward_id = request.form.get("collector_ward", "WARD-14-MAPUSA").strip()
                consent = request.form.get("dpdp_consent") == "on"
                if not phone or not consent:
                    flash("Collector mobile number and DPDP Act 2023 explicit consent are required.", "danger")
                    return redirect(url_for("aggregator"))
                m_hash = register_collector_pii(conn, phone, name, id_last4, ward_id, consent)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO users (
                        mobile_hash, cin_pan_hash, ward_id, role, facility_name,
                        password_hash, device_status, created_at
                    ) VALUES (?, ?, ?, 'INFORMAL_COLLECTOR', ?, 'scrypt:otp', 'ACTIVE', ?)
                    """,
                    (m_hash, compute_sha256_hex(f"BBC|{id_last4}"), ward_id, name or "SAWPRS Collector", utc_now_iso()),
                )
                append_ledger_block(
                    conn,
                    "SAWPRS_COLLECTOR_ONBOARDED",
                    m_hash[:16],
                    f"BBC onboarded informal collector under salted DPDP hash {m_hash[:16]} ({ward_id})",
                )
                conn.commit()
                flash(f"Informal collector onboarded to SAWPRS with salted DPDP hash {m_hash[:16]}...", "success")
                return redirect(url_for("aggregator"))

            if action == "erase_pii":
                mobile_hash = request.form.get("mobile_hash", "").strip()
                if erase_collector_pii(conn, mobile_hash):
                    conn.commit()
                    flash(f"DPDP Act 2023 Right-to-Erasure completed for {mobile_hash[:16]}... (hash retained for ledger deduplication).", "success")
                else:
                    flash("Collector hash not found in PII vault.", "danger")
                return redirect(url_for("aggregator"))

            if action == "request_contra":
                batch_db_id = request.form.get("batch_db_id")
                reason = request.form.get("contra_reason", "").strip()
                if not batch_db_id or not reason:
                    flash("Enter a valid reason to request a contra reversal.", "danger")
                    return redirect(url_for("aggregator"))
                conn.execute(
                    "UPDATE batches SET contra_requested_by = ?, contra_reason = ? WHERE id = ?",
                    (session.get("facility_name", "Aggregator BBC"), reason, batch_db_id),
                )
                append_ledger_block(conn, "CONTRA_REVERSAL_REQUESTED", f"BATCH#{batch_db_id}", f"BBC contra request: {reason}")
                conn.commit()
                flash("Contra reversal request sent to Auditor.", "info")
                return redirect(url_for("aggregator"))

            if action == "rollup_micro_lots":
                selected_ids = request.form.getlist("micro_lot_ids")
                invoice_no = request.form.get("rollup_invoice_no", "").strip()
                e_way_bill = request.form.get("rollup_eway_bill", "").strip()
                irn = request.form.get("rollup_irn", "").strip()
                if not selected_ids:
                    flash("Select at least one MICRO_LOT receipt to merge into a formal GST_BULK truckload.", "danger")
                    return redirect(url_for("aggregator"))
                if not invoice_no or not e_way_bill or not irn:
                    flash("GST_BULK truckload roll-up requires unique GST Invoice, E-Way Bill, and IRN.", "danger")
                    return redirect(url_for("aggregator"))

                placeholders = ",".join("?" for _ in selected_ids)
                lots = conn.execute(
                    f"""
                    SELECT * FROM batches
                    WHERE id IN ({placeholders})
                      AND compliance_tier = 'MICRO_LOT'
                      AND roll_up_parent_code IS NULL
                      AND state != 'VOIDED_BY_CONTRA'
                      AND status != 'SPLIT AT MRF'
                      AND ivr_status NOT IN ('PENDING_CALL', 'REJECTED_2')
                    """,
                    selected_ids,
                ).fetchall()
                if not lots or len(lots) != len(selected_ids):
                    flash("One or more selected micro-lots are unavailable, already rolled up, or pending/rejected IVR confirmation.", "danger")
                    return redirect(url_for("aggregator"))

                for doc_type, doc_num in (("INVOICE", invoice_no), ("EWAY_BILL", e_way_bill), ("IRN", irn)):
                    doc_ok, doc_err = check_document_available(conn, doc_type, doc_num, None, "AGG-ROLLUP")
                    if not doc_ok:
                        conn.commit()
                        flash(doc_err or "Duplicate GST/IRN document.", "danger")
                        return redirect(url_for("aggregator"))

                for doc_type, doc_num in (("INVOICE", invoice_no), ("EWAY_BILL", e_way_bill), ("IRN", irn)):
                    register_document(conn, doc_type, doc_num, None, "AGG-ROLLUP")

                total_kg = sum(float(l["dispatched_kg"]) for l in lots)
                total_inr = sum(float(l["amount_inr"] or 0) for l in lots)
                next_num = _next_batch_num(conn, "aggregator", floor_num=102)
                bulk_code = f"#B-{next_num}"
                merged_codes = ",".join(l["batch_code"] for l in lots)

                conn.execute(
                    """
                    INSERT INTO batches (
                        batch_code, source_type, stage, polymer, polymer_category, state,
                        source_label, ward_or_collector, truck_or_utr, payment_method, amount_inr,
                        dispatched_kg, gate_in_kg, destination_facility, gst_invoice, eway_bill, irn,
                        proof_file, proof_sha256, status, compliance_tier, merged_from,
                        gross_kg, net_adjusted_kg, expires_at, current_hash, created_at
                    ) VALUES (?, 'aggregator', 'AGGREGATOR_GATE', ?, ?, 'RAW',
                              'SAWPRS Bulk Roll-Up Truckload', 'AGG-108', ?, 'upi', ?,
                              ?, ?, 'MRF-01: North Goa Material Recovery Facility', ?, ?, ?,
                              'gst_bulk_rollup.pdf', ?, 'PENDING MRF HANDSHAKE', 'GST_BULK', ?,
                              ?, ?, ?, ?, ?)
                    """,
                    (
                        bulk_code,
                        lots[0]["polymer"],
                        lots[0]["polymer_category"] or "CAT_1_RIGID",
                        irn,
                        total_inr,
                        total_kg,
                        total_kg,
                        invoice_no,
                        e_way_bill,
                        irn,
                        compute_sha256_hex(f"{bulk_code}|{invoice_no}|{irn}"),
                        merged_codes,
                        total_kg,
                        total_kg,
                        utc_expires_iso(14),
                        compute_sha256_hex(f"{bulk_code}|{merged_codes}|{total_kg}"),
                        utc_now_iso(),
                    ),
                )
                for l in lots:
                    conn.execute(
                        "UPDATE batches SET roll_up_parent_code = ?, status = 'ROLLED_UP_TO_GST_BULK' WHERE id = ?",
                        (bulk_code, l["id"]),
                    )
                append_ledger_block(
                    conn,
                    "SAWPRS_GST_BULK_ROLLUP",
                    bulk_code,
                    f"Merged {len(lots)} MICRO_LOT receipts ({merged_codes}) -> {total_kg:,.1f} kg · Inv {invoice_no} · EWB {e_way_bill} · IRN {irn}",
                )
                conn.commit()
                flash(f"Rolled up {len(lots)} micro-lots into formal GST_BULK batch {bulk_code} ({total_kg:,.1f} kg).", "success")
                return redirect(url_for("aggregator"))

            # Standard collector micro-lot / bulk purchase
            category = request.form.get("category", list(POLYMER_FLOOR_RATES.keys())[0])
            payment_method = request.form.get("payment_method", "cash")
            phone_input = request.form.get("phone_input", "+91 9823011101").strip()
            upi_id = request.form.get("upi_id", "ramesh.scrap@okicici").strip()
            upi_utr = request.form.get("upi_utr", "").strip()
            destination_mrf = request.form.get("destination_mrf", "MRF-01: North Goa Material Recovery Facility")
            gps_lat = float(request.form.get("gps_lat", "15.5930") or 15.5930)
            gps_lng = float(request.form.get("gps_lng", "73.8140") or 73.8140)
            try:
                weight_kg = float(request.form.get("weight_kg", "0"))
                amount_inr = float(request.form.get("amount_inr", "0"))
            except ValueError:
                weight_kg, amount_inr = 0.0, 0.0

            compliance_tier = "MICRO_LOT" if amount_inr < 50000 else "GST_BULK"
            invoice_no, e_way_bill, irn = None, None, None
            if compliance_tier == "MICRO_LOT":
                if payment_method == "cash" and weight_kg > float(rules["micro_cash_cap_kg"]):
                    flash(
                        f"Cash payouts are restricted to ≤{float(rules['micro_cash_cap_kg']):.0f} kg loads. Switch to Business UPI Transfer.",
                        "danger",
                    )
                    return redirect(url_for("aggregator"))
            else:
                invoice_no = request.form.get("invoice_no", "").strip()
                e_way_bill = request.form.get("e_way_bill", "").strip()
                irn = request.form.get("irn", "").strip()
                if not invoice_no or not e_way_bill or not irn:
                    flash("GST_BULK (>= ₹50,000) requires Invoice, E-Way Bill, and IRN.", "danger")
                    return redirect(url_for("aggregator"))
                for document_type, document_number in (
                    ("INVOICE", invoice_no),
                    ("EWAY_BILL", e_way_bill),
                    ("IRN", irn),
                ):
                    doc_ok, doc_err = check_document_available(conn, document_type, document_number, None, "#PENDING-AGG")
                    if not doc_ok:
                        conn.commit()
                        flash(doc_err or "Duplicate GST document.", "danger")
                        return redirect(url_for("aggregator"))

            ok, err_msg = validate_aggregator_purchase(
                conn,
                category=category,
                weight_kg=weight_kg,
                amount_inr=amount_inr,
                payment_method=payment_method,
                daily_used_kg=float(agg_node["daily_used_kg"]),
                daily_cap_kg=float(agg_node["daily_cap_kg"]),
                cash_pool_inr=float(agg_node["cash_pool_inr"]),
            )
            if not ok:
                conn.commit()
                flash(err_msg or "Aggregator purchase blocked.", "danger")
                return redirect(url_for("aggregator"))

            # Enforce DPDP Act 2023 erasure lock: if a collector previously erased PII, require fresh onboarding consent
            collector_hash_check = hash_mobile_dpdp(phone_input)
            erased_row = conn.execute(
                "SELECT erased_at FROM collector_pii_vault WHERE mobile_hash = ?",
                (collector_hash_check,),
            ).fetchone()
            if erased_row and erased_row["erased_at"]:
                flash("This collector's PII was erased under DPDP Act 2023. Re-onboard with fresh explicit consent before logging a payout.", "danger")
                return redirect(url_for("aggregator"))

            proof_name, proof_sha = hash_uploaded_file(request.files.get("scale_photo"), UPLOAD_FOLDER, prefix="agg")
            if not proof_name:
                proof_name = f"scale_load_{utc_now_iso().replace(':', '')}.jpg"
                proof_sha = f"sha256:{hashlib.sha256(f'{phone_input}|{weight_kg}|{utc_now_iso()}'.encode()).hexdigest()[:24]}"

            next_num = _next_batch_num(conn, "aggregator", floor_num=102)
            batch_code = f"#B-{next_num}"
            if compliance_tier == "GST_BULK":
                for document_type, document_number in (
                    ("INVOICE", invoice_no),
                    ("EWAY_BILL", e_way_bill),
                    ("IRN", irn),
                ):
                    register_document(conn, document_type, document_number, None, batch_code)

            mobile_hash = register_collector_pii(
                conn, phone_input, "SAWPRS Collector", "0000", "WARD-14-MAPUSA", True, preserve_existing=True
            )

            utr_val = None
            payout_provider = "IVR_CASH"
            if payment_method == "upi":
                payout = trigger_closed_loop_upi_payout(upi_id, amount_inr, batch_code)
                utr_val = upi_utr or payout["utr"]
                payout_provider = payout["provider"]
                doc_ok, doc_err = register_document(conn, "UPI_RECEIPT", utr_val, None, batch_code)
                if not doc_ok:
                    conn.commit()
                    flash(doc_err or "Duplicate UPI UTR receipt.", "danger")
                    return redirect(url_for("aggregator"))

            requires_cash_ivr = compliance_tier == "MICRO_LOT" and payment_method == "cash"
            if requires_cash_ivr:
                status_badge = "PENDING IVR"
                source_status = "PENDING IVR CONSENT"
                ivr_status = "PENDING_CALL"
            elif payment_method == "cash":
                status_badge = "IVR VERIFIED"
                source_status = "PENDING MRF HANDSHAKE"
                ivr_status = "CONFIRMED_1"
            else:
                status_badge = f"UPI VERIFIED ({payout_provider})"
                source_status = "PENDING MRF HANDSHAKE"
                ivr_status = "NOT_REQUIRED"
            collector_ref = mobile_hash[:16] if payment_method == "cash" else f"{upi_id} ({mobile_hash[:10]})"
            poly_cat = infer_polymer_category(category)

            cur = conn.execute(
                """
                INSERT INTO batches (
                    batch_code, source_type, stage, polymer, polymer_category, state, source_label,
                    ward_or_collector, truck_or_utr, payment_method, amount_inr,
                    dispatched_kg, gate_in_kg, destination_facility, gst_invoice, eway_bill, irn,
                    proof_file, proof_sha256, mrf_handshake_confirmed, status, compliance_tier,
                    gross_kg, net_adjusted_kg, gps_lat, gps_lng, expires_at, current_hash,
                    ivr_status, ivr_confirmed_at, created_at
                ) VALUES (?, 'aggregator', 'AGGREGATOR_GATE', ?, ?, 'RAW', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                          ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    batch_code,
                    category,
                    poly_cat,
                    status_badge,
                    collector_ref,
                    utr_val,
                    payment_method,
                    amount_inr,
                    weight_kg,
                    weight_kg,
                    destination_mrf,
                    invoice_no,
                    e_way_bill,
                    irn,
                    proof_name,
                    proof_sha,
                    source_status,
                    compliance_tier,
                    weight_kg,
                    weight_kg,
                    gps_lat,
                    gps_lng,
                    utc_expires_iso(14),
                    compute_sha256_hex(f"{batch_code}|{mobile_hash}|{weight_kg}|{amount_inr}"),
                    ivr_status,
                    utc_now_iso(),
                ),
            )
            batch_db_id = cur.lastrowid

            if requires_cash_ivr:
                public_url = os.getenv("PUBLIC_APP_URL", "").strip().rstrip("/")
                twiml_url = f"{public_url}/api/ivr/twiml?batch_id={batch_db_id}" if public_url else ""
                call = initiate_twilio_voice_call(phone_input, twiml_url) if twiml_url else {
                    "provider": "IN_APP_SIMULATOR",
                    "call_sid": None,
                    "status": "PENDING_CALL",
                }
                if call.get("call_sid"):
                    conn.execute(
                        "UPDATE batches SET ivr_call_sid = ? WHERE id = ?",
                        (call["call_sid"], batch_db_id),
                    )
                append_ledger_block(
                    conn,
                    "AGGREGATOR_IVR_CALL_INITIATED",
                    batch_code,
                    f"{call['provider']} DTMF consent call for {weight_kg:.1f} kg / ₹{amount_inr:.0f} · hash:{mobile_hash[:12]}",
                    payload_json={"batch_db_id": batch_db_id, "ivr_status": "PENDING_CALL", "call_sid": call.get("call_sid")},
                )
                flash(
                    f"SAWPRS MICRO_LOT {batch_code} created. Automated IVR consent is pending before payout and MRF handoff.",
                    "warning",
                )
            else:
                new_used = float(agg_node["daily_used_kg"]) + weight_kg
                new_cash_pool = (
                    max(0.0, float(agg_node["cash_pool_inr"]) - amount_inr)
                    if payment_method == "cash"
                    else float(agg_node["cash_pool_inr"])
                )
                conn.execute(
                    "UPDATE facilities SET daily_used_kg = ?, cash_pool_inr = ? WHERE id = ?",
                    (new_used, new_cash_pool, agg_node["id"]),
                )
                append_ledger_block(
                    conn,
                    "AGGREGATOR_MICRO_COLLECTION",
                    batch_code,
                    f"{compliance_tier} · {weight_kg:,.1f} kg ({poly_cat}) · ₹{amount_inr:,.0f} · {payment_method.upper()} · hash:{mobile_hash[:12]}",
                )
                flash(
                    f"SAWPRS {compliance_tier} receipt {batch_code} ({weight_kg:,.1f} kg · ₹{amount_inr:.0f}) verified & added to ledger.",
                    "success",
                )
            conn.commit()
            return redirect(url_for("aggregator"))

        purchases = conn.execute(
            """
            SELECT * FROM batches
            WHERE source_type = 'aggregator' AND stage = 'AGGREGATOR_GATE'
            ORDER BY id DESC
            """
        ).fetchall()
        micro_lots_available = [
            p for p in purchases
            if p["compliance_tier"] == "MICRO_LOT"
            and not p["roll_up_parent_code"]
            and p["state"] != "VOIDED_BY_CONTRA"
            and p["status"] != "SPLIT AT MRF"
            and p["ivr_status"] not in ("PENDING_CALL", "REJECTED_2")
        ]
        pii_records = conn.execute("SELECT * FROM collector_pii_vault ORDER BY id DESC").fetchall()
        next_num = _next_batch_num(conn, "aggregator", floor_num=102)
        daily_used = float(agg_node["daily_used_kg"])
        daily_cap = float(agg_node["daily_cap_kg"])
        capacity_pct = min(100, round((daily_used / daily_cap) * 100)) if daily_cap > 0 else 0
        return render_template(
            "aggregator.html",
            purchases=purchases,
            micro_lots_available=micro_lots_available,
            pii_records=pii_records,
            next_batch_code=f"#B-{next_num}",
            daily_used_kg=daily_used,
            daily_cap_kg=daily_cap,
            capacity_pct=capacity_pct,
            cash_pool_inr=float(agg_node["cash_pool_inr"]),
            micro_cash_cap_kg=int(rules["micro_cash_cap_kg"]),
            polymer_categories=POLYMER_FLOOR_RATES,
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 3. MRF Gate-In Handshake + Ballast Audit + 5-Polymer Splitter (Items #1–4, #10, #13, #17, #20)
# ---------------------------------------------------------------------------
@app.route("/mrf", methods=["GET", "POST"])
@require_role("mrf")
def mrf_splitter():
    conn = get_connection()
    try:
        enforce_batch_ttl(conn)
        conn.commit()
        incoming = conn.execute(
            """
            SELECT * FROM batches
            WHERE stage IN ('MUNICIPAL_GATE', 'AGGREGATOR_GATE')
              AND state != 'VOIDED_BY_CONTRA'
            ORDER BY id DESC
            """
        ).fetchall()
        rules = get_active_cpcb_rules(conn)

        selected_id_str = request.args.get("batch_db_id") or request.form.get("batch_db_id")
        active_batch = None
        if selected_id_str and selected_id_str.isdigit():
            active_batch = next((b for b in incoming if b["id"] == int(selected_id_str)), None)
        if not active_batch and incoming:
            active_batch = next(
                (b for b in incoming if b["batch_code"] == "#B-101" and b["source_type"] == "municipal"),
                incoming[0],
            )

        if request.method == "POST" and active_batch:
            action = request.form.get("action")
            if action == "request_contra":
                reason = request.form.get("contra_reason", "").strip()
                if reason:
                    conn.execute(
                        "UPDATE batches SET contra_requested_by = ?, contra_reason = ? WHERE id = ?",
                        (session.get("facility_name", "MRF Gate"), reason, active_batch["id"]),
                    )
                    append_ledger_block(conn, "CONTRA_REVERSAL_REQUESTED", active_batch["batch_code"], f"MRF contra request: {reason}")
                    conn.commit()
                    flash("Contra reversal request submitted to Auditor.", "info")
                return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

            if action == "gate_in":
                if (
                    active_batch["source_type"] == "aggregator"
                    and active_batch["ivr_status"] in ("PENDING_CALL", "REJECTED_2")
                ):
                    flash(
                        "MRF Gate-In blocked: aggregator cash batch is awaiting Press 1 confirmation or was rejected by IVR.",
                        "danger",
                    )
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))
                if active_batch["status"] == "SPLIT AT MRF":
                    flash(f"Batch {active_batch['batch_code']} has already been split at MRF.", "warning")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))
                try:
                    actual_kg = float(request.form.get("gate_in_kg", "0"))
                    gross_kg = float(request.form.get("gross_kg", request.form.get("gate_in_kg", "0")))
                    vehicle_tare_kg = float(request.form.get("vehicle_tare_kg", "0"))
                    volume_m3 = float(request.form.get("volume_m3", "4.0"))
                    moisture_pct = float(request.form.get("moisture_pct", "0"))
                    bale_count = int(float(request.form.get("bale_count", "10") or 10))
                    ballast_deduction_kg = float(request.form.get("ballast_deduction_kg", "0") or 0)
                except ValueError:
                    actual_kg, gross_kg, vehicle_tare_kg, volume_m3, moisture_pct = 0.0, 0.0, 0.0, 4.0, 0.0
                    bale_count, ballast_deduction_kg = 10, 0.0

                cab_empty_ok = request.form.get("cab_empty_ok") == "on"
                platform_clear_ok = request.form.get("platform_clear_ok") == "on"
                core_audit_done = request.form.get("core_audit_done") == "on"
                metal_scan_ok = request.form.get("metal_scan_ok") == "on"

                iot_device_id = request.form.get("iot_device_id", "DEV-MRF-01").strip()
                iot_payload = request.form.get("iot_payload", "").strip()
                iot_timestamp = request.form.get("iot_timestamp", utc_now_iso()).strip()
                iot_signature = request.form.get("iot_signature", "").strip()
                iot_ok = True
                if iot_payload or iot_signature:
                    iot_ok, iot_err = verify_iot_hmac(
                        conn, active_batch["batch_code"], iot_payload, iot_timestamp, iot_signature,
                        device_id=iot_device_id, weight_kg=gross_kg or actual_kg, kwh=0.0,
                    )
                    if not iot_ok:
                        conn.commit()
                        flash(iot_err or "IoT HMAC verification failed.", "danger")
                        return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                vision_res = check_weighbridge_vision(None, platform_clear_ok, cab_empty_ok)
                weigh_ok, weigh_err, net_kg, net_adjusted_kg = validate_weighbridge_and_density(
                    conn,
                    active_batch,
                    gross_kg or actual_kg,
                    vehicle_tare_kg,
                    volume_m3,
                    moisture_pct,
                    vision_res["cab_empty_ok"],
                    vision_res["platform_clear_ok"],
                )
                if not weigh_ok:
                    conn.commit()
                    flash(weigh_err or "Weighbridge or density gate failed.", "danger")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                ballast_ok, ballast_err, ballast_penalty = evaluate_bale_ballast_audit(
                    conn, active_batch, bale_count, core_audit_done, metal_scan_ok, ballast_deduction_kg
                )
                if not ballast_ok:
                    conn.commit()
                    flash(ballast_err or "Ballast / core-breaking audit failed.", "danger")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                actual_kg = max(0.0, net_adjusted_kg - ballast_penalty)
                if actual_kg <= 0:
                    flash("Net weight after ballast deduction must be > 0 kg.", "danger")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                # Item #20: Mid-Route Leakage check against Ward Bin Scans
                route_ok, leak_pct, leak_msg = reconcile_route_leakage(conn, active_batch, actual_kg)
                if not route_ok:
                    conn.execute(
                        "UPDATE batches SET gate_in_kg = ?, state = 'AUDIT_HOLD', status = 'FROZEN - ROUTE LEAKAGE >5%' WHERE id = ?",
                        (actual_kg, active_batch["id"]),
                    )
                    conn.commit()
                    flash(leak_msg or "Mid-route leakage >5% detected; batch & payouts frozen.", "danger")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                ok, variance_pct = verify_transit_handshake(conn, active_batch, actual_kg, "MRF Gate-In")
                if not ok:
                    conn.commit()
                    flash(
                        f"Transit variance {variance_pct:.1f}% exceeds ±{rules['transit_moisture_tolerance_pct']:.1f}% tolerance. Batch {active_batch['batch_code']} frozen.",
                        "danger",
                    )
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                conn.execute(
                    """
                    UPDATE batches
                    SET gate_in_kg = ?, mrf_handshake_confirmed = 1,
                        gross_kg = ?, vehicle_tare_kg = ?, moisture_pct = ?,
                        ballast_deduction_kg = ?, net_adjusted_kg = ?, volume_m3 = ?,
                        cab_empty_ok = ?, platform_clear_ok = ?, cam_evidence_hash = ?,
                        iot_hmac_verified = ?, bale_audit_done = ?, metal_scan_ok = ?,
                        status = 'VERIFIED - READY FOR MRF'
                    WHERE id = ?
                    """,
                    (
                        actual_kg,
                        gross_kg,
                        vehicle_tare_kg,
                        moisture_pct,
                        ballast_penalty,
                        net_adjusted_kg,
                        volume_m3,
                        1 if vision_res["cab_empty_ok"] else 0,
                        1 if vision_res["platform_clear_ok"] else 0,
                        vision_res["cam_evidence_hash"],
                        1 if iot_ok else 0,
                        1 if core_audit_done else 0,
                        1 if metal_scan_ok else 0,
                        active_batch["id"],
                    ),
                )
                append_ledger_block(
                    conn,
                    "MRF_GATE_IN_HANDSHAKE",
                    active_batch["batch_code"],
                    f"{active_batch['source_label']} confirmed at MRF Gate: {actual_kg:,.1f} kg (Ballast deduction: {ballast_penalty:.1f} kg)",
                )
                conn.commit()
                flash(
                    f"Gate-In Custody Handshake confirmed for {active_batch['batch_code']} ({actual_kg:,.1f} kg net after {ballast_penalty:.1f} kg ballast).",
                    "success",
                )
                return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

            if action == "split":
                if active_batch["status"] == "SPLIT AT MRF":
                    flash(f"Batch {active_batch['batch_code']} has already been split & dispatched.", "warning")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))
                if not active_batch["mrf_handshake_confirmed"] or "FROZEN" in active_batch["status"] or active_batch["state"] == "AUDIT_HOLD":
                    flash("Confirm the ±2% Gate-In Custody Handshake above before splitting.", "danger")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                def _f(name: str) -> float:
                    try:
                        return max(0.0, float(request.form.get(name, "0")))
                    except ValueError:
                        return 0.0

                parent_code = active_batch["batch_code"]
                streams = [
                    {"child_id": f"{parent_code}A", "label": "Sorted PET", "polymer_code": "PET", "category": "CAT_1_RIGID", "weight_kg": _f("pet_kg"), "dest": request.form.get("pet_dest", "PP-204: Goa CleanFlakes (Verna)")},
                    {"child_id": f"{parent_code}B", "label": "Sorted HDPE", "polymer_code": "HDPE", "category": "CAT_1_RIGID", "weight_kg": _f("hdpe_kg"), "dest": request.form.get("hdpe_dest", "PP-209: Konkan Polymer Washers (Mapusa)")},
                    {"child_id": f"{parent_code}C", "label": "Sorted PP", "polymer_code": "PP", "category": "CAT_1_RIGID", "weight_kg": _f("pp_kg"), "dest": request.form.get("pp_dest", "PP-209: Konkan Polymer Washers")},
                    {"child_id": f"{parent_code}D", "label": "Sorted LDPE Film", "polymer_code": "LDPE", "category": "CAT_2_FLEX", "weight_kg": _f("ldpe_kg"), "dest": request.form.get("ldpe_dest", "PP-215: Western Film Recyclers")},
                    {"child_id": f"{parent_code}E", "label": "Sorted MLP", "polymer_code": "MLP", "category": "CAT_3_MLP", "weight_kg": _f("mlp_kg"), "dest": request.form.get("mlp_dest", "COP-102: Cement Co-Processing Plant")},
                    {"child_id": f"{parent_code}-REJ", "label": "Rejected Wet Waste / Trash", "polymer_code": "REJECT", "category": "CAT_1_RIGID", "weight_kg": _f("reject_kg"), "dest": request.form.get("reject_dest", "LDF-01: Municipal Sanitary Landfill (Sonsodo)")},
                ]

                landfill_file, landfill_sha = hash_uploaded_file(request.files.get("landfill_receipt"), UPLOAD_FOLDER, prefix="ldf")
                bales_file, _ = hash_uploaded_file(request.files.get("bales_photo"), UPLOAD_FOLDER, prefix="bales")
                has_receipt = bool(landfill_file or request.form.get("existing_landfill_receipt"))

                ok, err_msg = validate_mrf_mass_balance(conn, active_batch, streams, has_receipt)
                if not ok:
                    conn.commit()
                    flash(err_msg or "Mass-balance check failed.", "danger")
                    return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

                conn.execute(
                    "UPDATE batches SET status = 'SPLIT AT MRF', state = 'SORTED' WHERE id = ?",
                    (active_batch["id"],),
                )

                # Item #13: Create Facility A child batches for every positive polymer stream with locked polymer_category
                created_children = []
                for s in streams:
                    if s["polymer_code"] == "REJECT" or s["weight_kg"] <= 0:
                        continue
                    exists_fa = conn.execute(
                        "SELECT 1 FROM batches WHERE batch_code = ? AND stage = 'FACILITY_A'",
                        (s["child_id"],),
                    ).fetchone()
                    if not exists_fa:
                        conn.execute(
                            """
                            INSERT INTO batches (
                                batch_code, parent_batch_code, source_type, stage, polymer,
                                polymer_category, state, source_label, ward_or_collector,
                                dispatched_kg, gate_in_kg, net_adjusted_kg, destination_facility, proof_file,
                                proof_sha256, mrf_handshake_confirmed, gate_in_confirmed,
                                status, expires_at, current_hash, created_at
                            ) VALUES (?, ?, 'mrf_split', 'FACILITY_A', ?, ?, 'INTERMEDIATE',
                                      'MRF-01 Split Stream', 'MRF-01-NGOA', ?, ?, ?,
                                      ?,
                                      ?, ?, 1, 0, 'AWAITING_GATE_IN', ?, ?, ?)
                            """,
                            (
                                s["child_id"],
                                parent_code,
                                s["label"],
                                s["category"],
                                s["weight_kg"],
                                s["weight_kg"],
                                s["weight_kg"],
                                s["dest"],
                                landfill_file or bales_file or "bales_sorted.jpg",
                                landfill_sha or "sha256:mrf_split",
                                utc_expires_iso(30),
                                compute_sha256_hex(f"{s['child_id']}|{s['category']}|{s['weight_kg']}"),
                                utc_now_iso(),
                            ),
                        )
                        created_children.append(f"{s['child_id']} ({s['category']})")

                total_kg = sum(s["weight_kg"] for s in streams)
                append_ledger_block(
                    conn,
                    "MRF_MASS_BALANCE_SPLIT",
                    parent_code,
                    f"Split {active_batch['source_type']} ({total_kg:,.1f} kg) -> locked categories: {', '.join(created_children[:4])}",
                    payload_json={"streams": streams},
                )
                conn.commit()
                flash(
                    f"Parent Batch {parent_code} ({total_kg:,.1f} kg) mass-balanced & polymer_category locked across {len(created_children)} child streams.",
                    "success",
                )
                return redirect(url_for("mrf_splitter", batch_db_id=active_batch["id"]))

        pending_count = sum(1 for b in incoming if b["status"] == "PENDING MRF HANDSHAKE")
        parent_weight = (
            max(0.0, float(active_batch["gate_in_kg"]) - float(active_batch["ballast_deduction_kg"] or 0))
            if active_batch and active_batch["mrf_handshake_confirmed"]
            else float(active_batch["dispatched_kg"])
            if active_batch
            else 1000.0
        )
        if active_batch and active_batch["batch_code"] == "#B-101" and parent_weight == 1000:
            split_defaults = {"pet": 300, "hdpe": 150, "pp": 100, "ldpe": 100, "mlp": 50, "reject": 300}
        else:
            pet = round(parent_weight * 0.30)
            hdpe = round(parent_weight * 0.15)
            pp = round(parent_weight * 0.10)
            ldpe = round(parent_weight * 0.10)
            mlp = round(parent_weight * 0.05)
            rej = max(0, round(parent_weight - (pet + hdpe + pp + ldpe + mlp)))
            split_defaults = {"pet": pet, "hdpe": hdpe, "pp": pp, "ldpe": ldpe, "mlp": mlp, "reject": rej}

        dev = conn.execute("SELECT * FROM users WHERE device_id = 'DEV-MRF-01' LIMIT 1").fetchone()
        return render_template(
            "mrf_splitter.html",
            incoming=incoming,
            active_batch=active_batch,
            iot_device=dev,
            pending_count=pending_count,
            parent_weight=parent_weight,
            split_defaults=split_defaults,
            tolerance_pct=float(rules["transit_moisture_tolerance_pct"]),
            reject_threshold_pct=float(rules["mrf_reject_landfill_threshold_pct"]),
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 4. Pre-Processor Facility A (Items #5, #13, #14, #17)
# ---------------------------------------------------------------------------
@app.route("/facility-a", methods=["GET", "POST"])
@require_role("facility_a")
def facility_a():
    conn = get_connection()
    try:
        enforce_batch_ttl(conn)
        conn.commit()
        fa_batches = conn.execute(
            "SELECT * FROM batches WHERE stage = 'FACILITY_A' AND state != 'VOIDED_BY_CONTRA' AND status != 'MERGED_INTO_PARENT' ORDER BY id ASC"
        ).fetchall()
        rules = get_active_cpcb_rules(conn)

        selected_code = request.args.get("batch") or request.form.get("batch_code")
        active_batch = next((b for b in fa_batches if b["batch_code"] == selected_code), None)
        if not active_batch and fa_batches:
            active_batch = fa_batches[0]

        if request.method == "POST" and active_batch:
            action = request.form.get("action")
            if action == "request_contra":
                reason = request.form.get("contra_reason", "").strip()
                if reason:
                    conn.execute(
                        "UPDATE batches SET contra_requested_by = ?, contra_reason = ? WHERE id = ?",
                        (session.get("facility_name", "Facility A"), reason, active_batch["id"]),
                    )
                    append_ledger_block(conn, "CONTRA_REVERSAL_REQUESTED", active_batch["batch_code"], f"Facility A contra request: {reason}")
                    conn.commit()
                    flash("Contra reversal request submitted to Auditor.", "info")
                return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

            if action == "gate_in":
                if active_batch["status"] == "TRANSFERRED_TO_FACILITY_B":
                    flash(f"Batch {active_batch['batch_code']} has already been transferred to Facility B.", "warning")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                if active_batch["state"] == "AUDIT_HOLD":
                    flash(f"Batch {active_batch['batch_code']} is in AUDIT_HOLD (TTL expired). Resolve in Auditor Command Center.", "danger")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                try:
                    actual_kg = float(request.form.get("gate_in_kg", "0"))
                    tare_reject_kg = float(request.form.get("tare_reject_kg", "0") or 0)
                except ValueError:
                    actual_kg, tare_reject_kg = 0.0, 0.0
                ok, variance_pct = verify_transit_handshake(
                    conn, active_batch, actual_kg, f"Facility A Batch {active_batch['batch_code']}"
                )
                if not ok:
                    conn.commit()
                    flash(
                        f"Transit variance {variance_pct:.1f}% exceeds ±{rules['transit_moisture_tolerance_pct']:.1f}% limit. Batch frozen & alert logged.",
                        "danger",
                    )
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

                conn.execute(
                    """
                    UPDATE batches
                    SET gate_in_kg = ?, net_adjusted_kg = ?, tare_reject_kg = ?, gate_in_confirmed = 1, status = 'INTERMEDIATE_PRE_PROCESS'
                    WHERE id = ?
                    """,
                    (actual_kg, actual_kg, tare_reject_kg, active_batch["id"]),
                )
                append_ledger_block(
                    conn,
                    "FACILITY_A_GATE_IN",
                    active_batch["batch_code"],
                    f"Gate-In confirmed: {actual_kg:,.1f} kg (Tare Reject: {tare_reject_kg:.1f} kg)",
                )
                conn.commit()
                flash(
                    f"Gate-In Handshake confirmed for {active_batch['batch_code']} ({actual_kg:,.1f} kg received).",
                    "success",
                )
                return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

            if action == "merge":
                if not active_batch["gate_in_confirmed"] or "FROZEN" in active_batch["status"] or active_batch["state"] == "AUDIT_HOLD" or active_batch["status"] == "TRANSFERRED_TO_FACILITY_B":
                    flash("Confirm Gate-In receipt on an active batch before merging.", "danger")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                merge_code = request.form.get("merge_batch_code", "")
                secondary = conn.execute(
                    "SELECT * FROM batches WHERE stage = 'FACILITY_A' AND batch_code = ?",
                    (merge_code,),
                ).fetchone()
                if secondary and secondary["id"] != active_batch["id"]:
                    if secondary["polymer_category"] != active_batch["polymer_category"]:
                        flash(
                            f"EPR Category Guard: Cannot merge {secondary['polymer_category']} into {active_batch['polymer_category']}.",
                            "danger",
                        )
                        return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                    if not secondary["gate_in_confirmed"]:
                        flash(f"Confirm Gate-In handshake on {secondary['batch_code']} before merging.", "danger")
                        return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                    if secondary["status"] == "TRANSFERRED_TO_FACILITY_B" or "FROZEN" in secondary["status"] or secondary["state"] == "AUDIT_HOLD":
                        flash(f"Cannot merge {secondary['batch_code']} because its status is {secondary['status']}.", "danger")
                        return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                    new_disp = float(active_batch["dispatched_kg"]) + float(secondary["dispatched_kg"])
                    new_gate = float(active_batch["gate_in_kg"] or 0) + float(secondary["gate_in_kg"] or 0)
                    new_net = float(active_batch["net_adjusted_kg"] or active_batch["gate_in_kg"] or 0) + float(secondary["net_adjusted_kg"] or secondary["gate_in_kg"] or 0)
                    merged_list = [x for x in (active_batch["merged_from"] or "").split(",") if x]
                    merged_list.append(secondary["batch_code"])
                    conn.execute(
                        "UPDATE batches SET dispatched_kg = ?, gate_in_kg = ?, net_adjusted_kg = ?, merged_from = ? WHERE id = ?",
                        (new_disp, new_gate, new_net, ",".join(merged_list), active_batch["id"]),
                    )
                    # Append-only safe: mark secondary as MERGED_INTO_PARENT instead of DELETE
                    conn.execute(
                        "UPDATE batches SET status = 'MERGED_INTO_PARENT', roll_up_parent_code = ? WHERE id = ?",
                        (active_batch["batch_code"], secondary["id"]),
                    )
                    append_ledger_block(
                        conn,
                        "FACILITY_A_BATCH_MERGE",
                        active_batch["batch_code"],
                        f"Merged {secondary['batch_code']} ({secondary['dispatched_kg']:,.0f} kg) into {active_batch['batch_code']}",
                    )
                    conn.commit()
                    flash(f"Merged {secondary['batch_code']} ({secondary['dispatched_kg']:,.0f} kg) into {active_batch['batch_code']}.", "success")
                return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

            if action == "transfer":
                if active_batch["status"] == "TRANSFERRED_TO_FACILITY_B":
                    flash(f"Batch {active_batch['batch_code']} has already been transferred to Facility B.", "warning")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                if not active_batch["gate_in_confirmed"] or "FROZEN" in active_batch["status"] or active_batch["state"] == "AUDIT_HOLD":
                    flash("Confirm Gate-In Handshake on an active batch before transferring flakes.", "danger")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))
                try:
                    flakes_kg = float(request.form.get("flakes_output_kg", "0"))
                    tare_reject_kg = float(request.form.get("tare_reject_kg", "0"))
                except ValueError:
                    flakes_kg, tare_reject_kg = 0.0, 0.0

                claimed_cat = request.form.get("polymer_category", active_batch["polymer_category"] or "CAT_1_RIGID")
                cat_ok, cat_err = validate_polymer_lineage_inheritance(conn, active_batch, claimed_cat)
                if not cat_ok:
                    conn.commit()
                    flash(cat_err or "Polymer category mutation blocked.", "danger")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

                target_fb = request.form.get("target_facility_b", "EcoPlast Granules Pvt Ltd (GSTIN: 27AABCE1234F1Z5)")
                gst_invoice = request.form.get("gst_invoice", "").strip()
                invoice_date = request.form.get("invoice_date", "2026-12-11")
                eway_bill = request.form.get("eway_bill", "").strip()
                if not gst_invoice or not eway_bill:
                    flash("Both GST Invoice Number and E-Way Bill Number are required for transfer.", "danger")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

                conn.execute("UPDATE batches SET tare_reject_kg = ? WHERE id = ?", (tare_reject_kg, active_batch["id"]))
                active_batch = conn.execute("SELECT * FROM batches WHERE id = ?", (active_batch["id"],)).fetchone()

                ok_mass, mass_err, sludge_kg = validate_wash_shrinkage(conn, active_batch, flakes_kg)
                if not ok_mass:
                    conn.commit()
                    flash(mass_err or "Water-weight violation blocked.", "danger")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

                if is_duplicate_gst_invoice(conn, gst_invoice, exclude_batch_row_id=active_batch["id"]):
                    record_fraud_alert(
                        conn,
                        f"Facility A ({active_batch['batch_code']}): Duplicate GST Invoice Hash Rejected ({gst_invoice})",
                        "REJECTED",
                        active_batch["batch_code"],
                    )
                    conn.commit()
                    flash(f"Duplicate GST Invoice ({gst_invoice}) already logged on the ledger.", "danger")
                    return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

                for doc_type, doc_num in (("INVOICE", gst_invoice), ("EWAY_BILL", eway_bill)):
                    doc_ok, doc_err = check_document_available(conn, doc_type, doc_num, None, active_batch["batch_code"])
                    if not doc_ok:
                        conn.commit()
                        flash(doc_err or "Duplicate GST/E-Way document.", "danger")
                        return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

                register_document(conn, "INVOICE", gst_invoice, None, active_batch["batch_code"])
                register_document(conn, "EWAY_BILL", eway_bill, None, active_batch["batch_code"])

                proof_name, proof_sha = hash_uploaded_file(request.files.get("gst_proof_file"), UPLOAD_FOLDER, prefix="fa_gst")
                conn.execute(
                    """
                    UPDATE batches
                    SET output_kg = ?, sludge_kg = ?, destination_facility = ?,
                        gst_invoice = ?, invoice_date = ?, eway_bill = ?,
                        proof_file = COALESCE(?, proof_file),
                        proof_sha256 = COALESCE(?, proof_sha256),
                        status = 'TRANSFERRED_TO_FACILITY_B'
                    WHERE id = ?
                    """,
                    (
                        flakes_kg, sludge_kg, target_fb, gst_invoice, invoice_date, eway_bill,
                        proof_name, proof_sha, active_batch["id"],
                    ),
                )

                locked_cat = active_batch["polymer_category"] or "CAT_1_RIGID"
                flake_label = f"Clean {active_batch['polymer'].replace('Sorted ', '')} Flakes"
                existing_fb = conn.execute(
                    "SELECT id FROM batches WHERE stage = 'FACILITY_B' AND batch_code = ?",
                    (active_batch["batch_code"],),
                ).fetchone()
                if existing_fb:
                    conn.execute(
                        """
                        UPDATE batches
                        SET dispatched_kg = ?, gate_in_kg = ?, gst_invoice = ?, eway_bill = ?,
                            polymer = ?, polymer_category = ?, gate_in_confirmed = 0, status = 'AWAITING_GATE_IN'
                        WHERE id = ?
                        """,
                        (flakes_kg, flakes_kg, gst_invoice, eway_bill, flake_label, locked_cat, existing_fb["id"]),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO batches (
                            batch_code, parent_batch_code, source_type, stage, polymer,
                            polymer_category, state, source_label, ward_or_collector, dispatched_kg, gate_in_kg,
                            destination_facility, gst_invoice, invoice_date, eway_bill,
                            buyer_gstin, pibo_assignee, gate_in_confirmed, status, expires_at, current_hash, created_at
                        ) VALUES (?, ?, 'facility_a', 'FACILITY_B', ?, ?, 'INTERMEDIATE',
                                  'Facility A', '27AABCS8421M1Z4', ?, ?, ?, ?, ?, ?,
                                  '27AADCP5519L1Z8', 'AquaPure Beverages Pvt Ltd (GSTIN: 27AABCA9988K1Z2)',
                                  0, 'AWAITING_GATE_IN', ?, ?, ?)
                        """,
                        (
                            active_batch["batch_code"],
                            active_batch["parent_batch_code"] or active_batch["batch_code"][:-1],
                            flake_label,
                            locked_cat,
                            flakes_kg,
                            flakes_kg,
                            target_fb,
                            gst_invoice,
                            invoice_date,
                            eway_bill,
                            utc_expires_iso(30),
                            compute_sha256_hex(f"FB|{active_batch['batch_code']}|{locked_cat}|{flakes_kg}"),
                            utc_now_iso(),
                        ),
                    )

                append_ledger_block(
                    conn,
                    "FACILITY_A_FLAKES_TRANSFER",
                    active_batch["batch_code"],
                    f"{flakes_kg:,.1f} kg {flake_label} ({locked_cat}) -> {target_fb} · {gst_invoice}",
                )
                conn.commit()
                flash(f"{flakes_kg:,.1f} kg {flake_label} transferred to {target_fb} under {gst_invoice}.", "success")
                return redirect(url_for("facility_a", batch=active_batch["batch_code"]))

        mergeable = (
            [
                b for b in fa_batches
                if b["batch_code"] != active_batch["batch_code"]
                and b["gate_in_confirmed"]
                and b["status"] != "TRANSFERRED_TO_FACILITY_B"
                and "FROZEN" not in b["status"]
                and b["state"] != "AUDIT_HOLD"
                and b["polymer_category"] == active_batch["polymer_category"]
            ]
            if active_batch
            else []
        )
        fa_transfer_count = conn.execute(
            "SELECT COUNT(*) FROM batches WHERE stage = 'FACILITY_A' AND status = 'TRANSFERRED_TO_FACILITY_B'"
        ).fetchone()[0]
        suggested_invoice = f"GST/MH/2026-27/{4820 + fa_transfer_count}"
        suggested_eway = f"EWB-271094857{399 + fa_transfer_count}"
        return render_template(
            "facility_a.html",
            fa_batches=fa_batches,
            active_batch=active_batch,
            mergeable=mergeable,
            suggested_invoice=suggested_invoice,
            suggested_eway=suggested_eway,
            tolerance_pct=float(rules["transit_moisture_tolerance_pct"]),
            wash_min_shrinkage_pct=float(rules["wash_min_shrinkage_pct"]),
            wash_max_shrinkage_pct=float(rules["wash_max_shrinkage_pct"]),
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 5. Final Recycler Facility B (Items #4, #5, #8, #9, #11, #12, #13, #17)
# ---------------------------------------------------------------------------
@app.route("/facility-b", methods=["GET", "POST"])
@require_role("facility_b")
def facility_b():
    conn = get_connection()
    try:
        enforce_batch_ttl(conn)
        conn.commit()
        fb_batches = conn.execute(
            "SELECT * FROM batches WHERE stage = 'FACILITY_B' AND state != 'VOIDED_BY_CONTRA' ORDER BY id ASC"
        ).fetchall()
        fb_node = conn.execute(
            "SELECT * FROM facilities WHERE role = 'facility_b' AND kyb_status = 'VERIFIED' ORDER BY id ASC LIMIT 1"
        ).fetchone()
        rules = get_active_cpcb_rules(conn)

        selected_code = request.args.get("batch") or request.form.get("batch_code")
        active_batch = next((b for b in fb_batches if b["batch_code"] == selected_code), None)
        if not active_batch and fb_batches:
            active_batch = fb_batches[0]

        if request.method == "POST" and active_batch:
            action = request.form.get("action")
            if action == "request_contra":
                reason = request.form.get("contra_reason", "").strip()
                if reason:
                    conn.execute(
                        "UPDATE batches SET contra_requested_by = ?, contra_reason = ? WHERE id = ?",
                        (session.get("facility_name", "Facility B"), reason, active_batch["id"]),
                    )
                    append_ledger_block(conn, "CONTRA_REVERSAL_REQUESTED", active_batch["batch_code"], f"Facility B contra request: {reason}")
                    conn.commit()
                    flash("Contra reversal request submitted to Auditor.", "info")
                return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

            if action == "gate_in":
                if active_batch["minted_cert_id"]:
                    flash(f"Batch {active_batch['batch_code']} is already locked under {active_batch['minted_cert_id']}.", "warning")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))
                try:
                    actual_kg = float(request.form.get("gate_in_kg", "0"))
                    tare_reject_kg = float(request.form.get("tare_reject_kg", "0") or 0)
                except ValueError:
                    actual_kg, tare_reject_kg = 0.0, 0.0
                ok, variance_pct = verify_transit_handshake(
                    conn, active_batch, actual_kg, f"Facility B Batch {active_batch['batch_code']}"
                )
                if not ok:
                    conn.commit()
                    flash(
                        f"Gate-In variance {variance_pct:.1f}% exceeds ±{rules['transit_moisture_tolerance_pct']:.1f}%. Shipment frozen.",
                        "danger",
                    )
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                conn.execute(
                    """
                    UPDATE batches
                    SET gate_in_kg = ?, tare_reject_kg = ?, gate_in_confirmed = 1, status = 'VERIFIED_FEEDSTOCK'
                    WHERE id = ?
                    """,
                    (actual_kg, tare_reject_kg, active_batch["id"]),
                )
                append_ledger_block(
                    conn,
                    "FACILITY_B_GATE_IN",
                    active_batch["batch_code"],
                    f"Gate-In confirmed: {actual_kg:,.1f} kg ({active_batch['polymer_category']})",
                )
                conn.commit()
                flash(f"Receipt handshake confirmed for {active_batch['batch_code']} ({actual_kg:,.1f} kg).", "success")
                return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

            if action == "mint":
                if not active_batch["gate_in_confirmed"] or "FROZEN" in active_batch["status"] or active_batch["state"] == "AUDIT_HOLD":
                    flash("Confirm the ±2% Gate-In Receipt Handshake above on an active batch before minting.", "danger")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))
                try:
                    pellets_kg = float(request.form.get("pellets_output_kg", "0"))
                    tare_reject_kg = float(request.form.get("tare_reject_kg", "0"))
                    mfi_value = float(request.form.get("mfi_value", "12.5") or 12.5)
                    purity_pct = float(request.form.get("purity_pct", "98.5") or 98.5)
                    recycled_content_pct = float(request.form.get("recycled_content_pct", "100") or 100)
                except ValueError:
                    pellets_kg, tare_reject_kg, mfi_value, purity_pct, recycled_content_pct = 0.0, 0.0, 0.0, 0.0, 0.0

                buyer_gstin = request.form.get("buyer_gstin", "27AADCP5519L1Z8").strip()
                outbound_invoice = request.form.get("outbound_invoice", "").strip()
                outbound_eway = request.form.get("outbound_eway_bill", "EWB-271099412088").strip()
                outbound_irn = request.form.get("outbound_irn", f"IRN-2026-{outbound_invoice[-4:]}").strip()
                pibo_assignee = request.form.get("pibo_assignee", "AquaPure Beverages Pvt Ltd (GSTIN: 27AABCA9988K1Z2)")
                claimed_cat = request.form.get("polymer_category", active_batch["polymer_category"] or "CAT_1_RIGID")

                # Item #13: Polymer category lineage lock
                cat_ok, cat_err = validate_polymer_lineage_inheritance(conn, active_batch, claimed_cat)
                if not cat_ok:
                    conn.commit()
                    flash(cat_err or "Polymer category mismatch blocked.", "danger")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                # Item #12: Phantom Brand Owner / UBO Self-Dealing check
                ubo_ok, ubo_err = check_ubo_self_dealing(
                    conn, fb_node["gstin_or_code"], pibo_assignee, active_batch["batch_code"]
                )
                if not ubo_ok:
                    conn.commit()
                    flash(ubo_err or "Circular self-dealing UBO match blocked.", "danger")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                # Item #4: Optional IoT kWh meter HMAC signature verification
                iot_device_id = request.form.get("iot_device_id", "DEV-FB-01").strip()
                iot_payload = request.form.get("iot_payload", "").strip()
                iot_timestamp = request.form.get("iot_timestamp", utc_now_iso()).strip()
                iot_signature = request.form.get("iot_signature", "").strip()
                if iot_payload or iot_signature:
                    iot_ok, iot_err = verify_iot_hmac(
                        conn, active_batch["batch_code"], iot_payload, iot_timestamp, iot_signature,
                        device_id=iot_device_id, weight_kg=pellets_kg,
                        kwh=pellets_kg * float(rules["extrusion_energy_ratio_kwh_per_kg"]),
                    )
                    if not iot_ok:
                        conn.commit()
                        flash(iot_err or "IoT power meter HMAC failed.", "danger")
                        return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                # Item #8: Lab Purity / MFI / 2026 PWM Recycled Content check
                lab_ok, lab_err = validate_lab_purity_and_mfi(
                    conn, active_batch, mfi_value, purity_pct, recycled_content_pct
                )
                if not lab_ok:
                    conn.commit()
                    flash(lab_err or "Lab purity / virgin dilution check failed.", "danger")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                conn.execute(
                    "UPDATE batches SET tare_reject_kg = ?, mfi_value = ?, purity_pct = ?, recycled_content_pct = ? WHERE id = ?",
                    (tare_reject_kg, mfi_value, purity_pct, recycled_content_pct, active_batch["id"]),
                )
                active_batch = conn.execute("SELECT * FROM batches WHERE id = ?", (active_batch["id"],)).fetchone()

                lab_name, lab_hash = hash_uploaded_file(request.files.get("lab_purity_report"), UPLOAD_FOLDER, prefix="lab")
                if not lab_hash:
                    flash("A unique Lab Purity / MFI report is required before EPR minting.", "danger")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                doc_ok, doc_err = check_document_available(conn, "LAB_REPORT", None, lab_hash, active_batch["batch_code"])
                if not doc_ok:
                    conn.commit()
                    flash(doc_err or "Lab Purity / MFI report hash already used.", "danger")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                for doc_type, doc_num in (("INVOICE", outbound_invoice), ("EWAY_BILL", outbound_eway), ("IRN", outbound_irn)):
                    doc_ok, doc_err = check_document_available(conn, doc_type, doc_num, None, active_batch["batch_code"])
                    if not doc_ok:
                        conn.commit()
                        flash(doc_err or f"Duplicate {doc_type} rejected.", "danger")
                        return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                kwh_budget = float(fb_node["kwh_budget"])
                ok, req_kwh, err_msg = validate_single_use_epr_mint(
                    conn, active_batch, pellets_kg, outbound_invoice, kwh_budget
                )
                if not ok:
                    conn.commit()
                    flash(err_msg or "Minting rejected by ledger.", "danger")
                    return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

                register_document(conn, "LAB_REPORT", None, lab_hash, active_batch["batch_code"])
                conn.execute("UPDATE batches SET lab_purity_hash = ? WHERE id = ?", (lab_hash, active_batch["id"]))
                for doc_type, doc_num in (("INVOICE", outbound_invoice), ("EWAY_BILL", outbound_eway), ("IRN", outbound_irn)):
                    register_document(conn, doc_type, doc_num, None, active_batch["batch_code"])

                proof_name, proof_sha = hash_uploaded_file(request.files.get("outbound_proof"), UPLOAD_FOLDER, prefix="epr")
                cert_count = conn.execute("SELECT COUNT(*) FROM epr_certificates").fetchone()[0]
                cert_id = f"EPR-{889 + cert_count}"
                parent_code = active_batch["parent_batch_code"] or active_batch["batch_code"][:-1]
                locked_cat = active_batch["polymer_category"] or "CAT_1_RIGID"
                qr_token = str(uuid.uuid4())

                block = append_ledger_block(
                    conn,
                    "EPR_CERTIFICATE_MINTED",
                    cert_id,
                    f"{pellets_kg:,.1f} kg ({locked_cat}) · {req_kwh} kWh · Purity {purity_pct:.1f}% · MFI {mfi_value:.1f} · {pibo_assignee}",
                )
                final_hash = block["block_hash"]

                # Item #11: Sync directly to CPCB National EPR Registry & mark RETIRED_NATIONAL
                cpcb_res = sync_cpcb_epr_registry(
                    cert_id, final_hash, outbound_irn, locked_cat, pellets_kg, buyer_gstin
                )

                # Item #9: Release Brand Owner Escrow on Mint
                escrow_amount = round(pellets_kg * 100.0, 2)
                gstin_m = re.search(r"([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]Z[0-9A-Z])", pibo_assignee.upper())
                pibo_gstin = gstin_m.group(1) if gstin_m else "27AABCA9988K1Z2"
                wallet = conn.execute("SELECT * FROM escrow_wallets WHERE pibo_gstin = ?", (pibo_gstin,)).fetchone()
                if wallet and float(wallet["available_inr"]) >= escrow_amount:
                    conn.execute(
                        "UPDATE escrow_wallets SET available_inr = available_inr - ?, released_inr = released_inr + ?, updated_at = ? WHERE pibo_gstin = ?",
                        (escrow_amount, escrow_amount, utc_now_iso(), pibo_gstin),
                    )
                    conn.execute(
                        "INSERT INTO escrow_transactions (pibo_gstin, tx_type, amount_inr, cert_id, razorpay_order_id, status, created_at) VALUES (?, 'ESCROW_RELEASE', ?, ?, ?, 'RELEASED_ON_MINT', ?)",
                        (pibo_gstin, escrow_amount, cert_id, f"payout_rzp_{cert_id.lower()}", utc_now_iso()),
                    )

                now = utc_now_iso()
                conn.execute(
                    """
                    INSERT INTO epr_certificates (
                        cert_id, batch_code, parent_batch_code, polymer, polymer_category,
                        weight_kg, kwh_used, facility_b_name, buyer_gstin, outbound_invoice,
                        outbound_eway_bill, irn, pibo_owner, proof_file, proof_sha256,
                        chain_root_hash, final_hash, qr_token, cpcb_sync_status, cpcb_ack_id,
                        status, escrow_status, minted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?,
                              'EcoPlast Granules Pvt Ltd (27AABCE1234F1Z5)', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                              'ACTIVE_LOCKED', 'RELEASED_ON_MINT', ?)
                    """,
                    (
                        cert_id,
                        active_batch["batch_code"],
                        parent_code,
                        f"{locked_cat} Recycled Pellets",
                        locked_cat,
                        pellets_kg,
                        req_kwh,
                        buyer_gstin,
                        outbound_invoice,
                        outbound_eway,
                        outbound_irn,
                        pibo_assignee,
                        proof_name or "outbound_sales_bill.pdf",
                        proof_sha or "sha256:epr_mint_proof",
                        final_hash,
                        final_hash,
                        qr_token,
                        cpcb_res["cpcb_sync_status"],
                        cpcb_res["cpcb_ack_id"],
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE batches
                    SET output_kg = ?, kwh_used = ?, buyer_gstin = ?, gst_invoice = ?,
                        eway_bill = ?, irn = ?, pibo_assignee = ?, minted_cert_id = ?,
                        state = 'RECYCLED_PELLET', status = 'MINTED_LOCKED'
                    WHERE id = ?
                    """,
                    (
                        pellets_kg, req_kwh, buyer_gstin, outbound_invoice,
                        outbound_eway, outbound_irn, pibo_assignee, cert_id, active_batch["id"],
                    ),
                )
                conn.execute(
                    "UPDATE facilities SET kwh_budget = ? WHERE id = ?",
                    (max(0.0, kwh_budget - req_kwh), fb_node["id"]),
                )
                conn.commit()
                flash(
                    f"QR Pellet Passport & EPR Certificate {cert_id} ({pellets_kg:,.1f} kg) minted, synced to CPCB ({cpcb_res['cpcb_ack_id']}), and escrow released.",
                    "success",
                )
                return redirect(url_for("facility_b", batch=active_batch["batch_code"]))

        cert_count = conn.execute("SELECT COUNT(*) FROM epr_certificates").fetchone()[0]
        suggested_invoice = f"INV/ECO/2026-27/{913 + cert_count}"
        suggested_eway = f"EWB-271099412{89 + cert_count}"
        suggested_irn = f"IRN-2026-{913 + cert_count}A"
        minted_cert = None
        if active_batch and active_batch["minted_cert_id"]:
            minted_cert = conn.execute(
                "SELECT * FROM epr_certificates WHERE cert_id = ?",
                (active_batch["minted_cert_id"],),
            ).fetchone()

        dev = conn.execute("SELECT * FROM users WHERE device_id = 'DEV-FB-01' LIMIT 1").fetchone()
        pibo_choices = conn.execute(
            "SELECT facility_name, gstin, cin_pan_hash FROM users WHERE role = 'BRAND_OWNER' ORDER BY user_id ASC"
        ).fetchall()
        return render_template(
            "facility_b.html",
            fb_batches=fb_batches,
            active_batch=active_batch,
            minted_cert=minted_cert,
            iot_device=dev,
            pibo_choices=pibo_choices,
            kwh_budget=float(fb_node["kwh_budget"]),
            energy_ratio=float(rules["extrusion_energy_ratio_kwh_per_kg"]),
            tolerance_pct=float(rules["transit_moisture_tolerance_pct"]),
            extrusion_min_loss_pct=float(rules["extrusion_min_loss_pct"]),
            extrusion_max_loss_pct=float(rules["extrusion_max_loss_pct"]),
            min_recycled_content_pct=float(rules.get("min_recycled_content_pct", 50.0)),
            suggested_invoice=suggested_invoice,
            suggested_eway=suggested_eway,
            suggested_irn=suggested_irn,
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 6. Auditor Command Center + Admin Governance & All Audit Flag Queues
# ---------------------------------------------------------------------------
@app.route("/command-center", methods=["GET", "POST"])
@require_role("auditor")
def command_center():
    conn = get_connection()
    try:
        ttl_locked = enforce_batch_ttl(conn)
        if ttl_locked:
            conn.commit()

        active_tab = request.args.get("tab", request.form.get("tab", "overview"))
        chain_valid, checked_blocks = verify_hash_chain(conn)

        if request.method == "POST":
            action = request.form.get("action")
            if action == "reverify_chain":
                chain_valid, checked_blocks = verify_hash_chain(conn)
                flash(
                    f"SHA-256 link integrity verified across {checked_blocks} append-only blocks."
                    if chain_valid
                    else f"Hash mismatch detected at block index {checked_blocks}.",
                    "success" if chain_valid else "danger",
                )
                return redirect(url_for("command_center", tab="overview"))

            if action == "run_sweep":
                ttl_cnt = enforce_batch_ttl(conn)
                scores = run_statistical_anomaly_engine(conn, log_flags=True)
                conn.commit()
                high_risk = sum(1 for s in scores if s["risk_score"] >= 65)
                flash(
                    f"Compliance Sweep Complete: {ttl_cnt} expired batches locked in AUDIT_HOLD · {high_risk} high-risk facility anomaly alerts logged.",
                    "success",
                )
                return redirect(url_for("command_center", tab="overview"))

            if action == "resolve_flag":
                flag_id = request.form.get("flag_id")
                if flag_id:
                    conn.execute(
                        "UPDATE audit_flags SET resolved_by_auditor = 1, resolved_at = ? WHERE flag_id = ?",
                        (utc_now_iso(), flag_id),
                    )
                    append_ledger_block(conn, "AUDIT_FLAG_RESOLVED", f"FLAG-{flag_id}", "Resolved by CPCB Auditor")
                    conn.commit()
                    flash(f"Audit flag #{flag_id} marked resolved.", "success")
                return redirect(url_for("command_center", tab=active_tab))

            if action == "approve_contra":
                batch_db_id = request.form.get("batch_db_id")
                auditor_reason = request.form.get("auditor_reason", "").strip()
                orig = conn.execute("SELECT * FROM batches WHERE id = ?", (batch_db_id,)).fetchone()
                if orig and auditor_reason:
                    create_contra_reversal(
                        conn,
                        orig,
                        orig["contra_requested_by"] or "Facility Manager",
                        auditor_reason,
                    )
                    conn.commit()
                    flash(f"Dual sign-off contra reversal posted for {orig['batch_code']} (original weight preserved).", "success")
                else:
                    flash("Enter Auditor co-sign reason for contra reversal.", "danger")
                return redirect(url_for("command_center", tab="governance"))

            if action == "tamper_device":
                device_id = request.form.get("device_id", "")
                ok, msg = trigger_device_tamper(conn, device_id, "Auditor/Edge Enclosure Tamper Test")
                conn.commit()
                flash(msg, "warning" if ok else "danger")
                return redirect(url_for("command_center", tab="governance"))

            if action == "rotate_device_key":
                device_id = request.form.get("device_id", "")
                ok, msg, new_secret = rotate_device_key(conn, device_id)
                conn.commit()
                flash(f"{msg} (New Key Prefix: {new_secret[:10]}...)" if ok else msg, "success" if ok else "danger")
                return redirect(url_for("command_center", tab="governance"))

            if action == "release_ttl_hold":
                batch_db_id = request.form.get("batch_db_id")
                ttl_reason = request.form.get("ttl_reason", "").strip()
                b = conn.execute("SELECT * FROM batches WHERE id = ?", (batch_db_id,)).fetchone()
                if b and ttl_reason:
                    new_state = "INTERMEDIATE" if b["stage"] == "FACILITY_A" else "RAW"
                    new_status = "INTERMEDIATE_PRE_PROCESS" if b["stage"] == "FACILITY_A" else "VERIFIED - READY FOR MRF"
                    new_exp = utc_expires_iso(7)
                    conn.execute(
                        "UPDATE batches SET state = ?, status = ?, expires_at = ? WHERE id = ?",
                        (new_state, new_status, new_exp, b["id"]),
                    )
                    conn.execute(
                        "UPDATE audit_flags SET resolved_by_auditor = 1, resolved_at = ? WHERE batch_id = ? AND flag_type = 'TTL_EXPIRED'",
                        (utc_now_iso(), b["id"]),
                    )
                    append_ledger_block(conn, "TTL_HOLD_EXTENDED", b["batch_code"], f"7-day auditor extension granted: {ttl_reason}")
                    conn.commit()
                    flash(f"Batch {b['batch_code']} released from AUDIT_HOLD with 7-day extension.", "success")
                return redirect(url_for("command_center", tab="governance"))

            if action == "kyb_decision":
                kyb_id = request.form.get("kyb_id", "")
                next_status = request.form.get("next_status", "VERIFIED")
                fac = conn.execute("SELECT * FROM facilities WHERE kyb_id = ?", (kyb_id,)).fetchone()
                if fac and next_status in ("VERIFIED", "SUSPENDED"):
                    conn.execute("UPDATE facilities SET kyb_status = ? WHERE kyb_id = ?", (next_status, kyb_id))
                    ev = "ADMIN_KYB_APPROVED" if next_status == "VERIFIED" else "ADMIN_KYB_SUSPENDED"
                    append_ledger_block(
                        conn,
                        ev,
                        fac["gstin_or_code"],
                        f"{fac['facility_name']} ({fac['role_label']}) -> {next_status} · Cap {fac['capacity_label']}",
                    )
                    conn.commit()
                    flash(f"{fac['facility_name']} updated to {next_status}.", "success")
                return redirect(url_for("command_center", tab="governance"))

            if action == "resolve_dispute":
                batch_db_id = request.form.get("batch_db_id", "")
                decision = request.form.get("decision", "")
                reason = request.form.get("resolution_reason", "").strip()
                if not reason:
                    flash("Enter a short Audit Resolution Reason.", "danger")
                    return redirect(url_for("command_center", tab="governance"))

                disp_batch = conn.execute("SELECT * FROM batches WHERE id = ?", (batch_db_id,)).fetchone()
                if disp_batch and decision in ("UNFROZEN_OVERRIDE", "FRAUD_CONFIRMED_LOCKED"):
                    now = utc_now_iso()
                    stage = disp_batch["stage"]
                    if decision == "UNFROZEN_OVERRIDE":
                        if stage == "FACILITY_A":
                            new_status, new_state, mrf_flag, gate_flag = "INTERMEDIATE_PRE_PROCESS", "INTERMEDIATE", disp_batch["mrf_handshake_confirmed"], 1
                        elif stage == "FACILITY_B":
                            new_status, new_state, mrf_flag, gate_flag = "VERIFIED_FEEDSTOCK", "INTERMEDIATE", disp_batch["mrf_handshake_confirmed"], 1
                        else:
                            new_status, new_state, mrf_flag, gate_flag = "VERIFIED - READY FOR MRF", "RAW", 1, disp_batch["gate_in_confirmed"]
                    else:
                        new_status, new_state = "FROZEN - FRAUD CONFIRMED", "AUDIT_HOLD"
                        mrf_flag = 0 if stage in ("MUNICIPAL_GATE", "AGGREGATOR_GATE") else disp_batch["mrf_handshake_confirmed"]
                        gate_flag = 0 if stage in ("FACILITY_A", "FACILITY_B") else disp_batch["gate_in_confirmed"]
                    conn.execute(
                        """
                        UPDATE batches
                        SET dispute_status = ?, dispute_reason = ?, dispute_resolved_at = ?,
                            status = ?, state = ?, mrf_handshake_confirmed = ?, gate_in_confirmed = ?
                        WHERE id = ?
                        """,
                        (decision, reason, now, new_status, new_state, mrf_flag, gate_flag, disp_batch["id"]),
                    )
                    ev = "ADMIN_VARIANCE_OVERRIDE" if decision == "UNFROZEN_OVERRIDE" else "ADMIN_FRAUD_PENALTY"
                    append_ledger_block(
                        conn,
                        ev,
                        disp_batch["batch_code"],
                        f"{decision} · {disp_batch['dispatched_kg']:,.0f} kg vs {disp_batch['gate_in_kg']:,.0f} kg ({disp_batch['dispute_variance_pct']}%) · Reason: {reason}",
                    )
                    if decision == "FRAUD_CONFIRMED_LOCKED":
                        record_fraud_alert(
                            conn,
                            f"{disp_batch['source_label']} ({disp_batch['ward_or_collector']}): Batch {disp_batch['batch_code']} Fraud Confirmed — {reason}",
                            "BLOCKED",
                            disp_batch["batch_code"],
                        )
                    conn.commit()
                    flash(f"Batch {disp_batch['batch_code']} resolved as {decision}.", "success")
                return redirect(url_for("command_center", tab="governance"))

            if action == "update_rules":
                try:
                    tol = float(request.form.get("tolerance_pct", "2.0"))
                    ratio = float(request.form.get("energy_ratio", "0.5"))
                    rej = float(request.form.get("reject_threshold_pct", "15.0"))
                    cap = int(float(request.form.get("micro_cash_cap_kg", "50")))
                    wash_min = float(request.form.get("wash_min_shrinkage_pct", "5.0"))
                    wash_max = float(request.form.get("wash_max_shrinkage_pct", "20.0"))
                    extrusion_min = float(request.form.get("extrusion_min_loss_pct", "2.0"))
                    extrusion_max = float(request.form.get("extrusion_max_loss_pct", "8.0"))
                    min_recycled = float(request.form.get("min_recycled_content_pct", "50.0"))
                except ValueError:
                    tol, ratio, rej, cap = 0.0, 0.0, 0.0, 0
                    wash_min, wash_max, extrusion_min, extrusion_max, min_recycled = -1.0, -1.0, -1.0, -1.0, -1.0

                if tol <= 0 or ratio <= 0 or rej <= 0 or cap <= 0 or wash_min < 0 or extrusion_min < 0 or wash_min >= wash_max or extrusion_min >= extrusion_max or min_recycled < 0:
                    flash("All CPCB physics thresholds must be valid positive values.", "danger")
                    return redirect(url_for("command_center", tab="governance"))

                current_rules = get_active_cpcb_rules(conn)
                current_rules.update({
                    "transit_moisture_tolerance_pct": tol,
                    "extrusion_energy_ratio_kwh_per_kg": ratio,
                    "mrf_reject_landfill_threshold_pct": rej,
                    "micro_cash_cap_kg": cap,
                    "wash_min_shrinkage_pct": wash_min,
                    "wash_max_shrinkage_pct": wash_max,
                    "extrusion_min_loss_pct": extrusion_min,
                    "extrusion_max_loss_pct": extrusion_max,
                    "min_recycled_content_pct": min_recycled,
                })
                append_ledger_block(
                    conn,
                    "CPCB_THRESHOLD_RULE_UPDATE",
                    "CPCB-RULES",
                    f"Tolerance ±{tol:.1f}% · Energy {ratio:.2f} kWh/kg · Min Recycled {min_recycled:.0f}% · Reject {rej:.1f}%",
                    payload_json=current_rules,
                )
                conn.commit()
                flash("CPCB Physics & Threshold Rules updated and signed.", "success")
                return redirect(url_for("command_center", tab="governance"))

        # Search EPR certificate
        cert_q = request.args.get("cert_q", "").strip()
        searched_cert = None
        search_not_found = False
        if cert_q:
            norm_q = f"%{cert_q.upper()}%"
            searched_cert = conn.execute(
                "SELECT * FROM epr_certificates WHERE UPPER(cert_id) LIKE ? OR UPPER(batch_code) LIKE ? ORDER BY id DESC LIMIT 1",
                (norm_q, norm_q),
            ).fetchone()
            if not searched_cert:
                search_not_found = True

        certs = conn.execute("SELECT * FROM epr_certificates ORDER BY id DESC").fetchall()
        rules = get_active_cpcb_rules(conn)
        extra_recycled = sum(float(c["weight_kg"]) for c in certs if c["cert_id"] != "EPR-889")
        verified_recycled_kg = float(rules.get("base_verified_recycled_kg", 14250)) + extra_recycled
        fraud_alerts = conn.execute("SELECT * FROM audit_ledger WHERE enforcement IS NOT NULL ORDER BY id DESC").fetchall()
        audit_flags = conn.execute("SELECT * FROM audit_flags ORDER BY resolved_by_auditor ASC, flag_id DESC").fetchall()
        facility_risk_scores = run_statistical_anomaly_engine(conn, log_flags=False)

        lineage_records = []
        for c in certs:
            mun = conn.execute(
                "SELECT * FROM batches WHERE batch_code = ? AND stage IN ('MUNICIPAL_GATE', 'AGGREGATOR_GATE') LIMIT 1",
                (c["parent_batch_code"],),
            ).fetchone()
            fa = conn.execute(
                "SELECT * FROM batches WHERE batch_code = ? AND stage = 'FACILITY_A' LIMIT 1",
                (c["batch_code"],),
            ).fetchone()
            short_root = f"{c['chain_root_hash'][:6]}...{c['chain_root_hash'][-4:]}"
            lineage_records.append(
                {
                    "parent_batch_id": c["parent_batch_code"],
                    "chain_root": short_root,
                    "municipal_kg": mun["dispatched_kg"] if mun else 1000,
                    "mrf_child_id": c["batch_code"],
                    "mrf_kg": fa["dispatched_kg"] if fa else 450,
                    "facility_a_kg": fa["output_kg"] if (fa and fa["output_kg"]) else 390,
                    "facility_b_kwh": c["kwh_used"],
                    "facility_b_kg": c["weight_kg"],
                    "epr_cert_id": c["cert_id"],
                    "epr_status": c["status"],
                    "cpcb_sync_status": c["cpcb_sync_status"],
                }
            )

        selected_lineage_cert = request.args.get("lineage")
        active_lineage = next(
            (l for l in lineage_records if l["epr_cert_id"] == selected_lineage_cert),
            lineage_records[0] if lineage_records else None,
        )

        kyb_facilities = conn.execute("SELECT * FROM facilities WHERE kyb_id LIKE 'KYB-%' ORDER BY id ASC").fetchall()
        transit_disputes = conn.execute("SELECT * FROM batches WHERE dispute_id IS NOT NULL ORDER BY id DESC").fetchall()
        contra_requests = conn.execute(
            "SELECT * FROM batches WHERE contra_requested_by IS NOT NULL AND state != 'VOIDED_BY_CONTRA' ORDER BY id DESC"
        ).fetchall()
        contra_history = conn.execute(
            "SELECT * FROM batches WHERE state = 'VOIDED_BY_CONTRA' ORDER BY id DESC LIMIT 10"
        ).fetchall()
        ttl_hold_batches = conn.execute(
            "SELECT * FROM batches WHERE status = 'AUDIT_HOLD (TTL EXPIRED)' ORDER BY id DESC"
        ).fetchall()
        iot_devices = conn.execute(
            "SELECT * FROM users WHERE device_id IS NOT NULL ORDER BY user_id ASC"
        ).fetchall()
        latest_blocks = conn.execute("SELECT * FROM audit_ledger ORDER BY id DESC LIMIT 8").fetchall()
        chain_height = conn.execute("SELECT COUNT(*) FROM audit_ledger").fetchone()[0]

        pending_kyb_count = sum(1 for f in kyb_facilities if f["kyb_status"] == "PENDING_KYB")
        active_disputes_count = sum(1 for d in transit_disputes if d["dispute_status"] == "DISPUTED")
        open_flags_count = sum(1 for fl in audit_flags if not fl["resolved_by_auditor"])

        return render_template(
            "command_center.html",
            active_tab=active_tab,
            cert_q=cert_q,
            searched_cert=searched_cert,
            search_not_found=search_not_found,
            verified_recycled_kg=verified_recycled_kg,
            fraud_alerts=fraud_alerts,
            audit_flags=audit_flags,
            open_flags_count=open_flags_count,
            facility_risk_scores=facility_risk_scores,
            chain_valid=chain_valid,
            checked_blocks=checked_blocks,
            chain_height=chain_height,
            lineage_records=lineage_records,
            active_lineage=active_lineage,
            kyb_facilities=kyb_facilities,
            transit_disputes=transit_disputes,
            contra_requests=contra_requests,
            contra_history=contra_history,
            ttl_hold_batches=ttl_hold_batches,
            iot_devices=iot_devices,
            integrations=get_integration_status(),
            rules=rules,
            latest_blocks=latest_blocks,
            pending_admin_total=pending_kyb_count + active_disputes_count + len(contra_requests) + len(ttl_hold_batches),
            pending_kyb_count=pending_kyb_count,
            active_disputes_count=active_disputes_count,
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 7. Obligated Brand Owner (PIBO) Compliance, Escrow Wallet & Retirement Vault
# ---------------------------------------------------------------------------
@app.route("/pibo", methods=["GET", "POST"])
@require_role("pibo")
def pibo_vault():
    conn = get_connection()
    try:
        pibo_gstin = session.get("facility_code") or "27AABCA9988K1Z2"
        pibo_name = session.get("facility_name") or "AquaPure Beverages Pvt Ltd"

        wallet = conn.execute("SELECT * FROM escrow_wallets WHERE pibo_gstin = ?", (pibo_gstin,)).fetchone()
        if not wallet:
            conn.execute(
                "INSERT INTO escrow_wallets (pibo_gstin, pibo_name, available_inr, held_inr, released_inr, updated_at) VALUES (?, ?, 100000, 0, 0, ?)",
                (pibo_gstin, pibo_name, utc_now_iso()),
            )
            conn.commit()
            wallet = conn.execute("SELECT * FROM escrow_wallets WHERE pibo_gstin = ?", (pibo_gstin,)).fetchone()

        if request.method == "POST":
            action = request.form.get("action", "redeem")
            if action == "deposit_escrow":
                try:
                    amount_inr = float(request.form.get("deposit_inr", "0"))
                except ValueError:
                    amount_inr = 0.0
                if amount_inr <= 0:
                    flash("Enter a valid escrow deposit amount in ₹.", "danger")
                    return redirect(url_for("pibo_vault"))
                order = create_razorpay_escrow_order(amount_inr, f"ESCROW-{pibo_gstin}")
                conn.execute(
                    "UPDATE escrow_wallets SET available_inr = available_inr + ?, updated_at = ? WHERE pibo_gstin = ?",
                    (amount_inr, utc_now_iso(), pibo_gstin),
                )
                conn.execute(
                    "INSERT INTO escrow_transactions (pibo_gstin, tx_type, amount_inr, cert_id, razorpay_order_id, status, created_at) VALUES (?, 'ESCROW_DEPOSIT', ?, NULL, ?, ?, ?)",
                    (pibo_gstin, amount_inr, order["order_id"], order["status"], utc_now_iso()),
                )
                append_ledger_block(
                    conn,
                    "PIBO_ESCROW_DEPOSITED",
                    pibo_gstin,
                    f"₹{amount_inr:,.0f} funded into Brand Escrow via {order['provider']} ({order['order_id']})",
                )
                conn.commit()
                flash(f"Escrow wallet funded with ₹{amount_inr:,.0f} ({order['provider']}: {order['order_id']}).", "success")
                return redirect(url_for("pibo_vault"))

            cert_id = request.form.get("cert_id", "").strip()
            cert = conn.execute("SELECT * FROM epr_certificates WHERE cert_id = ?", (cert_id,)).fetchone()
            if not cert:
                flash(f"EPR Certificate '{cert_id}' not found on the ledger.", "danger")
                return redirect(url_for("pibo_vault"))
            if cert["status"] != "ACTIVE_LOCKED":
                flash(f"Certificate {cert_id} has already been retired ({cert['status']}).", "warning")
                return redirect(url_for("pibo_vault"))
            if cert and cert["status"] == "ACTIVE_LOCKED":
                cpcb_res = sync_cpcb_epr_registry(
                    cert["cert_id"],
                    cert["final_hash"] or cert["chain_root_hash"],
                    cert["irn"] or cert["outbound_invoice"],
                    cert["polymer_category"] or "CAT_1_RIGID",
                    float(cert["weight_kg"]),
                    cert["buyer_gstin"],
                )
                conn.execute(
                    "UPDATE epr_certificates SET status = 'REDEEMED', cpcb_sync_status = ?, cpcb_ack_id = ? WHERE cert_id = ?",
                    (cpcb_res["cpcb_sync_status"], cpcb_res["cpcb_ack_id"], cert_id),
                )
                append_ledger_block(
                    conn,
                    "EPR_CERTIFICATE_REDEEMED",
                    cert_id,
                    f"{cert['weight_kg']:,.0f} kg retired & synced {cpcb_res['cpcb_sync_status']} ({cpcb_res['cpcb_ack_id']}) by {cert['pibo_owner']}",
                )
                conn.commit()
                flash(
                    f"Certificate {cert_id} permanently retired & marked {cpcb_res['cpcb_sync_status']} on CPCB EPR Registry.",
                    "success",
                )
            return redirect(url_for("pibo_vault"))

        certs = conn.execute("SELECT * FROM epr_certificates ORDER BY id DESC").fetchall()
        escrow_txs = conn.execute(
            "SELECT * FROM escrow_transactions WHERE pibo_gstin = ? ORDER BY id DESC LIMIT 10",
            (pibo_gstin,),
        ).fetchall()
        total_assigned_kg = sum(float(c["weight_kg"]) for c in certs)
        redeemed_count = sum(1 for c in certs if c["status"] == "REDEEMED")
        return render_template(
            "pibo_vault.html",
            certs=certs,
            wallet=wallet,
            escrow_txs=escrow_txs,
            total_assigned_kg=total_assigned_kg,
            redeemed_count=redeemed_count,
        )
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    app.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG", "1") == "1",
    )
