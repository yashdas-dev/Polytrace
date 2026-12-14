import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def get_db_path() -> str:
    env_path = os.getenv("DATABASE_PATH", "polytrace.db")
    p = Path(env_path)
    if not p.is_absolute():
        p = BASE_DIR / p
    return str(p)


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(get_db_path(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _compute_seed_hash(
    event_type: str, batch_ref: str, payload_summary: str, previous_hash: str, created_at: str
) -> str:
    raw = f"{event_type}|{batch_ref}|{payload_summary}|{previous_hash}|{created_at}".encode("utf-8")
    return "0x" + hashlib.sha256(raw).hexdigest()


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _utc_offset_iso(days: int = 0, hours: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def init_db(force_reset: bool = False) -> None:
    conn = get_connection()
    cur = conn.cursor()

    if force_reset:
        cur.executescript(
            """
            DROP TABLE IF EXISTS offline_sync_log;
            DROP TABLE IF EXISTS escrow_transactions;
            DROP TABLE IF EXISTS escrow_wallets;
            DROP TABLE IF EXISTS hotspot_bounties;
            DROP TABLE IF EXISTS collector_pii_vault;
            DROP TABLE IF EXISTS audit_flags;
            DROP TABLE IF EXISTS users;
            DROP TABLE IF EXISTS audit_ledger;
            DROP TABLE IF EXISTS epr_certificates;
            DROP TABLE IF EXISTS batches;
            DROP TABLE IF EXISTS facilities;
            DROP TABLE IF EXISTS used_documents;
            DROP TABLE IF EXISTS polymer_standards;
            """
        )

    # Core Relational Tables (SQLite local mirror of 6-Table MySQL Schema + PolyTrace workflows)
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            gstin TEXT UNIQUE,
            mobile_hash TEXT UNIQUE NOT NULL,
            cin_pan_hash TEXT NOT NULL,
            ward_id TEXT,
            role TEXT NOT NULL,
            facility_name TEXT NOT NULL,
            pibo_reg_no TEXT,
            cin_number TEXT,
            password_hash TEXT NOT NULL,
            device_id TEXT,
            device_secret_key TEXT,
            device_key_version INTEGER NOT NULL DEFAULT 1,
            device_status TEXT NOT NULL DEFAULT 'ACTIVE',
            last_telemetry_ts TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS facilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kyb_id TEXT UNIQUE NOT NULL,
            facility_name TEXT NOT NULL,
            role TEXT NOT NULL,
            role_label TEXT NOT NULL,
            gstin_or_code TEXT NOT NULL,
            capacity_label TEXT NOT NULL,
            daily_cap_kg REAL NOT NULL DEFAULT 2000,
            daily_used_kg REAL NOT NULL DEFAULT 0,
            cash_pool_inr REAL NOT NULL DEFAULT 0,
            kwh_budget REAL NOT NULL DEFAULT 0,
            kyb_status TEXT NOT NULL DEFAULT 'VERIFIED',
            cin_number TEXT,
            pibo_reg_no TEXT,
            cin_pan_hash TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS polymer_standards (
            polymer TEXT PRIMARY KEY,
            polymer_category TEXT NOT NULL DEFAULT 'CAT_1_RIGID',
            min_density_kg_m3 REAL NOT NULL,
            max_density_kg_m3 REAL NOT NULL,
            min_kwh_per_kg REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS batches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_code TEXT NOT NULL,
            parent_batch_code TEXT,
            voids_batch_id INTEGER,
            source_type TEXT NOT NULL,
            stage TEXT NOT NULL,
            polymer TEXT NOT NULL,
            polymer_category TEXT NOT NULL DEFAULT 'CAT_1_RIGID',
            state TEXT NOT NULL DEFAULT 'RAW',
            source_label TEXT NOT NULL,
            ward_or_collector TEXT,
            truck_or_utr TEXT,
            payment_method TEXT,
            amount_inr REAL DEFAULT 0,
            dispatched_kg REAL NOT NULL,
            gate_in_kg REAL,
            output_kg REAL,
            sludge_kg REAL,
            kwh_used REAL,
            destination_facility TEXT,
            gst_invoice TEXT,
            invoice_date TEXT,
            eway_bill TEXT,
            irn TEXT,
            buyer_gstin TEXT,
            pibo_assignee TEXT,
            proof_file TEXT,
            proof_sha256 TEXT,
            receiver_proof_file TEXT,
            mrf_handshake_confirmed INTEGER NOT NULL DEFAULT 0,
            gate_in_confirmed INTEGER NOT NULL DEFAULT 0,
            merged_from TEXT DEFAULT '',
            minted_cert_id TEXT,
            status TEXT NOT NULL,
            dispute_id TEXT,
            dispute_status TEXT,
            dispute_variance_pct REAL,
            dispute_note TEXT,
            dispute_reason TEXT,
            dispute_resolved_at TEXT,
            compliance_tier TEXT NOT NULL DEFAULT 'MICRO_LOT',
            gross_kg REAL,
            vehicle_tare_kg REAL,
            moisture_pct REAL NOT NULL DEFAULT 0,
            ballast_deduction_kg REAL NOT NULL DEFAULT 0,
            net_adjusted_kg REAL,
            tare_reject_kg REAL NOT NULL DEFAULT 0,
            volume_m3 REAL,
            cab_empty_ok INTEGER NOT NULL DEFAULT 0,
            platform_clear_ok INTEGER NOT NULL DEFAULT 0,
            cam_evidence_hash TEXT,
            iot_hmac_verified INTEGER NOT NULL DEFAULT 0,
            lab_purity_hash TEXT,
            mfi_value REAL,
            purity_pct REAL NOT NULL DEFAULT 99.0,
            recycled_content_pct REAL NOT NULL DEFAULT 100,
            kiosk_otp TEXT,
            rfid_tag TEXT,
            gps_lat REAL,
            gps_lng REAL,
            bin_scans_kg REAL,
            bale_audit_done INTEGER NOT NULL DEFAULT 0,
            metal_scan_ok INTEGER NOT NULL DEFAULT 1,
            expires_at TEXT,
            current_hash TEXT,
            contra_requested_by TEXT,
            contra_reason TEXT,
            roll_up_parent_code TEXT,
            ivr_call_sid TEXT,
            ivr_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED',
            ivr_confirmed_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS epr_certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cert_id TEXT UNIQUE NOT NULL,
            batch_code TEXT NOT NULL,
            parent_batch_code TEXT NOT NULL,
            polymer TEXT NOT NULL,
            polymer_category TEXT NOT NULL DEFAULT 'CAT_1_RIGID',
            weight_kg REAL NOT NULL,
            kwh_used REAL NOT NULL,
            facility_b_name TEXT NOT NULL,
            buyer_gstin TEXT NOT NULL,
            outbound_invoice TEXT UNIQUE NOT NULL,
            outbound_eway_bill TEXT NOT NULL,
            irn TEXT,
            pibo_owner TEXT NOT NULL,
            proof_file TEXT,
            proof_sha256 TEXT,
            chain_root_hash TEXT NOT NULL,
            final_hash TEXT,
            qr_token TEXT UNIQUE,
            cpcb_sync_status TEXT NOT NULL DEFAULT 'PENDING',
            cpcb_ack_id TEXT,
            status TEXT NOT NULL DEFAULT 'ACTIVE_LOCKED',
            escrow_status TEXT NOT NULL DEFAULT 'ESCROW_HELD',
            minted_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            block_index INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            batch_ref TEXT NOT NULL,
            payload_summary TEXT NOT NULL,
            payload_json TEXT,
            enforcement TEXT,
            icon TEXT,
            previous_hash TEXT NOT NULL,
            block_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS used_documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_type TEXT NOT NULL,
            document_number TEXT UNIQUE,
            sha256_hash TEXT UNIQUE,
            batch_code TEXT,
            used_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_flags (
            flag_id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id INTEGER,
            batch_code TEXT,
            facility_id INTEGER,
            facility_name TEXT,
            flag_type TEXT NOT NULL,
            risk_score INTEGER NOT NULL DEFAULT 50,
            details TEXT NOT NULL,
            resolved_by_auditor INTEGER NOT NULL DEFAULT 0,
            resolved_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS collector_pii_vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mobile_hash TEXT UNIQUE NOT NULL,
            encrypted_phone TEXT NOT NULL,
            masked_label TEXT NOT NULL,
            collector_name TEXT,
            id_doc_last4 TEXT,
            ward_id TEXT,
            consent_granted INTEGER NOT NULL DEFAULT 1,
            consent_ts TEXT NOT NULL,
            erased_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS hotspot_bounties (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bounty_id TEXT UNIQUE NOT NULL,
            ward_id TEXT NOT NULL,
            gps_lat REAL NOT NULL,
            gps_lng REAL NOT NULL,
            description TEXT NOT NULL,
            before_photo TEXT,
            before_photo_hash TEXT,
            after_photo TEXT,
            after_photo_hash TEXT,
            claimed_by_hash TEXT,
            weight_kg REAL DEFAULT 0,
            reward_inr REAL NOT NULL DEFAULT 500,
            status TEXT NOT NULL DEFAULT 'OPEN',
            created_at TEXT NOT NULL,
            resolved_at TEXT
        );

        CREATE TABLE IF NOT EXISTS escrow_wallets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pibo_gstin TEXT UNIQUE NOT NULL,
            pibo_name TEXT NOT NULL,
            available_inr REAL NOT NULL DEFAULT 0,
            held_inr REAL NOT NULL DEFAULT 0,
            released_inr REAL NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS escrow_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pibo_gstin TEXT NOT NULL,
            tx_type TEXT NOT NULL,
            amount_inr REAL NOT NULL,
            cert_id TEXT,
            razorpay_order_id TEXT,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS offline_sync_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            client_seq INTEGER NOT NULL,
            packet_hash TEXT UNIQUE NOT NULL,
            batch_code TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            synced_at TEXT NOT NULL
        );
        """
    )

    # Lightweight column migrations must run before seed writes on pre-existing databases.
    _apply_migrations(cur)

    # Preserve the seeded cash-IVR demo batches across both fresh and existing databases.
    cur.execute(
        """
        UPDATE batches
        SET ivr_status = 'CONFIRMED_1',
            ivr_confirmed_at = COALESCE(ivr_confirmed_at, '2026-12-11T09:30:00Z')
        WHERE source_type = 'aggregator' AND batch_code IN ('#B-102', '#B-100')
          AND payment_method = 'cash'
        """
    )

    # Seed polymer_standards
    standards = [
        ("PET", "CAT_1_RIGID", 1350, 1450, 0.5),
        ("HDPE", "CAT_1_RIGID", 930, 970, 0.5),
        ("LDPE", "CAT_2_FLEX", 910, 940, 0.5),
        ("PP", "CAT_1_RIGID", 890, 910, 0.5),
        ("MLP", "CAT_3_MLP", 900, 1500, 0.5),
        ("MIXED", "CAT_1_RIGID", 120, 1450, 0.5),
    ]
    for poly, cat, min_d, max_d, kwh in standards:
        cur.execute(
            """
            INSERT OR IGNORE INTO polymer_standards
                (polymer, polymer_category, min_density_kg_m3, max_density_kg_m3, min_kwh_per_kg)
            VALUES (?, ?, ?, ?, ?)
            """,
            (poly, cat, min_d, max_d, kwh),
        )

    existing = cur.execute("SELECT COUNT(*) FROM facilities").fetchone()[0]
    if existing > 0:
        conn.commit()
        conn.close()
        return

    _seed_data(cur)
    conn.commit()
    conn.close()


def _apply_migrations(cur: sqlite3.Cursor) -> None:
    migrations = {
        "polymer_standards": {
            "polymer_category": "TEXT NOT NULL DEFAULT 'CAT_1_RIGID'",
        },
        "facilities": {
            "cin_number": "TEXT",
            "pibo_reg_no": "TEXT",
            "cin_pan_hash": "TEXT",
        },
        "batches": {
            "voids_batch_id": "INTEGER",
            "polymer_category": "TEXT NOT NULL DEFAULT 'CAT_1_RIGID'",
            "state": "TEXT NOT NULL DEFAULT 'RAW'",
            "irn": "TEXT",
            "compliance_tier": "TEXT NOT NULL DEFAULT 'MICRO_LOT'",
            "gross_kg": "REAL",
            "vehicle_tare_kg": "REAL",
            "moisture_pct": "REAL NOT NULL DEFAULT 0",
            "ballast_deduction_kg": "REAL NOT NULL DEFAULT 0",
            "net_adjusted_kg": "REAL",
            "tare_reject_kg": "REAL NOT NULL DEFAULT 0",
            "volume_m3": "REAL",
            "cab_empty_ok": "INTEGER NOT NULL DEFAULT 0",
            "platform_clear_ok": "INTEGER NOT NULL DEFAULT 0",
            "cam_evidence_hash": "TEXT",
            "iot_hmac_verified": "INTEGER NOT NULL DEFAULT 0",
            "lab_purity_hash": "TEXT",
            "mfi_value": "REAL",
            "purity_pct": "REAL NOT NULL DEFAULT 99.0",
            "recycled_content_pct": "REAL NOT NULL DEFAULT 100",
            "kiosk_otp": "TEXT",
            "rfid_tag": "TEXT",
            "gps_lat": "REAL",
            "gps_lng": "REAL",
            "bin_scans_kg": "REAL",
            "bale_audit_done": "INTEGER NOT NULL DEFAULT 0",
            "metal_scan_ok": "INTEGER NOT NULL DEFAULT 1",
            "expires_at": "TEXT",
            "current_hash": "TEXT",
            "contra_requested_by": "TEXT",
            "contra_reason": "TEXT",
            "roll_up_parent_code": "TEXT",
            "ivr_call_sid": "TEXT",
            "ivr_status": "TEXT NOT NULL DEFAULT 'NOT_REQUIRED'",
            "ivr_confirmed_at": "TEXT",
        },
        "epr_certificates": {
            "polymer_category": "TEXT NOT NULL DEFAULT 'CAT_1_RIGID'",
            "irn": "TEXT",
            "final_hash": "TEXT",
            "qr_token": "TEXT",
            "cpcb_sync_status": "TEXT NOT NULL DEFAULT 'PENDING'",
            "cpcb_ack_id": "TEXT",
            "escrow_status": "TEXT NOT NULL DEFAULT 'RELEASED_ON_MINT'",
        },
    }
    for table, cols in migrations.items():
        existing_cols = {
            row["name"] for row in cur.execute(f"PRAGMA table_info({table})").fetchall()
        }
        for col, ddl in cols.items():
            if col not in existing_cols:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def _seed_data(cur: sqlite3.Cursor) -> None:
    salt = os.getenv("PII_HASH_SALT", "polytrace-dpdp-2023-salt")
    # Shared UBO PAN hash for EcoPlast (Facility B) and Shell Plastics (for testing Item #12 UBO check)
    ecoplast_ubo_hash = _sha256_hex("PAN:AABCE1234F|DIN:00881234")
    aquapure_ubo_hash = _sha256_hex("PAN:AABCA9988K|DIN:00774411")

    # 0. Seed users table (covering all 9 roles including INFORMAL_COLLECTOR & BUY_BACK_CENTRE)
    users_seed = [
        (
            None,
            _sha256_hex(f"{salt}|+919823011101"),
            _sha256_hex("COLLECTOR:RAMESH-01"),
            "WARD-14-MAPUSA",
            "INFORMAL_COLLECTOR",
            "Ramesh Kabadiwala (SAWPRS Member)",
            None,
            None,
            "scrypt:seed",
            None,
            None,
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        (
            "AGG-108",
            _sha256_hex(f"{salt}|+919823000108"),
            _sha256_hex("PAN:AAKFM9102P"),
            "WARD-14-MAPUSA",
            "BUY_BACK_CENTRE",
            "Goa Urban Scrap Aggregator & BBC Hub",
            None,
            "U37100GA2022PTC015400",
            "scrypt:seed",
            "DEV-AGG-108",
            "polytrace-dev-iot-secret",
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        (
            "WARD-14-MAPUSA",
            _sha256_hex(f"{salt}|+918322262014"),
            _sha256_hex("GOV:MAPUSA-MC-14"),
            "WARD-14-MAPUSA",
            "MUNICIPAL",
            "Mapusa Municipal Sanitation — Ward 14",
            None,
            None,
            "scrypt:seed",
            "DEV-MUN-14",
            "polytrace-dev-iot-secret",
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        (
            "MRF-01-NGOA",
            _sha256_hex(f"{salt}|+918322262001"),
            _sha256_hex("PAN:AABCM1122K"),
            "WARD-14-MAPUSA",
            "MRF",
            "MRF-01: North Goa Material Recovery Facility",
            None,
            "U37200GA2021PTC014900",
            "scrypt:seed",
            "DEV-MRF-01",
            "polytrace-dev-iot-secret",
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        (
            "27AABCS8421M1Z4",
            _sha256_hex(f"{salt}|+912027410001"),
            _sha256_hex("PAN:AABCS8421M"),
            None,
            "FACILITY_A",
            "SwachhPre-Process Facility A — Pimpri",
            None,
            "U37100MH2020PTC341200",
            "scrypt:seed",
            "DEV-FA-01",
            "polytrace-dev-iot-secret",
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        (
            "27AABCE1234F1Z5",
            _sha256_hex(f"{salt}|+912027410002"),
            ecoplast_ubo_hash,
            None,
            "FACILITY_B",
            "EcoPlast Granules Pvt Ltd — Facility B",
            None,
            "U25209MH2019PTC329100",
            "scrypt:seed",
            "DEV-FB-01",
            "polytrace-dev-iot-secret",
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        (
            "CPCB-REG-01",
            _sha256_hex(f"{salt}|+911124305555"),
            _sha256_hex("GOV:CPCB-DELHI"),
            None,
            "AUDITOR",
            "Central Pollution Control Board (CPCB) Audit Desk",
            None,
            None,
            "scrypt:seed",
            None,
            None,
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        (
            "27AABCA9988K1Z2",
            _sha256_hex(f"{salt}|+912240019988"),
            aquapure_ubo_hash,
            None,
            "BRAND_OWNER",
            "AquaPure Beverages Pvt Ltd",
            "CPCB-PIBO-MH-2024-9988",
            "L15549MH2015PLC268112",
            "scrypt:seed",
            None,
            None,
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
        # Deliberate Shell Brand Owner sharing EcoPlast UBO PAN hash to demonstrate Item #12 blocker
        (
            "27AABCS9999F1Z9",
            _sha256_hex(f"{salt}|+912240019999"),
            ecoplast_ubo_hash,
            None,
            "BRAND_OWNER",
            "Shell Plastics & Beverages Pvt Ltd (Linked UBO)",
            "CPCB-PIBO-MH-2026-0009",
            "U15549MH2025PTC409999",
            "scrypt:seed",
            None,
            None,
            1,
            "ACTIVE",
            None,
            "2026-12-01T08:00:00Z",
        ),
    ]
    cur.executemany(
        """
        INSERT INTO users (
            gstin, mobile_hash, cin_pan_hash, ward_id, role, facility_name,
            pibo_reg_no, cin_number, password_hash, device_id, device_secret_key,
            device_key_version, device_status, last_telemetry_ts, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        users_seed,
    )

    # Seed DPDP Act 2023 Collector PII Vault
    pii_seed = [
        (
            _sha256_hex(f"{salt}|+919823011101"),
            "ENC-AES256:9823011101",
            "+91 98230 XXXXX",
            "Ramesh K.",
            "4412",
            "WARD-14-MAPUSA",
            1,
            "2026-12-01T08:30:00Z",
            None,
            "2026-12-01T08:30:00Z",
        ),
        (
            _sha256_hex(f"{salt}|+919422122202"),
            "ENC-AES256:9422122202",
            "+91 94221 XXXXX",
            "Anita S.",
            "8831",
            "WARD-14-MAPUSA",
            1,
            "2026-12-02T09:15:00Z",
            None,
            "2026-12-02T09:15:00Z",
        ),
    ]
    cur.executemany(
        """
        INSERT INTO collector_pii_vault (
            mobile_hash, encrypted_phone, masked_label, collector_name, id_doc_last4,
            ward_id, consent_granted, consent_ts, erased_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        pii_seed,
    )

    # 1. Seed facilities (7 Active Role Nodes + 2 Pending KYB Onboarding Requests)
    facilities_seed = [
        (
            "NODE-MUN-14",
            "Mapusa Municipal Sanitation — Ward 14",
            "municipal",
            "Municipal Sanitation",
            "WARD-14-MAPUSA",
            "2,500 kg/truck",
            2500,
            0,
            0,
            0,
            "VERIFIED",
            None,
            None,
            _sha256_hex("GOV:MAPUSA-MC-14"),
            "2026-12-01T08:00:00Z",
        ),
        (
            "NODE-AGG-108",
            "Goa Urban Scrap Aggregator Hub",
            "aggregator",
            "Scrap Aggregator",
            "AGG-108",
            "2,000 kg/day",
            2000,
            640,
            18500,
            0,
            "VERIFIED",
            "U37100GA2022PTC015400",
            None,
            _sha256_hex("PAN:AAKFM9102P"),
            "2026-12-01T08:00:00Z",
        ),
        (
            "NODE-MRF-01",
            "MRF-01: North Goa Material Recovery Facility",
            "mrf",
            "MRF Sorting Center",
            "MRF-01-NGOA",
            "10,000 kg/day",
            10000,
            0,
            0,
            0,
            "VERIFIED",
            "U37200GA2021PTC014900",
            None,
            _sha256_hex("PAN:AABCM1122K"),
            "2026-12-01T08:00:00Z",
        ),
        (
            "NODE-FA-01",
            "SwachhPre-Process Facility A — Pimpri",
            "facility_a",
            "Pre-Processor (Facility A - Flakes)",
            "27AABCS8421M1Z4",
            "4,000 kg/day",
            4000,
            0,
            0,
            0,
            "VERIFIED",
            "U37100MH2020PTC341200",
            None,
            _sha256_hex("PAN:AABCS8421M"),
            "2026-12-01T08:00:00Z",
        ),
        (
            "NODE-FB-01",
            "EcoPlast Granules Pvt Ltd — Facility B",
            "facility_b",
            "Final Recycler Facility B",
            "27AABCE1234F1Z5",
            "5,000 kg/day",
            5000,
            0,
            0,
            1820,
            "VERIFIED",
            "U25209MH2019PTC329100",
            None,
            ecoplast_ubo_hash,
            "2026-12-01T08:00:00Z",
        ),
        (
            "NODE-CPCB-01",
            "Central Pollution Control Board (CPCB) Audit Desk",
            "auditor",
            "Auditor",
            "CPCB-REG-01",
            "Regulator",
            0,
            0,
            0,
            0,
            "VERIFIED",
            None,
            None,
            _sha256_hex("GOV:CPCB-DELHI"),
            "2026-12-01T08:00:00Z",
        ),
        (
            "NODE-PIBO-01",
            "AquaPure Beverages Pvt Ltd",
            "pibo",
            "Obligated Brand Owner (PIBO)",
            "27AABCA9988K1Z2",
            "EPR Vault",
            0,
            0,
            0,
            0,
            "VERIFIED",
            "L15549MH2015PLC268112",
            "CPCB-PIBO-MH-2024-9988",
            aquapure_ubo_hash,
            "2026-12-01T08:00:00Z",
        ),
        (
            "KYB-201",
            "Goa Green Recyclers Pvt Ltd",
            "facility_b",
            "Facility B",
            "30AABCG4821M1Z5",
            "5,000 kg/day",
            5000,
            0,
            0,
            2400,
            "PENDING_KYB",
            "U25200GA2023PTC016100",
            None,
            _sha256_hex("PAN:AABCG4821M"),
            "2026-12-11T08:15:00Z",
        ),
        (
            "KYB-202",
            "Mapusa Scrap Hub",
            "aggregator",
            "Aggregator",
            "30AAKFM9102P1Z2",
            "2,000 kg/day",
            2000,
            0,
            15000,
            0,
            "PENDING_KYB",
            "U37100GA2024PTC016440",
            None,
            _sha256_hex("PAN:AAKFM9102P"),
            "2026-12-11T09:02:00Z",
        ),
    ]
    cur.executemany(
        """
        INSERT INTO facilities (
            kyb_id, facility_name, role, role_label, gstin_or_code, capacity_label,
            daily_cap_kg, daily_used_kg, cash_pool_inr, kwh_budget, kyb_status,
            cin_number, pibo_reg_no, cin_pan_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        facilities_seed,
    )

    exp_14d = _utc_offset_iso(days=14)
    exp_30d = _utc_offset_iso(days=30)
    exp_overdue = _utc_offset_iso(days=-2)

    # 2. Seed batches across Municipal, Aggregator, Facility A, Facility B & Disputed Transit
    batches_seed = [
        # Municipal Ward Batches
        (
            "#B-101", None, "municipal", "MUNICIPAL_GATE", "Mixed Plastic Waste", "CAT_1_RIGID", "RAW",
            "Municipal Sanitation Truck", "WARD-14-MAPUSA", "GA-03-T-4521", None, 0,
            1000, 1000, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "weighbridge_b101_ga03t4521.jpg", "sha256:9f2a4c8e110b7d33a92f", None,
            0, 0, "", None, "PENDING MRF HANDSHAKE",
            None, None, None, None, None, None,
            "GST_BULK", 1180, 180, 3.0, 0, 1000, 0, 4.0, 1, 1, _sha256_hex("cam_b101"), 1,
            "15.5910", "73.8120", 1005, exp_14d, _sha256_hex("batch_b101"), "2026-12-11T09:14:00Z",
        ),
        (
            "#B-100", None, "municipal", "MUNICIPAL_GATE", "Mixed Plastic Waste", "CAT_1_RIGID", "SORTED",
            "Municipal Sanitation Truck", "WARD-14-MAPUSA", "GA-03-T-4521", None, 0,
            640, 638, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "weighbridge_b100.jpg", "sha256:41c7b902e8d1a044", "gatein_b100_mrf01.jpg",
            1, 1, "", None, "VERIFIED - READY FOR MRF",
            None, None, None, None, None, None,
            "GST_BULK", 820, 180, 2.5, 0, 638, 0, 3.0, 1, 1, _sha256_hex("cam_b100"), 1,
            "15.5920", "73.8110", 640, exp_14d, _sha256_hex("batch_b100"), "2026-12-11T08:05:00Z",
        ),
        (
            "#B-099", None, "municipal", "MUNICIPAL_GATE", "Mixed Plastic Waste", "CAT_1_RIGID", "SORTED",
            "Municipal Sanitation Truck", "WARD-14-MAPUSA", "GA-03-T-4521", None, 0,
            1180, 1175, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "weighbridge_b099.jpg", "sha256:7d190f3ab45c882e", "gatein_b099_mrf01.jpg",
            1, 1, "", None, "VERIFIED - READY FOR MRF",
            None, None, None, None, None, None,
            "GST_BULK", 1360, 180, 3.2, 0, 1175, 0, 4.5, 1, 1, _sha256_hex("cam_b099"), 1,
            "15.5905", "73.8130", 1180, exp_14d, _sha256_hex("batch_b099"), "2026-12-11T06:50:00Z",
        ),
        # Frozen Transit Dispute Batch (#B-104)
        (
            "#B-104", None, "municipal", "MUNICIPAL_GATE", "Mixed Plastic Waste", "CAT_1_RIGID", "AUDIT_HOLD",
            "Mapusa Municipal Sanitation (Ward-14)", "WARD-14-MAPUSA", "GA-03-T-4588", None, 0,
            1000, 974, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "slip_b104_ward14.jpg", "sha256:c12e90ab4f8719e1", "gatein_b104_mrf01.jpg",
            0, 0, "", None, "FROZEN - VARIANCE >2%",
            "DSP-104", "DISPUTED", -2.6, "-2.6% monsoon moisture variance", None, None,
            "GST_BULK", 1180, 180, 6.5, 0, 974, 0, 4.0, 1, 1, _sha256_hex("cam_b104"), 1,
            "15.5915", "73.8125", 1000, exp_14d, _sha256_hex("batch_b104"), "2026-12-11T07:35:00Z",
        ),
        # Scrap Aggregator Purchases (with salted mobile hashes for DPDP 2023)
        (
            "#B-102", None, "aggregator", "AGGREGATOR_GATE", "PET Bottles (Cat-I - Min Rate ₹18/kg)", "CAT_1_RIGID", "RAW",
            "IVR VERIFIED", _sha256_hex(f"{salt}|+919823011101")[:16], None, "cash", 760,
            40, 40, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "scale_b102.jpg", "sha256:a884bc10e7741290", None,
            0, 0, "", None, "PENDING MRF HANDSHAKE",
            None, None, None, None, None, None,
            "MICRO_LOT", 40, 0, 0, 0, 40, 0, 0.03, 1, 1, _sha256_hex("cam_b102"), 1,
            "15.5930", "73.8140", 40, exp_14d, _sha256_hex("batch_agg_b102"), "2026-12-11T09:30:00Z",
        ),
        (
            "#B-101", None, "aggregator", "AGGREGATOR_GATE", "PET Bottles (Cat-I - Min Rate ₹18/kg)", "CAT_1_RIGID", "RAW",
            "UPI VERIFIED", "suresh.k@okaxis", "UTR429810112200", "upi", 3700,
            185, 185, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "scale_b101.jpg", "sha256:f1920cd83a7b6620", None,
            0, 0, "", None, "PENDING MRF HANDSHAKE",
            None, None, None, None, None, None,
            "MICRO_LOT", 185, 0, 0, 0, 185, 0, 0.14, 1, 1, _sha256_hex("cam_agg_b101"), 1,
            "15.5935", "73.8142", 185, exp_14d, _sha256_hex("batch_agg_b101"), "2026-12-11T08:40:00Z",
        ),
        (
            "#B-100", None, "aggregator", "AGGREGATOR_GATE", "PET Bottles (Cat-I - Min Rate ₹18/kg)", "CAT_1_RIGID", "SORTED",
            "IVR VERIFIED", _sha256_hex(f"{salt}|+919422122202")[:16], None, "cash", 855,
            45, 45, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "scale_b100.jpg", "sha256:1b4d88c3420e91aa", "gatein_agg_b100.jpg",
            1, 1, "", None, "VERIFIED - READY FOR MRF",
            None, None, None, None, None, None,
            "MICRO_LOT", 45, 0, 0, 0, 45, 0, 0.04, 1, 1, _sha256_hex("cam_agg_b100"), 1,
            "15.5925", "73.8135", 45, exp_14d, _sha256_hex("batch_agg_b100"), "2026-12-11T07:55:00Z",
        ),
        (
            "#B-099", None, "aggregator", "AGGREGATOR_GATE", "PET Bottles (Cat-I - Min Rate ₹18/kg)", "CAT_1_RIGID", "SORTED",
            "UPI VERIFIED", "anita.plastics@ybl", "UTR429809944112", "upi", 7030,
            370, 368, None, None, None,
            "MRF-01: North Goa Material Recovery Facility", None, None, None, None, None,
            "scale_b099.jpg", "sha256:33d120a994cb718e", "gatein_agg_b099.jpg",
            1, 1, "", None, "VERIFIED - READY FOR MRF",
            None, None, None, None, None, None,
            "MICRO_LOT", 370, 0, 0, 0, 368, 0, 0.27, 1, 1, _sha256_hex("cam_agg_b099"), 1,
            "15.5928", "73.8138", 370, exp_14d, _sha256_hex("batch_agg_b099"), "2026-12-11T07:10:00Z",
        ),
        # Facility A Batches (Pre-Processor Washing & Shredding)
        (
            "#B-101A", "#B-101", "mrf_split", "FACILITY_A", "Sorted PET", "CAT_1_RIGID", "INTERMEDIATE",
            "MRF-01 Split Stream", "MRF-01-NGOA", None, None, 0,
            450, 448, 390, 60, None,
            "EcoPlast Granules Pvt Ltd (GSTIN: 27AABCE1234F1Z5)", "GST/MH/2026-27/04819", "2026-12-10",
            "EWB-271094857321", None, None,
            "invoice_b101a.pdf", "sha256:77b29ef1083d2100", None,
            1, 0, "", None, "AWAITING_GATE_IN",
            None, None, None, None, None, None,
            "GST_BULK", 450, 0, 0, 0, 448, 12, 0.32, 1, 1, _sha256_hex("cam_b101a"), 1,
            None, None, None, exp_30d, _sha256_hex("batch_b101a"), "2026-12-10T11:20:00Z",
        ),
        (
            "#B-100A", "#B-100", "mrf_split", "FACILITY_A", "Sorted PET", "CAT_1_RIGID", "INTERMEDIATE",
            "MRF-01 Split Stream", "MRF-01-NGOA", None, None, 0,
            220, 219, None, None, None,
            "EcoPlast Granules Pvt Ltd (GSTIN: 27AABCE1234F1Z5)", "", "2026-12-11",
            "", None, None,
            None, None, None,
            1, 1, "", None, "INTERMEDIATE_PRE_PROCESS",
            None, None, None, None, None, None,
            "GST_BULK", 220, 0, 0, 0, 219, 6, 0.16, 1, 1, _sha256_hex("cam_b100a"), 1,
            None, None, None, exp_30d, _sha256_hex("batch_b100a"), "2026-12-11T08:30:00Z",
        ),
        # Overdue stockpiled batch to demonstrate Item #14 TTL Expiry (auto-flagged on sweep)
        (
            "#B-085A", "#B-085", "mrf_split", "FACILITY_A", "Sorted HDPE", "CAT_1_RIGID", "INTERMEDIATE",
            "MRF-01 Split Stream", "MRF-01-NGOA", None, None, 0,
            310, 308, None, None, None,
            "EcoPlast Granules Pvt Ltd (GSTIN: 27AABCE1234F1Z5)", "", "2026-11-05",
            "", None, None,
            None, None, None,
            1, 1, "", None, "INTERMEDIATE_PRE_PROCESS",
            None, None, None, None, None, None,
            "GST_BULK", 310, 0, 0, 0, 308, 8, 0.33, 1, 1, _sha256_hex("cam_b085a"), 1,
            None, None, None, exp_overdue, _sha256_hex("batch_b085a"), "2026-11-05T08:30:00Z",
        ),
        # Facility B Batch (Final Recycler Extrusion)
        (
            "#B-101A", "#B-101", "facility_a", "FACILITY_B", "Clean PET Flakes", "CAT_1_RIGID", "INTERMEDIATE",
            "Facility A", "27AABCS8421M1Z4", None, None, 0,
            390, 389, 375, 15, 188,
            "EcoPlast Granules Pvt Ltd (27AABCE1234F1Z5)", "GST/MH/2026-27/04819", "2026-12-10",
            "EWB-271094857321", "27AADCP5519L1Z8", "AquaPure Beverages Pvt Ltd (GSTIN: 27AABCA9988K1Z2)",
            "outbound_inv_0912.pdf", "sha256:6618de49ac01937f", None,
            1, 1, "", None, "VERIFIED_FEEDSTOCK",
            None, None, None, None, None, None,
            "GST_BULK", 390, 0, 0, 0, 389, 8, 0.28, 1, 1, _sha256_hex("cam_fb_b101a"), 1,
            None, None, None, exp_30d, _sha256_hex("batch_fb_b101a"), "2026-12-10T14:15:00Z",
        ),
    ]

    cur.executemany(
        """
        INSERT INTO batches (
            batch_code, parent_batch_code, source_type, stage, polymer, polymer_category, state,
            source_label, ward_or_collector, truck_or_utr, payment_method, amount_inr,
            dispatched_kg, gate_in_kg, output_kg, sludge_kg, kwh_used,
            destination_facility, gst_invoice, invoice_date, eway_bill,
            buyer_gstin, pibo_assignee, proof_file, proof_sha256, receiver_proof_file,
            mrf_handshake_confirmed, gate_in_confirmed, merged_from, minted_cert_id,
            status, dispute_id, dispute_status, dispute_variance_pct, dispute_note,
            dispute_reason, dispute_resolved_at,
            compliance_tier, gross_kg, vehicle_tare_kg, moisture_pct, ballast_deduction_kg,
            net_adjusted_kg, tare_reject_kg, volume_m3, cab_empty_ok, platform_clear_ok,
            cam_evidence_hash, iot_hmac_verified, gps_lat, gps_lng, bin_scans_kg,
            expires_at, current_hash, created_at
        ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        """,
        batches_seed,
    )

    cur.execute(
        """
        UPDATE batches
        SET ivr_status = 'CONFIRMED_1',
            ivr_confirmed_at = COALESCE(ivr_confirmed_at, '2026-12-11T09:30:00Z')
        WHERE source_type = 'aggregator' AND batch_code IN ('#B-102', '#B-100')
          AND payment_method = 'cash'
        """
    )

    # 3. Seed Audit Ledger (SHA-256 Hash Chain + Active CPCB Rules + Historical Fraud Alerts)
    genesis_prev = "0x" + ("0" * 64)
    rules_payload = json.dumps(
        {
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
            "used_gst_invoices": [
                "GST/MH/2026-27/04810",
                "INV/ECO/2026-27/0901",
            ],
            "base_verified_recycled_kg": 14250,
        }
    )

    seed_blocks = [
        (
            "GENESIS_WARD_DISPATCH",
            "#B-101",
            "WARD-14-MAPUSA · GA-03-T-4521 · 1000 kg",
            None, None, None, "2026-12-11T09:14:00Z",
        ),
        (
            "MRF_MASS_BALANCE_SPLIT",
            "#B-101A",
            "Parent #B-101 -> 450 kg PET / 1000 kg balanced",
            None, None, None, "2026-12-11T09:42:00Z",
        ),
        (
            "EPR_CERTIFICATE_MINTED",
            "EPR-889",
            "375 kg PET Pellets · 2450 kWh · AquaPure Beverages Pvt Ltd",
            None, None, None, "2026-12-10T16:42:00Z",
        ),
        (
            "CPCB_THRESHOLD_RULE_UPDATE",
            "CPCB-RULES",
            "Tolerance ±2.0% · Energy 0.50 kWh/kg · Reject 15.0% · CashCap 50 kg",
            rules_payload, None, None, "2026-12-10T10:00:00Z",
        ),
        (
            "FRAUD_ENGINE_ALERT",
            "#B-094",
            "Facility X: Output Weight > Input Weight (Water-Weight Violation)",
            None, "BLOCKED", "block", "2026-12-11T08:12:00Z",
        ),
        (
            "FRAUD_ENGINE_ALERT",
            "#B-091",
            "Trader Y: Duplicate GST Invoice Hash Rejected",
            None, "REJECTED", "block", "2026-12-11T07:45:00Z",
        ),
        (
            "FRAUD_ENGINE_ALERT",
            "#B-089",
            "Aggregator Z: Kabadiwala IVR Payout Mismatch (Flagged)",
            None, "FLAGGED", "flag", "2026-12-11T06:20:00Z",
        ),
        (
            "FRAUD_ENGINE_ALERT",
            "#B-088",
            "Municipal Truck #B-088: Gate-In Weight Variance >2%",
            None, "FROZEN", "ac_unit", "2026-12-10T18:30:00Z",
        ),
    ]

    prev_hash = genesis_prev
    epr_root_hash = genesis_prev
    for idx, (ev_type, b_ref, summary, p_json, enf, icon, ts) in enumerate(seed_blocks):
        b_hash = _compute_seed_hash(ev_type, b_ref, summary, prev_hash, ts)
        if ev_type == "EPR_CERTIFICATE_MINTED":
            epr_root_hash = b_hash
        cur.execute(
            """
            INSERT INTO audit_ledger (
                block_index, event_type, batch_ref, payload_summary, payload_json,
                enforcement, icon, previous_hash, block_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (idx, ev_type, b_ref, summary, p_json, enf, icon, prev_hash, b_hash, ts),
        )
        prev_hash = b_hash

    # 4. Seed EPR Certificates
    cur.execute(
        """
        INSERT INTO epr_certificates (
            cert_id, batch_code, parent_batch_code, polymer, polymer_category, weight_kg, kwh_used,
            facility_b_name, buyer_gstin, outbound_invoice, outbound_eway_bill, irn,
            pibo_owner, proof_file, proof_sha256, chain_root_hash, final_hash, qr_token,
            cpcb_sync_status, cpcb_ack_id, status, escrow_status, minted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "EPR-889",
            "#B-101A",
            "#B-101",
            "Cat-I Recycled PET Pellets",
            "CAT_1_RIGID",
            375,
            2450,
            "EcoPlast Granules Pvt Ltd (27AABCE1234F1Z5)",
            "27AADCP5519L1Z8",
            "INV/ECO/2026-27/0912",
            "EWB-271099412088",
            "IRN-2026-991204819A",
            "AquaPure Beverages Pvt Ltd (GSTIN: 27AABCA9988K1Z2)",
            "epr_889_sales_bill.pdf",
            "sha256:9f8e7d6c5b4a3f2e1d0c9b8a",
            epr_root_hash,
            epr_root_hash,
            str(uuid.uuid4()),
            "RETIRED_NATIONAL",
            "CPCB-ACK-889-2026",
            "REDEEMED",
            "RELEASED_ON_MINT",
            "2026-12-10T16:42:00Z",
        ),
    )

    # 5. Seed Escrow Wallet & Transactions for AquaPure Beverages Pvt Ltd
    cur.execute(
        """
        INSERT INTO escrow_wallets (pibo_gstin, pibo_name, available_inr, held_inr, released_inr, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        ("27AABCA9988K1Z2", "AquaPure Beverages Pvt Ltd", 250000.0, 45000.0, 37500.0, "2026-12-10T16:42:00Z"),
    )
    cur.execute(
        """
        INSERT INTO escrow_transactions (pibo_gstin, tx_type, amount_inr, cert_id, razorpay_order_id, status, created_at)
        VALUES (?, 'ESCROW_DEPOSIT', 332500.0, NULL, 'order_rzp_seed_001', 'CAPTURED', '2026-12-09T10:00:00Z'),
               (?, 'ESCROW_RELEASE', 37500.0, 'EPR-889', 'payout_rzp_seed_889', 'RELEASED_ON_MINT', '2026-12-10T16:42:00Z')
        """,
        ("27AABCA9988K1Z2", "27AABCA9988K1Z2"),
    )

    # 6. Seed Illegal Dump Hotspot Bounties (Item #20)
    cur.executemany(
        """
        INSERT INTO hotspot_bounties (
            bounty_id, ward_id, gps_lat, gps_lng, description, before_photo,
            before_photo_hash, reward_inr, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                "BNT-401",
                "WARD-14-MAPUSA",
                15.5918,
                73.8112,
                "Illegal MLP & PET sack dump behind Mapusa Friday Market Drain",
                "hotspot_401_before.jpg",
                _sha256_hex("hotspot_401_before"),
                750.0,
                "OPEN",
                "2026-12-11T07:00:00Z",
            ),
            (
                "BNT-402",
                "WARD-14-MAPUSA",
                15.5941,
                73.8155,
                "Roadside construction + plastic wrapper dumping near Khorlim",
                "hotspot_402_before.jpg",
                _sha256_hex("hotspot_402_before"),
                600.0,
                "OPEN",
                "2026-12-11T08:20:00Z",
            ),
        ],
    )

    # 7. Seed initial audit_flags row so table is live
    cur.execute(
        """
        INSERT INTO audit_flags (
            batch_id, batch_code, facility_id, facility_name, flag_type,
            risk_score, details, resolved_by_auditor, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            4,
            "#B-104",
            3,
            "Mapusa Municipal Sanitation — Ward 14",
            "ROUTE_LEAKAGE",
            62,
            "Transit variance -2.6% detected at MRF Gate-In (#B-104).",
            0,
            "2026-12-11T07:35:00Z",
        ),
    )
