/* Minimal progressive UX helpers + Unified Feedback/Loading + Offline Edge Queue + IoT/CV Helpers */
document.addEventListener("DOMContentLoaded", () => {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/static/sw.js").catch(() => {});
  }

  // Unified Semantic Feedback Banner (loading | success | warning | danger | info)
  const ensureFeedbackContainer = () => {
    let box = document.getElementById("pt-live-feedback");
    if (!box) {
      const target = document.querySelector("main") || document.getElementById("polytrace-login-form")?.parentElement;
      if (target) {
        box = document.createElement("div");
        box.id = "pt-live-feedback";
        box.className = "mb-3 d-flex flex-column gap-2 d-none";
        box.setAttribute("aria-live", "polite");
        target.prepend(box);
      }
    }
    return box;
  };

  const FEEDBACK_META = {
    loading: { cls: "pt-feedback-loading", icon: "sync", title: "Processing" },
    success: { cls: "pt-feedback-success", icon: "check_circle", title: "Verified" },
    warning: { cls: "pt-feedback-warning", icon: "warning", title: "Compliance Warning" },
    danger: { cls: "pt-feedback-danger", icon: "gpp_bad", title: "Rejected" },
    info: { cls: "pt-feedback-info", icon: "info", title: "Notice" },
  };

  window.ptFeedback = (type, message, titleOverride = null, clearPrevious = true) => {
    const box = ensureFeedbackContainer();
    if (!box) return null;
    const meta = FEEDBACK_META[type] || FEEDBACK_META.info;
    if (clearPrevious) box.innerHTML = "";

    const el = document.createElement("div");
    el.className = `pt-feedback-alert ${meta.cls} alert-dismissible fade show`;
    el.setAttribute("role", "alert");

    const left = document.createElement("div");
    left.className = "d-flex align-items-start gap-2 min-w-0";

    if (type === "loading") {
      const spin = document.createElement("span");
      spin.className = "pt-spinner mt-1";
      spin.setAttribute("aria-hidden", "true");
      left.appendChild(spin);
    } else {
      const ico = document.createElement("span");
      ico.className = "material-symbols-outlined flex-shrink-0 mt-1";
      ico.style.fontSize = "20px";
      ico.textContent = meta.icon;
      left.appendChild(ico);
    }

    const body = document.createElement("div");
    body.className = "min-w-0";
    const heading = document.createElement("div");
    heading.className = "fw-bold small text-uppercase";
    heading.textContent = titleOverride || meta.title;
    const text = document.createElement("div");
    text.className = "text-break";
    text.textContent = message;
    body.appendChild(heading);
    body.appendChild(text);
    left.appendChild(body);
    el.appendChild(left);

    if (type !== "loading") {
      const closeBtn = document.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = "btn-close flex-shrink-0";
      closeBtn.setAttribute("aria-label", "Close");
      closeBtn.addEventListener("click", () => {
        el.remove();
        if (!box.children.length) box.classList.add("d-none");
      });
      el.appendChild(closeBtn);
    }

    box.appendChild(el);
    box.classList.remove("d-none");
    const rect = box.getBoundingClientRect();
    if (rect.top < 0 || rect.top > window.innerHeight * 0.65) {
      box.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    return el;
  };

  const setBtnLoading = (btn, loading, label = "Processing...") => {
    if (!btn) return;
    if (loading) {
      if (!btn.dataset.origHtml) btn.dataset.origHtml = btn.innerHTML;
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      btn.innerHTML = `<span class="pt-spinner" aria-hidden="true"></span><span>${label}</span>`;
    } else {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
      if (btn.dataset.origHtml) {
        btn.innerHTML = btn.dataset.origHtml;
      }
    }
  };

  // Restore any loading buttons on bfcache back-navigation
  window.addEventListener("pageshow", () => {
    document.querySelectorAll("button[aria-busy='true']").forEach((btn) => setBtnLoading(btn, false));
  });

  // File upload label preview
  document.querySelectorAll("input[type='file'][data-preview-target]").forEach((input) => {
    input.addEventListener("change", () => {
      const targetId = input.getAttribute("data-preview-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target && input.files && input.files.length > 0) {
        const names = Array.from(input.files).map((f) => f.name).join(", ");
        target.textContent = "Attached: " + names;
      }
    });
  });

  // Login screen: role preset autofill + Login / Register mode toggle
  const loginForm = document.getElementById("polytrace-login-form");
  if (loginForm) {
    const roleSelect = document.getElementById("login-role-select");
    const roleGroup = document.getElementById("register-role-group");
    const registerHint = document.getElementById("register-kyb-hint");
    const authModeInput = document.getElementById("auth-mode-input");
    const facilityInput = document.getElementById("login-facility-input");
    const codeInput = document.getElementById("login-code-input");
    const authTitle = document.getElementById("auth-card-title");
    const authDesc = document.getElementById("auth-card-desc");

    document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-auth-tab");
        if (authModeInput) authModeInput.value = mode;
        document.querySelectorAll("[data-auth-tab]").forEach((b) => b.classList.remove("active", "bg-white", "shadow-sm"));
        btn.classList.add("active", "bg-white", "shadow-sm");
        const isReg = mode === "register";
        if (roleGroup) roleGroup.classList.toggle("d-none", !isReg);
        if (registerHint) registerHint.classList.toggle("d-none", !isReg);
        if (authTitle) authTitle.textContent = isReg ? "Register New Supply Chain Facility" : "Sandbox Facility & Auditor Sign In";
        if (authDesc) {
          authDesc.textContent = isReg
            ? "Onboard a municipal ward, MRF, pre-processor, recycler, or PIBO with MCA CIN verification."
            : "Select a sandbox node preset below or enter registered node credentials to open your workspace.";
        }
      });
    });

    const applyPreset = (roleId, facility, code) => {
      if (roleSelect) roleSelect.value = roleId;
      if (facilityInput && facility) facilityInput.value = facility;
      if (codeInput && code) codeInput.value = code;
      document.querySelectorAll("[data-role-preset]").forEach((btn) => {
        const active = btn.getAttribute("data-role-preset") === roleId;
        btn.classList.toggle("btn-pt-success", active);
        btn.classList.toggle("btn-outline-secondary", !active);
      });
    };

    document.querySelectorAll("[data-role-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyPreset(
          btn.getAttribute("data-role-preset"),
          btn.getAttribute("data-facility"),
          btn.getAttribute("data-code")
        );
      });
    });

    if (roleSelect) {
      roleSelect.addEventListener("change", () => {
        const opt = roleSelect.options[roleSelect.selectedIndex];
        applyPreset(roleSelect.value, opt.getAttribute("data-facility"), opt.getAttribute("data-code"));
      });
    }
  }

  // IoT HMAC Live Packet Signer & Tamper Switch
  document.querySelectorAll(".iot-sign-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const deviceId = btn.getAttribute("data-device");
      const weightSel = btn.getAttribute("data-weight-src");
      const kwhRatio = parseFloat(btn.getAttribute("data-kwh-ratio") || "0");
      const weightEl = weightSel ? document.querySelector(weightSel) : null;
      const weightKg = parseFloat(weightEl?.value || "1000") || 0;
      const kwh = kwhRatio > 0 ? Math.ceil(weightKg * kwhRatio) : 0;

      setBtnLoading(btn, true, "Signing...");
      try {
        const res = await fetch("/api/iot/sign-sandbox", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ device_id: deviceId, weight_kg: weightKg, kwh: kwh }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          window.ptFeedback("danger", data.error || `IoT device ${deviceId} rejected signing request.`, "IoT Signing Rejected");
          return;
        }
        const tsEl = document.querySelector(btn.getAttribute("data-ts-target"));
        const sigEl = document.querySelector(btn.getAttribute("data-sig-target"));
        const payEl = document.querySelector(btn.getAttribute("data-payload-target"));
        if (tsEl) tsEl.value = data.timestamp;
        if (sigEl) sigEl.value = data.signature;
        if (payEl) payEl.value = data.payload;
        window.ptFeedback(
          "success",
          `Signed 15s monotonic HMAC-SHA256 packet for ${data.device_id} (key v${data.key_version}).`,
          "IoT Telemetry Signed"
        );
      } catch (err) {
        window.ptFeedback("danger", `Network error signing IoT packet: ${err.message || err}`, "IoT Error");
      } finally {
        setBtnLoading(btn, false);
      }
    });
  });

  document.querySelectorAll(".iot-tamper-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const deviceId = btn.getAttribute("data-device");
      setBtnLoading(btn, true, "Tripping Tamper...");
      try {
        const res = await fetch("/api/iot/tamper", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ device_id: deviceId }),
        });
        const data = await res.json();
        if (res.ok && data.ok) {
          window.ptFeedback("warning", `${data.message} Reloading device status...`, "Hardware Tamper Alert");
          setTimeout(() => window.location.reload(), 650);
        } else {
          window.ptFeedback("danger", data.message || "Failed to trigger hardware tamper alert.", "Tamper Error");
          setBtnLoading(btn, false);
        }
      } catch (err) {
        window.ptFeedback("danger", `Failed to trigger tamper alert: ${err.message || err}`, "Tamper Error");
        setBtnLoading(btn, false);
      }
    });
  });

  // Municipal CCTV Vision Scan button
  const visionBtn = document.getElementById("mun-vision-btn");
  if (visionBtn) {
    visionBtn.addEventListener("click", async () => {
      const fd = new FormData();
      const fileEl = document.getElementById("mun-wb-file");
      if (fileEl && fileEl.files && fileEl.files[0]) fd.append("snapshot", fileEl.files[0]);
      fd.append("platform_clear_ok", document.getElementById("mun-platform-clear")?.checked ? "true" : "false");
      fd.append("cab_empty_ok", document.getElementById("mun-cab-empty")?.checked ? "true" : "false");

      setBtnLoading(visionBtn, true, "Scanning CCTV...");
      const out = document.getElementById("mun-vision-result");
      try {
        const res = await fetch("/api/vision/check", { method: "POST", body: fd });
        const data = await res.json();
        const passed = Boolean(data.platform_clear_ok && data.cab_empty_ok);
        if (out) {
          out.className = `pt-readout mt-2 ${passed ? "text-success border-success" : "text-danger border-danger"}`;
          out.textContent = `[${data.provider}] ${data.message} (cam_hash: ${data.cam_evidence_hash.slice(0, 16)}...)`;
        }
        window.ptFeedback(
          passed ? "success" : "danger",
          `${data.message} (${data.provider})`,
          passed ? "Weighbridge Vision Verified" : "Weighbridge Vision Rejected"
        );
      } catch (err) {
        window.ptFeedback("danger", `Vision scan failed: ${err.message || err}`, "Vision Error");
      } finally {
        setBtnLoading(visionBtn, false);
      }
    });
  }

  // Offline-First Edge Queue (signed localStorage mirror of SQLite edge queue)
  const QUEUE_KEY = "polytrace_offline_edge_queue";
  let offlineSimulated = !navigator.onLine;
  const modePill = document.getElementById("edge-mode-pill");
  const toggleBtn = document.getElementById("toggle-offline-btn");
  const queueCountEl = document.getElementById("offline-queue-count");
  const syncBtn = document.getElementById("sync-offline-btn");

  const getQueue = () => {
    try { return JSON.parse(localStorage.getItem(QUEUE_KEY) || "[]"); } catch { return []; }
  };
  const setQueue = (arr) => {
    const ordered = arr
      .slice()
      .sort((a, b) => (Number(a.client_seq) - Number(b.client_seq)) || String(a.timestamp).localeCompare(String(b.timestamp)));
    localStorage.setItem(QUEUE_KEY, JSON.stringify(ordered));
    if (queueCountEl) queueCountEl.textContent = `${ordered.length} queued`;
  };
  const sha256Hex = async (text) => {
    const bytes = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  };
  const signEdgePacket = async (pkt) => {
    const canonicalWeight = String(Number(pkt.weight_kg || 0));
    const payload = `${pkt.device_id}|${pkt.timestamp}|${canonicalWeight}|0`;
    // Sandbox edge key mirroring IOT_HMAC_SECRET in polytrace/.env.example
    const keyBytes = new TextEncoder().encode("polytrace-dev-iot-secret");
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const signatureBytes = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
    const signature = Array.from(new Uint8Array(signatureBytes)).map((b) => b.toString(16).padStart(2, "0")).join("");
    const signed = { ...pkt, payload, signature };
    const sortedJson = JSON.stringify(signed, Object.keys(signed).sort());
    const packetHash = await sha256Hex(sortedJson);
    return { ...signed, packet_hash: packetHash };
  };
  const refreshOfflineUI = () => {
    setQueue(getQueue());
    if (modePill) {
      modePill.className = "pt-pill " + (offlineSimulated ? "pt-pill-warning" : "pt-pill-success");
      modePill.textContent = offlineSimulated ? "OFFLINE EDGE QUEUE" : "ONLINE SYNC";
    }
    if (toggleBtn) toggleBtn.textContent = offlineSimulated ? "Go Online" : "Simulate Offline";
  };
  if (modePill || syncBtn) {
    refreshOfflineUI();
    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        offlineSimulated = !offlineSimulated;
        refreshOfflineUI();
        window.ptFeedback(
          offlineSimulated ? "warning" : "info",
          offlineSimulated
            ? "Offline Edge Queue active. Submissions will be HMAC-signed and cached locally until synced."
            : "Online Sync mode active. Form submissions will write directly to the ledger.",
          offlineSimulated ? "Offline Mode Active" : "Online Mode Restored"
        );
      });
    }
    const syncNow = async () => {
      const q = getQueue();
      if (!q.length) {
        window.ptFeedback("warning", "Offline edge queue is empty — submit a batch while offline first.", "Nothing to Sync");
        return;
      }
      if (!navigator.onLine && !offlineSimulated) {
        window.ptFeedback("warning", "Network connection is offline. Reconnect before syncing.", "Network Offline");
        return;
      }
      setBtnLoading(syncBtn, true, "Syncing...");
      try {
        const res = await fetch("/api/edge/sync", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ packets: q }),
        });
        const data = await res.json();
        if (res.ok && data.ok) {
          setQueue([]);
          offlineSimulated = false;
          refreshOfflineUI();
          window.ptFeedback(
            "success",
            `Synced ${data.count} offline packet(s) chronologically: ${data.synced.join(", ")}. Refreshing ledger...`,
            "Edge Queue Synced"
          );
          setTimeout(() => window.location.reload(), 650);
        } else {
          window.ptFeedback("danger", data.error || "Offline edge sync rejected by server.", "Sync Rejected");
          setBtnLoading(syncBtn, false);
        }
      } catch (err) {
        window.ptFeedback("danger", `Offline sync failed: ${err.message || err}`, "Sync Error");
        setBtnLoading(syncBtn, false);
      }
    };
    if (syncBtn) syncBtn.addEventListener("click", syncNow);
    window.addEventListener("online", () => {
      offlineSimulated = false;
      refreshOfflineUI();
      if (getQueue().length) syncNow();
    });
    window.addEventListener("offline", () => {
      offlineSimulated = true;
      refreshOfflineUI();
    });
  }

  // Intercept Municipal / Aggregator form submit when in Offline Edge Queue mode
  const attachOfflineIntercept = (formEl) => {
    if (!formEl) return;
    formEl.addEventListener("submit", async (e) => {
      const actionInput = formEl.querySelector('input[name="action"]');
      if (!offlineSimulated || (actionInput && !["dispatch", "log_purchase"].includes(actionInput.value))) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      const q = getQueue();
      const mode = formEl.getAttribute("data-edge-mode") || "municipal";
      const fd = new FormData(formEl);
      const gross = parseFloat(fd.get("gross_kg") || fd.get("weight_kg") || "0") || 0;
      const tare = parseFloat(fd.get("vehicle_tare_kg") || "0") || 0;
      const net = Math.max(1, gross - tare);
      const pkt = {
        client_seq: q.length + 1,
        mode: mode,
        device_id: mode === "aggregator" ? "DEV-AGG-108" : "DEV-MUN-14",
        timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        ward_id: fd.get("ward_id") || "WARD-14-MAPUSA",
        truck_plate: fd.get("truck_plate") || "GA-03-T-4521",
        gross_kg: gross,
        vehicle_tare_kg: tare,
        moisture_pct: parseFloat(fd.get("moisture_pct") || "0") || 0,
        volume_m3: parseFloat(fd.get("volume_m3") || "4") || 4,
        weight_kg: net,
        amount_inr: parseFloat(fd.get("amount_inr") || "0") || net * 18,
        category: fd.get("category") || "PET Bottles (Cat-I - Min Rate ₹18/kg)",
        phone: fd.get("phone_input") || "+919823011101",
      };
      try {
        const signedPacket = await signEdgePacket(pkt);
        q.push(signedPacket);
        setQueue(q);
        window.ptFeedback(
          "warning",
          `Saved HMAC-signed packet #${signedPacket.client_seq} (${signedPacket.weight_kg} kg) to local Offline Edge Queue. Click Sync Edge Queue when online.`,
          "Queued Offline"
        );
      } catch (error) {
        window.ptFeedback("danger", `Could not sign this offline packet: ${error.message || error}`, "Offline Sign Failed");
      }
    });
  };

  // Municipal: live rain-adjusted net weight & density preview
  const municipalForm = document.getElementById("municipal-gate-form");
  if (municipalForm) {
    attachOfflineIntercept(municipalForm);
    const gross = municipalForm.querySelector('[name="gross_kg"]') || municipalForm.querySelector('[name="weight_kg"]');
    const tare = municipalForm.querySelector('[name="vehicle_tare_kg"]');
    const volume = municipalForm.querySelector('[name="volume_m3"]');
    const moisture = municipalForm.querySelector('[name="moisture_pct"]');
    const cabEmpty = document.getElementById("mun-cab-empty");
    const platClear = document.getElementById("mun-platform-clear");
    const badge = document.getElementById("mun-rain-net-badge");
    const updateMunicipal = () => {
      const g = parseFloat(gross?.value || "0") || 0;
      const t = parseFloat(tare?.value || "0") || 0;
      const v = parseFloat(volume?.value || "0") || 0;
      const m = parseFloat(moisture?.value || "0") || 0;
      const net = Math.max(0, g - t);
      const adjusted = m > 5 ? net * (1 - Math.min(m, 100) / 100) : net;
      const density = v > 0 ? adjusted / v : 0;
      const camOk = (cabEmpty ? cabEmpty.checked : true) && (platClear ? platClear.checked : true);
      if (badge) {
        if (!camOk) {
          badge.className = "pt-readout d-block text-danger border-danger";
          badge.textContent = `REJECTED GATE: Both Cab Empty & Platform Clear checks are mandatory (${adjusted.toFixed(1)} kg)`;
        } else if (adjusted <= 0 || v <= 0) {
          badge.className = "pt-readout d-block text-danger border-danger";
          badge.textContent = `INVALID: Net weight and volume must be > 0 (Net: ${adjusted.toFixed(1)} kg)`;
        } else if (adjusted > 2500) {
          badge.className = "pt-readout d-block text-danger border-danger";
          badge.textContent = `BLOCKED (>2,500 kg max): ${adjusted.toFixed(1)} kg • ${density.toFixed(1)} kg/m³`;
        } else if (m > 5 || adjusted > 1500) {
          badge.className = "pt-readout d-block text-warning border-warning";
          const note = m > 5 ? "Rain moisture stripped" : ">1,500 kg baseline flag";
          badge.textContent = `WARNING (${note}): ${adjusted.toFixed(1)} kg • ${density.toFixed(1)} kg/m³`;
        } else {
          badge.className = "pt-readout d-block text-success border-success";
          badge.textContent = `Rain-Adjusted Net: ${adjusted.toFixed(1)} kg • ${density.toFixed(1)} kg/m³`;
        }
      }
    };
    [gross, tare, volume, moisture, cabEmpty, platClear].forEach((el) => el && el.addEventListener("input", updateMunicipal));
    [cabEmpty, platClear].forEach((el) => el && el.addEventListener("change", updateMunicipal));
    updateMunicipal();
  }

  // Aggregator: cash vs UPI panel & live ₹/kg rate check
  const aggForm = document.getElementById("aggregator-form");
  if (aggForm) {
    attachOfflineIntercept(aggForm);
    const payInput = document.getElementById("payment-method-input");
    const cashPanel = document.getElementById("cash-ivr-panel");
    const upiPanel = document.getElementById("upi-panel");
    const weightEl = document.getElementById("agg-weight-input");
    const amountEl = document.getElementById("agg-amount-input");
    const catEl = document.getElementById("agg-category-select");
    const rateBadge = document.getElementById("agg-rate-badge");
    const weightBadge = document.getElementById("agg-weight-badge");
    const microCap = parseFloat(aggForm.getAttribute("data-micro-cash-cap") || "50");

    const updateAggPreview = () => {
      const w = parseFloat(weightEl?.value || "0") || 0;
      const amt = parseFloat(amountEl?.value || "0") || 0;
      const method = payInput?.value || "cash";
      const minRate = parseFloat(catEl?.options[catEl.selectedIndex]?.getAttribute("data-min-rate") || "18");
      const rate = w > 0 ? amt / w : 0;
      if (rateBadge) {
        const ok = rate >= minRate && w > 0;
        rateBadge.className = "pt-pill " + (ok ? "pt-pill-success" : "pt-pill-danger");
        rateBadge.textContent = ok
          ? `₹${rate.toFixed(0)}/kg — Fair Market Rate Verified`
          : `₹${rate.toFixed(0)}/kg — Below Min ₹${minRate}/kg`;
      }
      if (weightBadge) {
        if (method === "cash" && w > microCap) {
          weightBadge.className = "pt-pill pt-pill-danger";
          weightBadge.textContent = `Cash Blocked (> ${microCap} kg cap — switch to UPI)`;
        } else if (method === "upi" && w > microCap) {
          weightBadge.className = "pt-pill pt-pill-info";
          weightBadge.textContent = `Closed-Loop UPI Eligible (${w.toFixed(0)} kg)`;
        } else {
          weightBadge.className = "pt-pill pt-pill-info";
          weightBadge.textContent = `Under ${microCap} kg Micro-Lot Cash Cap`;
        }
      }
      const micro = amt < 50000;
      const tierBadge = document.getElementById("agg-tier-badge");
      const tierPanel = document.getElementById("agg-tier-panel");
      const microFields = document.getElementById("agg-micro-fields");
      const gstFields = document.getElementById("agg-gst-fields");
      if (tierBadge) {
        tierBadge.textContent = micro
          ? "SAWPRS Tier: MICRO_LOT (< ₹50,000 — GST Exempt)"
          : "SAWPRS Tier: GST_BULK (≥ ₹50,000 — GST Invoice, E-Way & IRN Required)";
      }
      if (tierPanel) {
        tierPanel.style.background = micro ? "var(--pt-warning-container)" : "var(--pt-secondary-container)";
      }
      if (microFields) microFields.classList.toggle("d-none", !micro);
      if (gstFields) {
        gstFields.classList.toggle("d-none", micro);
        gstFields.querySelectorAll("input").forEach((inp) => {
          inp.required = !micro;
        });
      }
    };

    document.querySelectorAll("[data-pay-btn]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const method = btn.getAttribute("data-pay-btn");
        if (payInput) payInput.value = method;
        document.querySelectorAll("[data-pay-btn]").forEach((b) => {
          const active = b.getAttribute("data-pay-btn") === method;
          b.classList.toggle("btn-pt-success", active);
          b.classList.toggle("btn-outline-secondary", !active);
        });
        if (cashPanel) cashPanel.classList.toggle("d-none", method !== "cash");
        if (upiPanel) upiPanel.classList.toggle("d-none", method !== "upi");
        updateAggPreview();
      });
    });

    [weightEl, amountEl, catEl].forEach((el) => el && el.addEventListener("input", updateAggPreview));
    if (catEl) catEl.addEventListener("change", updateAggPreview);
    updateAggPreview();
  }

  // MRF Gate: live rain-adjusted net weight & ±tolerance variance preview
  const mrfGateForm = document.getElementById("mrf-gate-form");
  if (mrfGateForm) {
    const dispatched = parseFloat(mrfGateForm.getAttribute("data-dispatched-kg") || "0");
    const tolPct = parseFloat(mrfGateForm.getAttribute("data-tolerance-pct") || "2");
    const gross = mrfGateForm.querySelector('[name="gross_kg"]');
    const tare = mrfGateForm.querySelector('[name="vehicle_tare_kg"]');
    const volume = mrfGateForm.querySelector('[name="volume_m3"]');
    const moisture = mrfGateForm.querySelector('[name="moisture_pct"]');
    const ballast = mrfGateForm.querySelector('[name="ballast_deduction_kg"]');
    const badge = document.getElementById("mrf-rain-net-badge");
    const updateMrfGate = () => {
      const g = parseFloat(gross?.value || "0") || 0;
      const t = parseFloat(tare?.value || "0") || 0;
      const v = parseFloat(volume?.value || "0") || 0;
      const m = parseFloat(moisture?.value || "0") || 0;
      const bal = parseFloat(ballast?.value || "0") || 0;
      const net = Math.max(0, g - t);
      const adjusted = Math.max(0, (m > 5 ? net * (1 - Math.min(m, 100) / 100) : net) - bal);
      const density = v > 0 ? adjusted / v : 0;
      const varPct = dispatched > 0 ? ((adjusted - dispatched) / dispatched) * 100 : 0;
      const withinTol = Math.abs(varPct) <= tolPct;
      if (badge) {
        badge.className = "font-mono-pt small fw-bold " + (withinTol && adjusted > 0 ? "text-success" : "text-danger");
        badge.textContent = `Net: ${adjusted.toFixed(1)} kg • ${density.toFixed(1)} kg/m³ • Variance: ${varPct >= 0 ? "+" : ""}${varPct.toFixed(1)}%`;
      }
    };
    [gross, tare, volume, moisture, ballast].forEach((el) => el && el.addEventListener("input", updateMrfGate));
    updateMrfGate();
  }

  // MRF Splitter: live 5-polymer mass balance progress bar
  const mrfForm = document.getElementById("mrf-split-form");
  if (mrfForm) {
    const parentKg = parseFloat(mrfForm.getAttribute("data-parent-kg") || "1000");
    const rejLimit = parseFloat(mrfForm.getAttribute("data-reject-threshold") || "15");
    const inputs = mrfForm.querySelectorAll(".mrf-stream-input");
    const statusText = document.getElementById("mrf-balance-text");
    const pctText = document.getElementById("mrf-balance-pct");
    const bar = document.getElementById("mrf-balance-bar");

    const updateMrf = () => {
      let total = 0;
      let reject = 0;
      inputs.forEach((inp) => {
        const v = parseFloat(inp.value || "0") || 0;
        total += v;
        if (inp.name === "reject_kg") reject = v;
      });
      const pct = parentKg > 0 ? Math.min(100, Math.round((total / parentKg) * 100)) : 0;
      const rejPct = parentKg > 0 ? (reject / parentKg) * 100 : 0;
      const balanced = Math.abs(total - parentKg) < 0.05;
      if (pctText) pctText.textContent = pct + "%";
      if (bar) {
        bar.style.width = pct + "%";
        bar.className = "progress-bar " + (balanced ? (rejPct > rejLimit ? "bg-warning" : "bg-success") : "bg-danger");
      }
      if (statusText) {
        if (!balanced) {
          statusText.className = "fw-bold tabular-nums text-danger";
          statusText.textContent = `Mass Balance Mismatch: ${total.toLocaleString()} / ${parentKg.toLocaleString()} kg (${(total - parentKg).toFixed(1)} kg variance)`;
        } else if (rejPct > rejLimit) {
          statusText.className = "fw-bold tabular-nums text-warning";
          statusText.textContent = `Mass Balance Verified (${rejPct.toFixed(1)}% Reject > ${rejLimit}% — Landfill Receipt Required)`;
        } else {
          statusText.className = "fw-bold tabular-nums text-success";
          statusText.textContent = `Mass Balance Verified: ${total.toLocaleString()} / ${parentKg.toLocaleString()} kg (${rejPct.toFixed(1)}% Rejection)`;
        }
      }
    };
    inputs.forEach((inp) => inp.addEventListener("input", updateMrf));
    updateMrf();
  }

  // Facility A: live shrinkage & sludge preview
  const faForm = document.getElementById("facility-a-transfer-form");
  if (faForm) {
    const inputKg = parseFloat(faForm.getAttribute("data-input-kg") || "0");
    const washMin = parseFloat(faForm.getAttribute("data-wash-min") || "5");
    const washMax = parseFloat(faForm.getAttribute("data-wash-max") || "20");
    const flakesInput = document.getElementById("fa-flakes-input");
    const tareInput = document.getElementById("fa-tare-reject-input");
    const lossBadge = document.getElementById("fa-loss-badge");
    const sludgeBadge = document.getElementById("fa-sludge-badge");
    const updateFa = () => {
      const flakes = parseFloat(flakesInput?.value || "0") || 0;
      const tareRej = parseFloat(tareInput?.value || "0") || 0;
      const pct = inputKg > 0 ? ((inputKg - flakes) / inputKg) * 100 : 0;
      const sludge = Math.max(0, inputKg - flakes);
      const tareOk = flakes + tareRej <= inputKg + 0.01;
      const valid = pct >= washMin && pct <= washMax && tareOk && flakes > 0;
      if (lossBadge) {
        lossBadge.className = "pt-pill " + (valid ? "pt-pill-success" : "pt-pill-danger");
        if (!tareOk) {
          lossBadge.textContent = `Tare + Flakes (${(flakes + tareRej).toFixed(1)} kg) > Input (${inputKg.toFixed(1)} kg)`;
        } else {
          lossBadge.textContent = valid
            ? `ISO 15270 / APR Wash Band: ${pct.toFixed(1)}%`
            : `Shrinkage Out of Band (${washMin}–${washMax}%): ${pct.toFixed(1)}%`;
        }
      }
      if (sludgeBadge) sludgeBadge.textContent = `Process Wash Sludge: ${sludge.toFixed(1)} kg (Accounted)`;
    };
    [flakesInput, tareInput].forEach((el) => el && el.addEventListener("input", updateFa));
    updateFa();
  }

  // Facility B: live pellet melting loss, kWh & recycled content preview
  const fbForm = document.getElementById("facility-b-mint-form");
  if (fbForm) {
    const flakesKg = parseFloat(fbForm.getAttribute("data-flakes-kg") || "0");
    const budget = parseFloat(fbForm.getAttribute("data-kwh-budget") || "0");
    const ratio = parseFloat(fbForm.getAttribute("data-energy-ratio") || "0.5");
    const extrusionMin = parseFloat(fbForm.getAttribute("data-extrusion-min") || "2");
    const extrusionMax = parseFloat(fbForm.getAttribute("data-extrusion-max") || "8");
    const pelletsInput = document.getElementById("fb-pellets-input");
    const tareInput = document.getElementById("fb-tare-reject-input");
    const lossBadge = document.getElementById("fb-loss-badge");
    const kwhBadge = document.getElementById("fb-kwh-badge");
    const mintLabel = document.getElementById("fb-mint-btn-label");
    const updateFb = () => {
      const pellets = parseFloat(pelletsInput?.value || "0") || 0;
      const tareRej = parseFloat(tareInput?.value || "0") || 0;
      const pct = flakesKg > 0 ? ((flakesKg - pellets) / flakesKg) * 100 : 0;
      const reqKwh = Math.ceil(pellets * ratio);
      const tareOk = pellets + tareRej <= flakesKg + 0.01;
      const validLoss = pct >= extrusionMin && pct <= extrusionMax && tareOk && pellets > 0;
      const kwhOk = pellets > 0 && reqKwh <= budget;
      if (lossBadge) {
        lossBadge.className = "pt-pill " + (validLoss ? "pt-pill-success" : "pt-pill-danger");
        if (!tareOk) {
          lossBadge.textContent = `Pellets + Tare (${(pellets + tareRej).toFixed(1)} kg) > Flakes (${flakesKg.toFixed(1)} kg)`;
        } else {
          lossBadge.textContent = validLoss
            ? `ISO 15270 / CE Delft Loss: ${pct.toFixed(1)}%`
            : `Extrusion Loss Out of Band (${extrusionMin}–${extrusionMax}%): ${pct.toFixed(1)}%`;
        }
      }
      if (kwhBadge) {
        kwhBadge.className = "pt-pill " + (kwhOk ? "pt-pill-success" : "pt-pill-danger");
        kwhBadge.textContent = kwhOk ? `${reqKwh} kWh Required — Verified` : `${reqKwh} kWh Exceeds Budget (${budget} kWh)`;
      }
      if (mintLabel && !mintLabel.closest("button")?.disabled) {
        mintLabel.textContent = `Mint QR Pellet Passport & Sync CPCB (${pellets} kg)`;
      }
    };
    [pelletsInput, tareInput].forEach((el) => el && el.addEventListener("input", updateFb));
    updateFb();
  }

  // Global form submit loading guard (runs after offline interceptors)
  document.querySelectorAll("form[method='POST'], form[method='post']").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (e.defaultPrevented) return;
      const btn = e.submitter || form.querySelector("button[type='submit']:not([disabled])");
      const loadingLabel = form.getAttribute("data-loading-label") || "Submitting...";
      if (btn) setBtnLoading(btn, true, loadingLabel);
    });
  });
});
