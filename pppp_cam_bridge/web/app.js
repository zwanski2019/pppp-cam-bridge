"use strict";

(() => {
  const $ = (id) => document.getElementById(id);

  let toastTimer = null;
  let isRecording = false;
  let lastUidLoaded = "";
  let audioPlaying = false;
  let activeTab = "control";
  let activeSnippet = "ha";
  let presetSaveMode = false;
  let rebootConfirmTimer = null;
  let rebootArmed = false;

  let lastRuntimeDiag = null;
  let lastOfflineDiag = null;
  let uploadedLogName = "<pasted>";
  let baseAccessUrl = window.location.origin + "/";
  let eventSource = null;
  let pollTimer = null;

  const fpsHistory = [];
  const motionHistory = [];
  const MAX_SPARK_POINTS = 60;

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
  }

  function showAuthBanner(show) {
    $("authBanner").classList.toggle("hidden", !show);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    if (res.status === 401) {
      showAuthBanner(true);
    }
    const text = await res.text();
    try {
      return JSON.parse(text);
    } catch (_err) {
      return { ok: false, error: text || `HTTP ${res.status}` };
    }
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / 1024).toFixed(1)} KB`;
  }

  function setHealthPill(el, status) {
    const s = String(status || "unknown").toLowerCase();
    el.textContent = s.toUpperCase();
    el.className = "pill " + (["healthy", "degraded", "unhealthy"].includes(s) ? s : "");
  }

  function switchTab(tabName) {
    activeTab = tabName;
    document.querySelectorAll(".tab-bar button").forEach((b) => {
      const active = b.dataset.tab === tabName;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === `tab-${tabName}`);
    });
    if (tabName === "media") refreshMedia();
    if (tabName === "diag") refreshDiagnostics();
  }

  document.querySelectorAll(".tab-bar button").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Live Sparkline (strictly observed FPS + motion activity)
  function drawSparkline() {
    const canvas = $("telemetrySpark");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    // Subtle baseline grid
    ctx.strokeStyle = "#262a31";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, h - 1);
    ctx.lineTo(w, h - 1);
    ctx.stroke();

    const drawSeries = (arr, maxVal, color) => {
      if (arr.length < 2) return;
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      const step = w / Math.max(MAX_SPARK_POINTS - 1, 1);
      const offset = MAX_SPARK_POINTS - arr.length;
      arr.forEach((v, idx) => {
        const x = (offset + idx) * step;
        const norm = Math.max(0, Math.min(1, v / maxVal));
        const y = h - 3 - norm * (h - 6);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };

    const maxFps = Math.max(15, ...fpsHistory);
    drawSeries(motionHistory, 100, "rgba(229, 160, 13, 0.7)");
    drawSeries(fpsHistory, maxFps, "#34c77b");
  }

  function renderNvrSnippet() {
    const clean = baseAccessUrl.replace(/\/$/, "");
    $("urlMjpg").textContent = `${clean}/stream.mjpg`;
    $("urlSnap").textContent = `${clean}/snapshot.jpg`;
    $("urlAudio").textContent = `${clean}/audio.wav`;
    $("urlMetrics").textContent = `${clean}/metrics`;
    $("qrUrlLabel").textContent = baseAccessUrl;

    if (activeSnippet === "go2rtc") {
      $("nvrSnippet").textContent =
`streams:
  pppp_camera:
    - ffmpeg:${clean}/stream.mjpg#video=h264
    - ffmpeg:${clean}/audio.wav#audio=opus`;
    } else if (activeSnippet === "frigate") {
      $("nvrSnippet").textContent =
`go2rtc:
  streams:
    pppp_camera:
      - ffmpeg:${clean}/stream.mjpg#video=h264
cameras:
  pppp_camera:
    ffmpeg:
      inputs:
        - path: rtsp://127.0.0.1:8554/pppp_camera
          roles: [detect, record]`;
    } else {
      $("nvrSnippet").textContent =
`camera:
  - platform: mjpeg
    name: PPPP Camera
    mjpeg_url: ${clean}/stream.mjpg
    still_image_url: ${clean}/snapshot.jpg`;
    }
  }

  document.querySelectorAll(".subtab-bar button").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeSnippet = btn.dataset.snippet;
      document.querySelectorAll(".subtab-bar button").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      renderNvrSnippet();
    });
  });

  function applyInfo(d) {
    if (!d) return;
    showAuthBanner(false);
    if (d.version) {
      $("versionPill").textContent = `v${d.version}`;
    }

    const led = $("statusLed");
    led.className = "led " + (d.streaming ? "live" : d.last_error ? "err" : "");
    $("hdrStatus").textContent = d.streaming ? "Live" : d.connected ? "Connected" : "Waiting";
    $("hdrProto").textContent = `${String(d.protocol || "binary").toUpperCase()}${d.encryption && d.encryption !== "none" ? ` (${d.encryption})` : ""}`;

    // Honest viewfinder overlay when not actively streaming frames
    const hasVideo = Boolean(d.streaming && Number(d.total_frames || 0) > 0);
    $("offlineOverlay").classList.toggle("hidden", hasVideo);
    if (!hasVideo) {
      const badge = $("overlayBadge");
      if (d.last_error) {
        setHealthPill(badge, "unhealthy");
        $("overlayTitle").textContent = "Camera unavailable";
        $("overlayMessage").textContent = d.last_error;
      } else if (d.connected && !d.logged_in) {
        setHealthPill(badge, "degraded");
        $("overlayTitle").textContent = "Authenticating with camera";
        $("overlayMessage").textContent = "Completed PPPP handshake; verifying camera credentials.";
      } else if (d.streaming) {
        setHealthPill(badge, "degraded");
        $("overlayTitle").textContent = "Waiting for first video frame";
        $("overlayMessage").textContent = "Stream started; awaiting complete JPEG boundary packets.";
      } else {
        setHealthPill(badge, "degraded");
        $("overlayTitle").textContent = "Waiting for camera stream";
        $("overlayMessage").textContent = "No active PPPP camera session yet. Verify power, IP, and UDP 32108 reachability.";
      }
    }

    if (d.camera) {
      $("hdrUid").textContent = d.camera.uid_dashed;
      $("uidDashed").textContent = d.camera.uid_dashed;
      $("uidCompact").textContent = d.camera.uid_compact;
      $("camIp").textContent = `${d.camera.ip}:${d.camera.port}`;
      const fam = d.camera.family || {};
      $("camApp").textContent = fam.primary_app || "YsxLite";
      $("qrAppName").textContent = fam.primary_app || "YsxLite";
      $("qrUidLabel").textContent = d.camera.uid_dashed;
      if (lastUidLoaded !== d.camera.uid_dashed) {
        lastUidLoaded = d.camera.uid_dashed;
        $("qrUidImg").src = `/api/qr.svg?target=uid&t=${Date.now()}`;
      }
    }

    if (d.wifi_bridge && d.wifi_bridge.connected) {
      $("hdrBridge").textContent = `${d.wifi_bridge.iface} (${d.wifi_bridge.ssid})`;
    } else if (d.iface) {
      $("hdrBridge").textContent = d.iface;
    } else {
      $("hdrBridge").textContent = "LAN";
    }

    const authEl = $("camAuth");
    if (d.logged_in) {
      authEl.textContent = "Authenticated";
      authEl.className = "pill healthy";
    } else {
      authEl.textContent = d.connected ? "Pending" : "Offline";
      authEl.className = "pill degraded";
    }

    const tel = d.telemetry || {};
    const fps = Number(d.fps || 0);
    const kbps = Number(tel.bitrate_kbps || 0);
    const mScore = Number(d.motion_score || 0);

    $("camTransport").textContent = `${String(d.protocol || "binary")} / ${String(d.encryption || "none")}`;
    $("camFw").textContent = (d.status && d.status.firmware) || "—";
    $("camFrameSize").textContent = formatBytes(d.last_frame_bytes || 0);

    $("hudFps").textContent = `${fps.toFixed(1)} fps`;
    $("hudBitrate").textContent = `${kbps.toFixed(0)} kbps`;
    $("hudRes").textContent = String(d.resolution || "hd").toUpperCase();
    const mEl = $("hudMotion");
    mEl.textContent = `Motion ${mScore.toFixed(0)}%`;
    mEl.className = mScore >= (d.motion_threshold || 18) ? "tally mono tally-hot" : "tally mono";

    $("metFps").textContent = `${fps.toFixed(1)} fps`;
    $("metBitrate").textContent = `${kbps.toFixed(1)} kbps`;
    $("metFrames").textContent = `${d.total_frames || 0} / ${tel.dropped_frames || 0}`;
    $("metPackets").textContent = String(tel.rx_packets || 0);

    fpsHistory.push(fps);
    motionHistory.push(mScore);
    if (fpsHistory.length > MAX_SPARK_POINTS) fpsHistory.shift();
    if (motionHistory.length > MAX_SPARK_POINTS) motionHistory.shift();
    drawSparkline();

    const rec = d.recording || {};
    isRecording = Boolean(rec.recording);
    $("hudRec").classList.toggle("hidden", !isRecording);
    if (isRecording) {
      $("hudRec").textContent = `REC ${Number(rec.elapsed_seconds || 0).toFixed(1)}s (${rec.frames || 0}f)`;
      $("btnRec").textContent = "Stop recording";
      $("btnRec").className = "btn-recording";
    } else {
      $("btnRec").textContent = "Record";
      $("btnRec").className = "";
    }
    $("recHint").textContent = rec.ffmpeg_available
      ? "ffmpeg detected: recording directly to H.264 MP4."
      : "ffmpeg not found: recording raw .mjpeg streams.";

    if (d.storage) {
      const st = d.storage;
      $("storageSummary").textContent = `${st.recording_count} recordings (${formatBytes(st.recordings_bytes)}), ${st.snapshot_count} snapshots (${formatBytes(st.snapshots_bytes)}), ${formatBytes(st.disk_free_bytes)} free`;
      $("snapCountLabel").textContent = String(st.snapshot_count || 0);
    }

    const ml = $("motionList");
    const evs = d.motion_events || [];
    ml.replaceChildren();
    if (!evs.length) {
      const empty = document.createElement("div");
      empty.className = "subtext";
      empty.textContent = "No motion spikes above threshold yet.";
      ml.appendChild(empty);
    } else {
      evs.forEach((e) => {
        const row = document.createElement("div");
        row.className = "list-row";
        const tsSpan = document.createElement("span");
        tsSpan.className = "mono";
        tsSpan.textContent = String(e.timestamp || "");
        const metaSpan = document.createElement("span");
        metaSpan.className = "mono subtext";
        metaSpan.textContent = `${e.score}% (${formatBytes(e.frame_bytes)})`;
        row.append(tsSpan, metaSpan);
        ml.appendChild(row);
      });
    }

    if (d.server && d.server.access_url && d.server.access_url !== baseAccessUrl) {
      baseAccessUrl = d.server.access_url;
      renderNvrSnippet();
    }
  }

  function renderDiagCards(container, items, emptyText) {
    container.replaceChildren();
    if (!items || !items.length) {
      const empty = document.createElement("div");
      empty.className = "subtext";
      empty.textContent = emptyText;
      container.appendChild(empty);
      return;
    }
    items.forEach((item) => {
      const card = document.createElement("div");
      card.className = "diag-card";
      const head = document.createElement("div");
      head.className = "diag-card-head";
      const codeEl = document.createElement("strong");
      codeEl.className = "mono";
      codeEl.textContent = item.code || "INFO";
      const sevEl = document.createElement("span");
      const sev = String(item.severity || "info").toLowerCase();
      sevEl.className = "pill " + (sev === "error" || sev === "critical" ? "unhealthy" : sev === "warning" ? "degraded" : "healthy");
      sevEl.textContent = item.count ? `${sev} x${item.count}` : sev;
      head.append(codeEl, sevEl);
      card.appendChild(head);

      const msg = document.createElement("div");
      msg.textContent = item.message || item.title || "";
      card.appendChild(msg);

      if (item.timestamp) {
        const ts = document.createElement("div");
        ts.className = "mono subtext";
        ts.textContent = item.timestamp;
        card.appendChild(ts);
      }
      if (item.sample_evidence && item.sample_evidence.length) {
        const ev = item.sample_evidence[0];
        const evEl = document.createElement("div");
        evEl.className = "mono subtext";
        const loc = ev.line != null ? `${ev.source}:${ev.line}` : String(ev.source || "");
        evEl.textContent = `${loc} — ${ev.excerpt || ""}`;
        card.appendChild(evEl);
      }
      container.appendChild(card);
    });
  }

  function renderRecList(ol, recs, emptyText) {
    ol.replaceChildren();
    if (!recs || !recs.length) {
      const li = document.createElement("li");
      li.textContent = emptyText;
      ol.appendChild(li);
      return;
    }
    recs.forEach((r) => {
      const li = document.createElement("li");
      li.textContent = r;
      ol.appendChild(li);
    });
  }

  function applyDiagnostics(d) {
    if (!d) return;
    lastRuntimeDiag = d;
    setHealthPill($("diagHealthPill"), d.health_status);
    $("diagMode").textContent = d.mode || "—";
    const sess = d.session || {};
    $("diagProto").textContent = `${String(sess.protocol || "—").toUpperCase()} / ${sess.encryption || "none"}`;
    $("diagSession").textContent = `${sess.logged_in ? "Auth ok" : "Not logged in"}, ${sess.streaming ? "streaming" : "idle"}`;
    $("diagNet").textContent = `${sess.rx_packets || 0} rx, ${sess.dropped_frames || 0} drops, ${sess.corrupt_frames || 0} corrupt`;
    $("diagReconn").textContent = String(sess.reconnect_count || 0);
    const rec = d.recording || {};
    const st = d.storage || {};
    const diskText = st.disk_free_bytes ? `${formatBytes(st.disk_free_bytes)} free` : "disk n/a";
    $("diagRecorder").textContent = `${rec.ffmpeg_available ? "MP4 ready" : "MJPEG fallback"}, ${diskText}`;
    renderDiagCards($("diagIssues"), d.issues || [], "No active session issues.");
    renderDiagCards($("diagErrors"), (d.recent_errors || []).slice(0, 8), "No recent structured errors.");
    renderRecList($("diagRecs"), d.recommendations || [], "No action needed.");
  }

  async function refreshInfo() {
    try {
      const d = await api("/api/info");
      if (d && d.ok === false) return;
      applyInfo(d);
    } catch (_e) {
      $("hdrStatus").textContent = "Server offline";
    }
  }

  async function refreshDiagnostics() {
    try {
      const d = await api("/api/diagnostics");
      if (!d || d.ok === false) return;
      applyDiagnostics(d);
    } catch (_e) {
      setHealthPill($("diagHealthPill"), "unhealthy");
    }
  }

  function startSseStream() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    if (typeof EventSource === "undefined") {
      startFallbackPolling();
      return;
    }
    const es = new EventSource("/api/events");
    eventSource = es;
    es.addEventListener("state", (ev) => {
      $("ssePill").textContent = "SSE live";
      $("ssePill").className = "chip mono live";
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      try {
        const payload = JSON.parse(ev.data);
        if (payload.info) applyInfo(payload.info);
        if (payload.diagnostics) applyDiagnostics(payload.diagnostics);
      } catch (_err) {
        // Ignore malformed SSE event
      }
    });
    es.onerror = () => {
      $("ssePill").textContent = "Polling";
      $("ssePill").className = "chip mono";
      startFallbackPolling();
    };
  }

  function startFallbackPolling() {
    if (pollTimer) return;
    pollTimer = setInterval(() => {
      refreshInfo();
      if (activeTab === "diag") refreshDiagnostics();
    }, 1800);
  }

  async function refreshMedia() {
    const [snaps, recs] = await Promise.all([api("/api/snapshots"), api("/api/recordings")]);
    const sg = $("snapGrid");
    sg.replaceChildren();
    (snaps.snapshots || []).forEach((s) => {
      const el = document.createElement("div");
      el.className = "thumb";
      const img = document.createElement("img");
      img.src = s.url;
      img.alt = s.name;
      img.addEventListener("click", () => window.open(s.url, "_blank", "noopener,noreferrer"));

      const foot = document.createElement("div");
      foot.className = "thumb-foot";
      const sz = document.createElement("span");
      sz.className = "mono";
      sz.textContent = formatBytes(s.bytes);

      const actions = document.createElement("div");
      actions.className = "inline-actions";
      const dl = document.createElement("a");
      dl.href = `${s.url}?download=1`;
      dl.className = "btn-link btn-sm";
      dl.textContent = "Save";
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-danger btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        await fetch(`/api/snapshots/${encodeURIComponent(s.name)}`, { method: "DELETE" });
        toast(`Deleted ${s.name}`);
        refreshMedia();
      });
      actions.append(dl, delBtn);
      foot.append(sz, actions);
      el.append(img, foot);
      sg.appendChild(el);
    });
    if (!sg.children.length) {
      const empty = document.createElement("div");
      empty.className = "subtext";
      empty.textContent = "No saved snapshots yet. Capture a snapshot from the monitor deck.";
      sg.appendChild(empty);
    }

    const rl = $("recList");
    rl.replaceChildren();
    (recs.recordings || []).forEach((r) => {
      const el = document.createElement("div");
      el.className = "list-row";
      const left = document.createElement("div");
      left.className = "truncate";
      const link = document.createElement("a");
      link.href = r.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.className = "mono";
      link.textContent = r.name;
      const meta = document.createElement("div");
      meta.className = "mono subtext";
      meta.textContent = `${r.modified} (${formatBytes(r.bytes)})`;
      left.append(link, meta);

      const right = document.createElement("div");
      right.className = "inline-actions";
      const dlLink = document.createElement("a");
      dlLink.href = `${r.url}?download=1`;
      dlLink.className = "btn-link btn-sm";
      dlLink.textContent = "Save";
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-danger btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        const resp = await fetch(`/api/recordings/${encodeURIComponent(r.name)}`, { method: "DELETE" });
        if (!resp.ok) {
          const err = await resp.json().catch(() => ({}));
          toast(err.error || "Cannot delete recording");
        } else {
          toast(`Deleted ${r.name}`);
        }
        refreshMedia();
      });
      right.append(dlLink, delBtn);
      el.append(left, right);
      rl.appendChild(el);
    });
    if (!rl.children.length) {
      const empty = document.createElement("div");
      empty.className = "subtext";
      empty.textContent = "No recordings saved yet. Press Record on the monitor deck to capture a clip.";
      rl.appendChild(empty);
    }
  }

  // Auth form
  $("authForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const token = $("authTokenInput").value;
    const r = await api("/api/auth/session", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
    if (r.ok) {
      $("authTokenInput").value = "";
      showAuthBanner(false);
      $("streamImg").src = `/stream.mjpg?t=${Date.now()}`;
      toast("Console unlocked");
      refreshInfo();
      refreshDiagnostics();
      startSseStream();
    } else {
      toast(r.error || "Invalid API token");
    }
  });

  // Shortcuts popover
  function toggleShortcuts(forceState) {
    const pop = $("shortcutsPopover");
    const open = forceState !== undefined ? forceState : pop.classList.contains("hidden");
    pop.classList.toggle("hidden", !open);
    $("btnShortcuts").setAttribute("aria-expanded", open ? "true" : "false");
  }
  $("btnShortcuts").addEventListener("click", () => toggleShortcuts());
  $("btnCloseShortcuts").addEventListener("click", () => toggleShortcuts(false));

  // Copy helpers
  async function copyFromId(id, label) {
    const txt = $(id).textContent;
    if (txt && txt !== "—") {
      await navigator.clipboard.writeText(txt);
      toast(`Copied ${label}`);
    }
  }
  $("btnCopyDashed").addEventListener("click", () => copyFromId("uidDashed", "Device ID"));
  $("btnCopyMjpg").addEventListener("click", () => copyFromId("urlMjpg", "MJPEG URL"));
  $("btnCopySnap").addEventListener("click", () => copyFromId("urlSnap", "Snapshot URL"));
  $("btnCopyAudio").addEventListener("click", () => copyFromId("urlAudio", "Audio WAV URL"));
  $("btnCopyMetrics").addEventListener("click", () => copyFromId("urlMetrics", "Prometheus metrics URL"));
  $("btnCopySnippet").addEventListener("click", () => copyFromId("nvrSnippet", "NVR YAML"));

  // Reconnect & Monitor Deck
  async function triggerReconnect() {
    await api("/api/reconnect", { method: "POST", body: "{}" });
    $("streamImg").src = `/stream.mjpg?t=${Date.now()}`;
    toast("Reconnecting camera session");
  }
  $("btnTopReconnect").addEventListener("click", triggerReconnect);
  $("btnOverlayReconnect").addEventListener("click", triggerReconnect);
  $("btnOverlayDiag").addEventListener("click", () => switchTab("diag"));

  async function captureSnapshot() {
    const r = await api("/api/snapshots", { method: "POST", body: "{}" });
    toast(r.ok ? `Saved ${r.snapshot.name}` : `Error: ${r.error}`);
    if (activeTab === "media") refreshMedia();
  }
  $("btnSnapSave").addEventListener("click", captureSnapshot);
  $("btnSnapDl").addEventListener("click", () => {
    const a = document.createElement("a");
    a.href = `/snapshot.jpg?download=1&t=${Date.now()}`;
    a.click();
  });

  async function toggleRecord() {
    if (!isRecording) {
      const r = await api("/api/record/start", { method: "POST", body: "{}" });
      toast(r.ok ? `Recording started (${r.format})` : `Error: ${r.error}`);
    } else {
      const r = await api("/api/record/stop", { method: "POST", body: "{}" });
      toast(r.ok && r.saved ? `Saved ${r.saved.name}` : "Recording stopped");
      if (activeTab === "media") refreshMedia();
    }
    refreshInfo();
  }
  $("btnRec").addEventListener("click", toggleRecord);
  $("btnRefreshMedia").addEventListener("click", refreshMedia);
  $("btnFull").addEventListener("click", () => {
    const img = $("streamImg");
    if (img.requestFullscreen) img.requestFullscreen();
  });

  // Audio player
  $("btnAudioToggle").addEventListener("click", () => {
    const player = $("audioPlayer");
    if (!audioPlaying) {
      player.src = `/audio.wav?t=${Date.now()}`;
      player.play().catch(() => {});
      audioPlaying = true;
      $("btnAudioToggle").textContent = "Mute";
      toast("Audio stream started");
    } else {
      player.pause();
      player.removeAttribute("src");
      player.load();
      audioPlaying = false;
      $("btnAudioToggle").textContent = "Listen";
    }
  });
  $("audioCodecSelect").addEventListener("change", async (e) => {
    const r = await api("/api/audio/codec", { method: "POST", body: JSON.stringify({ codec: e.target.value }) });
    toast(r.ok ? `Audio codec: ${e.target.value}` : `Error: ${r.error}`);
  });

  // Video & Image controls
  $("resSelect").addEventListener("change", async (e) => {
    const r = await api("/api/video", { method: "POST", body: JSON.stringify({ resolution: e.target.value }) });
    toast(r.ok ? `Resolution: ${e.target.value.toUpperCase()}` : `Error: ${r.error}`);
  });
  $("rotSelect").addEventListener("change", async (e) => {
    const r = await api("/api/video", { method: "POST", body: JSON.stringify({ rotate: e.target.value }) });
    toast(r.ok ? `Orientation: ${e.target.value}` : `Error: ${r.error}`);
  });
  [
    ["slBright", "vBright", "brightness"],
    ["slContrast", "vContrast", "contrast"],
    ["slSat", "vSat", "saturation"],
    ["slSharp", "vSharp", "sharpness"],
  ].forEach(([slId, valId, field]) => {
    $(slId).addEventListener("input", (e) => { $(valId).textContent = e.target.value; });
    $(slId).addEventListener("change", async (e) => {
      const r = await api("/api/video", { method: "POST", body: JSON.stringify({ [field]: Number(e.target.value) }) });
      toast(r.ok ? `${field}: ${e.target.value}` : `Error: ${r.error}`);
    });
  });
  $("slMotion").addEventListener("input", (e) => { $("vMotion").textContent = `${e.target.value}%`; });
  $("slMotion").addEventListener("change", async (e) => {
    const r = await api("/api/motion", { method: "POST", body: JSON.stringify({ threshold: Number(e.target.value) }) });
    toast(r.ok ? `Motion alert: ${e.target.value}%` : `Error: ${r.error}`);
  });

  // PTZ D-pad + Presets + Keyboard shortcuts
  document.querySelectorAll(".dpad button[data-dir]").forEach((btn) => {
    const dir = btn.dataset.dir;
    if (dir === "stop") {
      btn.addEventListener("click", () => api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: "stop", mode: "stop" }) }));
      return;
    }
    let active = false;
    const start = (ev) => {
      ev.preventDefault();
      if (active) return;
      active = true;
      api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: dir, mode: "start" }) });
    };
    const stop = () => {
      if (!active) return;
      active = false;
      api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: "stop", mode: "stop" }) });
    };
    btn.addEventListener("pointerdown", start);
    btn.addEventListener("pointerup", stop);
    btn.addEventListener("pointerleave", stop);
    btn.addEventListener("pointercancel", stop);
  });

  $("btnPresetMode").addEventListener("click", () => {
    presetSaveMode = !presetSaveMode;
    $("btnPresetMode").textContent = presetSaveMode ? "Mode: Save slot" : "Mode: Go to";
    $("btnPresetMode").setAttribute("aria-pressed", presetSaveMode ? "true" : "false");
    $("btnPresetMode").classList.toggle("btn-accent", presetSaveMode);
  });

  document.querySelectorAll(".preset-slots button[data-preset]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const slot = Number(btn.dataset.preset);
      const action = presetSaveMode ? "save" : "goto";
      const r = await api("/api/ptz/preset", { method: "POST", body: JSON.stringify({ action, slot }) });
      if (r.ok) {
        toast(action === "save" ? `Saved PTZ preset P${slot}` : `Moving to PTZ preset P${slot}`);
        if (presetSaveMode) {
          presetSaveMode = false;
          $("btnPresetMode").textContent = "Mode: Go to";
          $("btnPresetMode").setAttribute("aria-pressed", "false");
          $("btnPresetMode").classList.remove("btn-accent");
        }
      } else {
        toast(`Error: ${r.error}`);
      }
    });
  });

  const keyMap = {
    ArrowUp: "up", w: "up", W: "up",
    ArrowDown: "down", s: "down", S: "down",
    ArrowLeft: "left", a: "left", A: "left",
    ArrowRight: "right", d: "right", D: "right",
  };
  let heldKey = null;
  window.addEventListener("keydown", (e) => {
    if (["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName)) return;
    if (e.key === "Escape") {
      toggleShortcuts(false);
      return;
    }
    if (e.key === "?") {
      e.preventDefault();
      toggleShortcuts();
      return;
    }
    if (e.code === "Space") {
      e.preventDefault();
      api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: "stop", mode: "stop" }) });
      return;
    }
    if (e.key === "c" || e.key === "C") { captureSnapshot(); return; }
    if (e.key === "r" || e.key === "R") { toggleRecord(); return; }
    if (e.key === "f" || e.key === "F") { $("btnFull").click(); return; }
    const tabIdx = { "1": "control", "2": "media", "3": "wifi", "4": "integrate", "5": "diag" }[e.key];
    if (tabIdx) { switchTab(tabIdx); return; }

    const dir = keyMap[e.key];
    if (dir && heldKey !== e.key) {
      e.preventDefault();
      heldKey = e.key;
      api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: dir, mode: "start" }) });
    }
  });
  window.addEventListener("keyup", (e) => {
    if (e.key === heldKey) {
      heldKey = null;
      api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: "stop", mode: "stop" }) });
    }
  });

  $("btnPatrolH").addEventListener("click", async () => {
    const r = await api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: "left_right", mode: "start" }) });
    toast(r.ok ? "Horizontal patrol started (Space to stop)" : `Error: ${r.error}`);
  });
  $("btnPatrolV").addEventListener("click", async () => {
    const r = await api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: "up_down", mode: "start" }) });
    toast(r.ok ? "Vertical patrol started (Space to stop)" : `Error: ${r.error}`);
  });
  $("btnCenter").addEventListener("click", async () => {
    const r = await api("/api/ptz", { method: "POST", body: JSON.stringify({ direction: "center", mode: "start" }) });
    toast(r.ok ? "Centering camera" : `Error: ${r.error}`);
  });
  $("btnLight").addEventListener("click", async () => {
    const r = await api("/api/light", { method: "POST", body: "{}" });
    toast(r.ok ? "Toggled white light" : `Error: ${r.error}`);
  });
  $("btnIr").addEventListener("click", async () => {
    const r = await api("/api/ir", { method: "POST", body: "{}" });
    toast(r.ok ? "Toggled IR cut" : `Error: ${r.error}`);
  });
  $("btnClock").addEventListener("click", async () => {
    const r = await api("/api/sync-clock", { method: "POST", body: "{}" });
    if (!r.ok) return toast(`Error: ${r.error}`);
    toast(r.supported === false ? "Clock sync not supported on JSON cameras" : "Camera clock synced");
  });

  // Two-step inline reboot safeguard (replaces browser alert/confirm)
  $("btnReboot").addEventListener("click", async () => {
    if (!rebootArmed) {
      rebootArmed = true;
      $("btnReboot").textContent = "Confirm reboot";
      clearTimeout(rebootConfirmTimer);
      rebootConfirmTimer = setTimeout(() => {
        rebootArmed = false;
        $("btnReboot").textContent = "Reboot camera";
      }, 4500);
      return;
    }
    rebootArmed = false;
    clearTimeout(rebootConfirmTimer);
    $("btnReboot").textContent = "Reboot camera";
    const r = await api("/api/reboot", { method: "POST", body: "{}" });
    toast(r.ok ? "Reboot command sent" : `Error: ${r.error}`);
  });

  // Wi-Fi scan & provisioning
  $("btnWifiScan").addEventListener("click", async () => {
    $("btnWifiScan").textContent = "Scanning...";
    try {
      const r = await api("/api/wifi/scan");
      const list = $("wifiList");
      list.replaceChildren();
      if (!r.ok) {
        toast(`Wi-Fi scan failed: ${r.error}`);
        return;
      }
      (r.networks || []).forEach((n) => {
        const item = document.createElement("div");
        item.className = "list-row clickable";
        const ssidSpan = document.createElement("span");
        ssidSpan.textContent = n.ssid || "(hidden)";
        const metaSpan = document.createElement("span");
        metaSpan.className = "mono subtext";
        metaSpan.textContent = `${n.channel ? `Ch ${n.channel} ` : ""}${n.rssi} dBm`;
        item.append(ssidSpan, metaSpan);
        item.addEventListener("click", () => {
          $("wifiSsid").value = n.ssid;
          $("wifiChan").value = String(n.channel || 0);
          toast(`Selected ${n.ssid}`);
        });
        list.appendChild(item);
      });
      toast(`Found ${(r.networks || []).length} nearby 2.4 GHz networks`);
    } finally {
      $("btnWifiScan").textContent = "Scan 2.4 GHz networks";
    }
  });

  $("btnWifiPair").addEventListener("click", async () => {
    const ssid = $("wifiSsid").value.trim();
    const password = $("wifiPass").value;
    const channel = parseInt($("wifiChan").value || "0", 10);
    if (!ssid) return toast("Enter or select a 2.4 GHz SSID first");
    const r = await api("/api/wifi/pair", {
      method: "POST",
      body: JSON.stringify({ ssid, password, channel }),
    });
    if (r.ok) {
      $("wifiPass").value = "";
      toast(`Sent Wi-Fi credentials for "${ssid}"`);
    } else {
      toast(`Error: ${r.error}`);
    }
  });

  // Diagnostics actions
  $("btnDiagRefresh").addEventListener("click", () => {
    refreshDiagnostics();
    toast("Diagnostics refreshed");
  });
  $("btnDiagCopy").addEventListener("click", async () => {
    if (!lastRuntimeDiag) return;
    await navigator.clipboard.writeText(JSON.stringify(lastRuntimeDiag, null, 2));
    toast("Copied diagnostics JSON");
  });

  $("diagLogFile").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    uploadedLogName = f.name;
    $("diagLogText").value = await f.text();
    toast(`Loaded ${f.name} (${formatBytes(f.size)})`);
  });

  $("btnAnalyzeLogs").addEventListener("click", async () => {
    const logText = $("diagLogText").value;
    const redactUids = $("diagRedactUids").checked;
    const r = await api("/api/diagnostics/analyze", {
      method: "POST",
      body: JSON.stringify({
        log_text: logText,
        redact_uids: redactUids,
        source: uploadedLogName || "<pasted>",
      }),
    });
    if (!r.ok) {
      toast(`Analysis error: ${r.error}`);
      return;
    }
    lastOfflineDiag = r;
    const rep = r.report;
    $("diagOfflineOut").classList.remove("hidden");
    $("btnCopyOfflineJson").classList.remove("hidden");
    $("btnDlOfflineTxt").classList.remove("hidden");
    setHealthPill($("diagOfflinePill"), rep.health_status);
    $("diagOfflineReason").textContent = rep.status_reason || "";
    const s = rep.summary || {};
    const lv = s.level_counts || {};
    $("diagOfflineCounts").textContent = `Lines: ${s.total_lines || 0} (parsed ${s.parsed_lines || 0}, unparsed ${s.unparsed_lines || 0}) | ERR ${lv.ERROR || 0} | WARN ${lv.WARNING || 0} | INFO ${lv.INFO || 0}`;

    // Observed per-minute error timeline bars
    const tl = $("diagOfflineTimeline");
    tl.replaceChildren();
    const buckets = rep.timeline || [];
    if (!buckets.length) {
      tl.classList.add("hidden");
    } else {
      tl.classList.remove("hidden");
      const maxTotal = Math.max(1, ...buckets.map((b) => b.total || 0));
      buckets.forEach((b) => {
        const bar = document.createElement("div");
        const ratio = (b.total || 0) / maxTotal;
        const hClass = ratio > 0.8 ? "h-100" : ratio > 0.6 ? "h-80" : ratio > 0.4 ? "h-60" : ratio > 0.2 ? "h-40" : "h-20";
        bar.className = `timeline-bar ${hClass}` + (b.error > 0 ? " err" : b.warning > 0 ? " warn" : "");
        bar.title = `${b.minute}: total=${b.total}, err=${b.error}, warn=${b.warning}`;
        tl.appendChild(bar);
      });
    }

    renderDiagCards($("diagOfflineFindings"), rep.findings || [], "No diagnostic findings in supplied log.");
    renderRecList($("diagOfflineRecs"), rep.recommendations || [], "No troubleshooting actions required.");
    toast(`Analyzed ${s.total_lines || 0} lines (${rep.health_status})`);
  });

  $("btnCopyOfflineJson").addEventListener("click", async () => {
    if (!lastOfflineDiag) return;
    await navigator.clipboard.writeText(JSON.stringify(lastOfflineDiag.report, null, 2));
    toast("Copied offline diagnostic JSON");
  });

  $("btnDlOfflineTxt").addEventListener("click", () => {
    if (!lastOfflineDiag) return;
    const blob = new Blob([lastOfflineDiag.text_report + "\n"], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "pppp-cam-bridge-diagnostics.txt";
    a.click();
    URL.revokeObjectURL(url);
  });

  // Boot
  renderNvrSnippet();
  drawSparkline();
  refreshInfo();
  refreshDiagnostics();
  startSseStream();
})();
