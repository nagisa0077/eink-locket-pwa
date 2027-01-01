(() => {
  "use strict";

  const PANEL_W = 400;
  const PANEL_H = 300;
  const POLAROID_BAR_H = 42;
  const EMOJIS = ["❤️", "🔥", "😂", "😮", "👏"];

  const PALETTE = [
    { idx: 0, r: 26, g: 26, b: 26 },
    { idx: 1, r: 248, g: 248, b: 244 },
    { idx: 2, r: 206, g: 48, b: 38 },
    { idx: 3, r: 232, g: 188, b: 24 },
  ];

  const PERSONAS = {
    judy: {
      slug: "judy",
      displayName: "Judy",
      email: "judy@einklocket.pair",
      partnerEmail: "james@einklocket.pair",
      partnerName: "James",
    },
    james: {
      slug: "james",
      displayName: "James",
      email: "james@einklocket.pair",
      partnerEmail: "judy@einklocket.pair",
      partnerName: "Judy",
    },
  };

  const STORAGE_KEYS = {
    config: "eink_pwa_unlocked_cfg_v1",
    session: "eink_pwa_session_v1",
    persona: "eink_pwa_persona_v1",
    latestPost: "eink_pwa_latest_post_v1",
  };

  const state = {
    cfg: null,
    session: null,
    persona: null,
    partnerId: null,
    latestPost: null,
    latestImg: null,
    latestShowEInk: false,
    srcImg: null,
    offsetX: 0,
    offsetY: 0,
    zoom: 1,
    previewMode: 0, // 0=orig, 1=dither, 2=polaroid
    ws: null,
    hbTimer: null,
    toastTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function showScreen(name) {
    $("view-lock").classList.toggle("hidden", name !== "lock");
    $("view-persona").classList.toggle("hidden", name !== "persona");
    $("view-main").classList.toggle("hidden", name !== "main");
  }

  function switchTab(tab) {
    document.querySelectorAll(".tab-panel").forEach((el) => el.classList.add("hidden"));
    $(`tab-${tab}`).classList.remove("hidden");
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("nav-active", btn.dataset.tab === tab);
    });
    if (tab === "latest") {
      refreshLatestPartnerPost();
    }
  }

  // ---------- Timezone helpers ----------
  function currentUtcOffsetMinutes() {
    return -new Date().getTimezoneOffset();
  }

  function formatUtcOffsetLabel(offsetMinutes) {
    const sign = offsetMinutes >= 0 ? "+" : "-";
    const abs = Math.abs(offsetMinutes);
    const h = Math.floor(abs / 60);
    const m = abs % 60;
    return m === 0 ? `UTC${sign}${h}` : `UTC${sign}${h}:${String(m).padStart(2, "0")}`;
  }

  function formatSenderLocalTime(iso, senderOffsetMinutes) {
    if (!iso) return "";
    const ms = Date.parse(iso);
    if (Number.isNaN(ms)) return iso;
    const offset =
      typeof senderOffsetMinutes === "number"
        ? senderOffsetMinutes
        : currentUtcOffsetMinutes();
    const shifted = new Date(ms + offset * 60000);
    const y = shifted.getUTCFullYear();
    const mo = String(shifted.getUTCMonth() + 1).padStart(2, "0");
    const d = String(shifted.getUTCDate()).padStart(2, "0");
    const h = String(shifted.getUTCHours()).padStart(2, "0");
    const mi = String(shifted.getUTCMinutes()).padStart(2, "0");
    return `${y}/${mo}/${d} ${h}:${mi} (${formatUtcOffsetLabel(offset)})`;
  }

  // ---------- WebCrypto AES-256-GCM Unlock ----------
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function decryptConfig(passcode) {
    const enc = window.EINK_LOCKET_ENC_CONFIG;
    if (!enc) throw new Error("找不到加密設定檔");
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(passcode.trim()),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    const key = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: b64ToBytes(enc.salt),
        iterations: enc.iterations || 150000,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(enc.iv) },
      key,
      b64ToBytes(enc.data)
    );
    return JSON.parse(new TextDecoder().decode(plain));
  }

  // ---------- Supabase REST ----------
  function headers(bearer) {
    return {
      apikey: state.cfg.supabaseAnonKey,
      Authorization: `Bearer ${bearer || state.cfg.supabaseAnonKey}`,
      "Content-Type": "application/json",
    };
  }

  async function ensureAccount(email, password, displayName) {
    const base = state.cfg.supabaseUrl.replace(/\/$/, "");
    let res = await fetch(`${base}/auth/v1/token?grant_type=password`, {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({ email, password }),
    });
    if (!res.ok) {
      await fetch(`${base}/auth/v1/signup`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ email, password, data: { display_name: displayName } }),
      });
      res = await fetch(`${base}/auth/v1/token?grant_type=password`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ email, password }),
      });
    }
    const data = await res.json();
    if (!res.ok || !data.access_token) {
      throw new Error(data.msg || data.error_description || "連線登入失敗");
    }
    return {
      accessToken: data.access_token,
      refreshToken: data.refresh_token || "",
      userId: data.user.id,
      email,
      displayName,
    };
  }

  async function refreshTokenIfNeeded() {
    if (!state.session || !state.session.refreshToken) return;
    const base = state.cfg.supabaseUrl.replace(/\/$/, "");
    const res = await fetch(`${base}/auth/v1/token?grant_type=refresh_token`, {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({ refresh_token: state.session.refreshToken }),
    });
    if (res.ok) {
      const data = await res.json();
      state.session.accessToken = data.access_token || state.session.accessToken;
      state.session.refreshToken = data.refresh_token || state.session.refreshToken;
      localStorage.setItem(STORAGE_KEYS.session, JSON.stringify(state.session));
    }
  }

  async function fetchPartnerId(persona, token) {
    const base = state.cfg.supabaseUrl.replace(/\/$/, "");
    const res = await fetch(
      `${base}/rest/v1/profiles?email=eq.${encodeURIComponent(persona.partnerEmail)}&select=id,display_name`,
      { headers: headers(token) }
    );
    if (!res.ok) return null;
    const rows = await res.json();
    return rows[0]?.id || null;
  }

  async function selectPersona(slug) {
    const persona = PERSONAS[slug];
    if (!persona) return;
    $("persona-error").classList.add("hidden");
    $("persona-status").textContent = `正在連線為 ${persona.displayName} 並配對 ${persona.partnerName}…`;
    $("persona-status").classList.remove("hidden");

    try {
      const partnerSess = await ensureAccount(
        persona.partnerEmail,
        state.cfg.internalPairSecret,
        persona.partnerName
      ).catch(() => null);
      const mySess = await ensureAccount(
        persona.email,
        state.cfg.internalPairSecret,
        persona.displayName
      );
      const partnerId = partnerSess?.userId || (await fetchPartnerId(persona, mySess.accessToken));

      state.persona = persona;
      state.session = mySess;
      state.partnerId = partnerId;
      localStorage.setItem(STORAGE_KEYS.persona, slug);
      localStorage.setItem(STORAGE_KEYS.session, JSON.stringify(mySess));

      enterMain();
    } catch (err) {
      $("persona-status").classList.add("hidden");
      $("persona-error").textContent = err.message || "連線失敗，請稍後再試";
      $("persona-error").classList.remove("hidden");
    }
  }

  function enterMain() {
    showScreen("main");
    const tz = formatUtcOffsetLabel(currentUtcOffsetMinutes());
    $("send-target-label").textContent = `${state.persona.displayName} → ${state.persona.partnerName} · ${tz}`;
    $("btn-send").textContent = `傳送到 ${state.persona.partnerName} 的桌面 & 墨水相框`;
    $("settings-identity-text").textContent = `你是 ${state.persona.displayName} · 配對對象：${state.persona.partnerName}`;

    // Show iOS Add-to-Home-Screen guide only in non-standalone Safari
    const isStandalone = window.navigator.standalone === true || window.matchMedia("(display-mode: standalone)").matches;
    $("ios-install-guide").classList.toggle("hidden", isStandalone);

    updateCropPreview();
    refreshLatestPartnerPost();
    connectRealtime();
  }

  // ---------- Realtime WebSocket ----------
  function disconnectRealtime() {
    clearInterval(state.hbTimer);
    state.hbTimer = null;
    if (state.ws) {
      try { state.ws.close(); } catch (_) {}
      state.ws = null;
    }
  }

  function connectRealtime() {
    disconnectRealtime();
    if (!state.cfg || !state.session) return;
    const wsUrl = state.cfg.supabaseUrl
      .replace(/^https:\/\//, "wss://")
      .replace(/\/$/, "") + `/realtime/v1/websocket?apikey=${state.cfg.supabaseAnonKey}&vsn=1.0.0`;
    try {
      const ws = new WebSocket(wsUrl);
      state.ws = ws;
      ws.onopen = () => {
        ws.send(JSON.stringify({
          topic: "realtime:public:photo_posts",
          event: "phx_join",
          payload: {
            config: {
              postgres_changes: [
                { event: "*", schema: "public", table: "photo_posts" },
                { event: "*", schema: "public", table: "photo_reactions" },
              ],
            },
            access_token: state.session.accessToken,
          },
          ref: "1",
        }));
        state.hbTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ topic: "phoenix", event: "heartbeat", payload: {}, ref: "hb" }));
          }
        }, 25000);
      };
      ws.onmessage = (ev) => {
        if (String(ev.data).includes("postgres_changes")) {
          refreshLatestPartnerPost();
        }
      };
    } catch (_) {}
  }

  // ---------- 4:3 Cropping & 4-Color BWRY Dithering ----------
  function findNearestBwry(r, g, b) {
    let best = PALETTE[0];
    let bestDist = Infinity;
    for (const c of PALETTE) {
      const dr = r - c.r;
      const dg = g - c.g;
      const db = b - c.b;
      const rMean = (r + c.r) * 0.5;
      const dist = (2 + rMean / 256) * dr * dr + 4 * dg * dg + (2 + (255 - rMean) / 256) * db * db;
      if (dist < bestDist) {
        bestDist = dist;
        best = c;
      }
    }
    return best;
  }

  function ditherCanvasBwry(ctx, width, height) {
    const imgData = ctx.getImageData(0, 0, width, height);
    const d = imgData.data;
    const total = width * height;
    const rBuf = new Float32Array(total);
    const gBuf = new Float32Array(total);
    const bBuf = new Float32Array(total);
    for (let i = 0; i < total; i++) {
      const p = i * 4;
      rBuf[i] = Math.min(255, Math.max(0, (d[p] - 128) * 1.1 + 128));
      gBuf[i] = Math.min(255, Math.max(0, (d[p + 1] - 128) * 1.1 + 128));
      bBuf[i] = Math.min(255, Math.max(0, (d[p + 2] - 128) * 1.1 + 128));
    }
    for (let y = 0; y < height; y++) {
      const row = y * width;
      for (let x = 0; x < width; x++) {
        const idx = row + x;
        const oldR = Math.min(255, Math.max(0, rBuf[idx]));
        const oldG = Math.min(255, Math.max(0, gBuf[idx]));
        const oldB = Math.min(255, Math.max(0, bBuf[idx]));
        const near = findNearestBwry(oldR, oldG, oldB);
        const p = idx * 4;
        d[p] = near.r;
        d[p + 1] = near.g;
        d[p + 2] = near.b;
        d[p + 3] = 255;

        const errR = (oldR - near.r) * 0.85;
        const errG = (oldG - near.g) * 0.85;
        const errB = (oldB - near.b) * 0.85;
        if (x + 1 < width) {
          rBuf[idx + 1] += errR * (7 / 16);
          gBuf[idx + 1] += errG * (7 / 16);
          bBuf[idx + 1] += errB * (7 / 16);
        }
        if (y + 1 < height) {
          if (x > 0) {
            rBuf[idx + width - 1] += errR * (3 / 16);
            gBuf[idx + width - 1] += errG * (3 / 16);
            bBuf[idx + width - 1] += errB * (3 / 16);
          }
          rBuf[idx + width] += errR * (5 / 16);
          gBuf[idx + width] += errG * (5 / 16);
          bBuf[idx + width] += errB * (5 / 16);
          if (x + 1 < width) {
            rBuf[idx + width + 1] += errR * (1 / 16);
            gBuf[idx + width + 1] += errG * (1 / 16);
            bBuf[idx + width + 1] += errB * (1 / 16);
          }
        }
      }
    }
    ctx.putImageData(imgData, 0, 0);
  }

  function drawCroppedToCanvas(canvas, img, offsetX, offsetY, zoom) {
    const ctx = canvas.getContext("2d");
    const srcW = img.naturalWidth || img.width;
    const srcH = img.naturalHeight || img.height;
    const targetAspect = PANEL_W / PANEL_H;
    const srcAspect = srcW / srcH;

    let baseW, baseH;
    if (srcAspect > targetAspect) {
      baseH = srcH;
      baseW = srcH * targetAspect;
    } else {
      baseW = srcW;
      baseH = srcW / targetAspect;
    }
    const safeZoom = Math.min(4, Math.max(1, zoom));
    const cropW = baseW / safeZoom;
    const cropH = baseH / safeZoom;
    const maxShiftX = (srcW - cropW) / 2;
    const maxShiftY = (srcH - cropH) / 2;
    const cx = srcW / 2 + Math.min(1, Math.max(-1, offsetX)) * maxShiftX;
    const cy = srcH / 2 + Math.min(1, Math.max(-1, offsetY)) * maxShiftY;
    const sx = Math.min(srcW - cropW, Math.max(0, cx - cropW / 2));
    const sy = Math.min(srcH - cropH, Math.max(0, cy - cropH / 2));

    ctx.clearRect(0, 0, PANEL_W, PANEL_H);
    ctx.drawImage(img, sx, sy, cropW, cropH, 0, 0, PANEL_W, PANEL_H);
  }

  function updateCropPreview() {
    const canvas = $("preview-canvas");
    const ctx = canvas.getContext("2d");
    const caption = $("caption-input").value.trim();

    if (!state.srcImg) {
      ctx.clearRect(0, 0, PANEL_W, PANEL_H);
      $("empty-photo-hint").classList.remove("hidden");
      $("zoom-row").classList.add("hidden");
      $("crop-hint-badge").classList.add("hidden");
      $("send-caption-capsule").classList.add("hidden");
      $("btn-send").disabled = true;
      return;
    }

    $("empty-photo-hint").classList.add("hidden");
    $("zoom-row").classList.remove("hidden");
    $("crop-hint-badge").classList.remove("hidden");
    $("crop-hint-badge").textContent = state.zoom > 1.05 ? `拖曳微調 · ${state.zoom.toFixed(1)}×` : "拖曳裁切";
    $("btn-send").disabled = false;

    drawCroppedToCanvas(canvas, state.srcImg, state.offsetX, state.offsetY, state.zoom);

    if (state.previewMode === 1 || state.previewMode === 2) {
      ditherCanvasBwry(ctx, PANEL_W, PANEL_H);
    }

    if (state.previewMode === 2 && caption.length > 0) {
      const photoH = PANEL_H - POLAROID_BAR_H;
      const tmp = document.createElement("canvas");
      tmp.width = PANEL_W;
      tmp.height = PANEL_H;
      tmp.getContext("2d").drawImage(canvas, 0, 0);

      ctx.drawImage(tmp, 0, 0, PANEL_W, PANEL_H, 0, 0, PANEL_W, photoH);
      ctx.fillStyle = "#f8f8f4";
      ctx.fillRect(0, photoH, PANEL_W, POLAROID_BAR_H);
      ctx.fillStyle = "#1a1a1a";
      ctx.fillRect(0, photoH, PANEL_W, 2);
      ctx.font = "bold 16px -apple-system, BlinkMacSystemFont, sans-serif";
      ctx.fillText(caption, 12, photoH + 27, PANEL_W - 24);
    }

    // Bottom-left caption capsule: ONLY show caption text when non-empty (no sender name)
    const capsule = $("send-caption-capsule");
    if (state.previewMode !== 2 && caption.length > 0) {
      capsule.textContent = caption;
      capsule.classList.remove("hidden");
    } else {
      capsule.classList.add("hidden");
    }
  }

  // ---------- Upload Photo ----------
  async function uploadAndSend() {
    if (!state.srcImg || !state.session) return;
    const btn = $("btn-send");
    const fb = $("send-feedback");
    btn.disabled = true;
    fb.classList.add("hidden");
    btn.textContent = "上傳中…";

    try {
      const cleanCanvas = document.createElement("canvas");
      cleanCanvas.width = PANEL_W;
      cleanCanvas.height = PANEL_H;
      drawCroppedToCanvas(cleanCanvas, state.srcImg, state.offsetX, state.offsetY, state.zoom);

      const blob = await new Promise((resolve, reject) => {
        cleanCanvas.toBlob((b) => (b ? resolve(b) : reject(new Error("圖片編碼失敗"))), "image/jpeg", 0.88);
      });

      const base = state.cfg.supabaseUrl.replace(/\/$/, "");
      const uid = state.session.userId;
      const objectPath = `${uid}/latest.jpg`;

      let upRes = await fetch(`${base}/storage/v1/object/locket-photos/${objectPath}`, {
        method: "POST",
        headers: {
          apikey: state.cfg.supabaseAnonKey,
          Authorization: `Bearer ${state.session.accessToken}`,
          "Content-Type": "image/jpeg",
          "x-upsert": "true",
        },
        body: blob,
      });
      if (upRes.status === 401) {
        await refreshTokenIfNeeded();
        upRes = await fetch(`${base}/storage/v1/object/locket-photos/${objectPath}`, {
          method: "POST",
          headers: {
            apikey: state.cfg.supabaseAnonKey,
            Authorization: `Bearer ${state.session.accessToken}`,
            "Content-Type": "image/jpeg",
            "x-upsert": "true",
          },
          body: blob,
        });
      }
      if (!upRes.ok) throw new Error(`圖片上傳失敗 (HTTP ${upRes.status})`);

      const imageUrl = `${base}/storage/v1/object/public/locket-photos/${objectPath}?t=${Date.now()}`;
      const caption = $("caption-input").value.trim().slice(0, 30);
      const postId = crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;

      const postRes = await fetch(`${base}/rest/v1/photo_posts`, {
        method: "POST",
        headers: { ...headers(state.session.accessToken), Prefer: "return=minimal" },
        body: JSON.stringify({
          id: postId,
          sender_id: uid,
          image_url: imageUrl,
          caption,
          sender_utc_offset_minutes: currentUtcOffsetMinutes(),
        }),
      });
      if (!postRes.ok) throw new Error(`建立貼文失敗 (HTTP ${postRes.status})`);

      const partnerId = state.partnerId || (await fetchPartnerId(state.persona, state.session.accessToken));
      if (partnerId) {
        state.partnerId = partnerId;
        await fetch(`${base}/rest/v1/photo_recipients`, {
          method: "POST",
          headers: { ...headers(state.session.accessToken), Prefer: "return=minimal" },
          body: JSON.stringify([{ post_id: postId, recipient_id: partnerId }]),
        });
      }

      $("caption-input").value = "";
      $("caption-count").textContent = "0";
      updateCropPreview();
      showToast(`已傳送給 ${state.persona.partnerName}！（僅保留最新這張）`);
    } catch (err) {
      fb.textContent = `傳送失敗：${err.message}`;
      fb.classList.remove("hidden");
    } finally {
      btn.disabled = !state.srcImg;
      btn.textContent = `傳送到 ${state.persona.partnerName} 的桌面 & 墨水相框`;
    }
  }

  // ---------- Latest Partner Frame ----------
  async function refreshLatestPartnerPost() {
    if (!state.session || !state.persona) return;
    const base = state.cfg.supabaseUrl.replace(/\/$/, "");
    const partnerId = state.partnerId || (await fetchPartnerId(state.persona, state.session.accessToken));
    state.partnerId = partnerId;
    const filter = partnerId ? `sender_id=eq.${partnerId}` : `sender_id=neq.${state.session.userId}`;
    let res = await fetch(
      `${base}/rest/v1/photo_posts?${filter}&select=id,sender_id,image_url,caption,sender_utc_offset_minutes,created_at,sender:profiles!photo_posts_sender_id_fkey(display_name),photo_reactions(id,post_id,user_id,emoji)&order=created_at.desc&limit=1`,
      { headers: headers(state.session.accessToken) }
    );
    if (res.status === 401) {
      await refreshTokenIfNeeded();
      res = await fetch(
        `${base}/rest/v1/photo_posts?${filter}&select=id,sender_id,image_url,caption,sender_utc_offset_minutes,created_at,sender:profiles!photo_posts_sender_id_fkey(display_name),photo_reactions(id,post_id,user_id,emoji)&order=created_at.desc&limit=1`,
        { headers: headers(state.session.accessToken) }
      );
    }
    if (!res.ok) return;
    const rows = await res.json();
    const post = rows[0] || null;
    state.latestPost = post;
    renderLatestCard(post);
  }

  function renderLatestCard(post) {
    if (!post) {
      $("latest-empty").classList.remove("hidden");
      $("latest-card").classList.add("hidden");
      return;
    }
    $("latest-empty").classList.add("hidden");
    $("latest-card").classList.remove("hidden");
    $("latest-sender-name").textContent = post.sender?.display_name || state.persona.partnerName;
    $("latest-time").textContent = formatSenderLocalTime(post.created_at, post.sender_utc_offset_minutes);

    const capsule = $("latest-caption-capsule");
    const cleanCap = (post.caption || "").trim();
    if (cleanCap) {
      capsule.textContent = cleanCap;
      capsule.classList.remove("hidden");
    } else {
      capsule.classList.add("hidden");
    }

    const row = $("reactions-row");
    row.innerHTML = "";
    const reactions = post.photo_reactions || [];
    for (const emoji of EMOJIS) {
      const count = reactions.filter((r) => r.emoji === emoji).length;
      const mine = reactions.some((r) => r.emoji === emoji && r.user_id === state.session.userId);
      const btn = document.createElement("button");
      btn.className = `reaction-pill${mine ? " active" : ""}`;
      btn.textContent = count > 0 ? `${emoji} ${count}` : emoji;
      btn.onclick = () => sendReaction(post.id, emoji);
      row.appendChild(btn);
    }

    if (!state.latestImg || state.latestImg.dataset.src !== post.image_url) {
      const img = new Image();
      img.crossOrigin = "anonymous";
      img.dataset.src = post.image_url;
      img.onload = () => {
        state.latestImg = img;
        drawLatestCanvas();
      };
      img.src = post.image_url;
    } else {
      drawLatestCanvas();
    }
  }

  function drawLatestCanvas() {
    if (!state.latestImg) return;
    const canvas = $("latest-canvas");
    const ctx = canvas.getContext("2d");
    drawCroppedToCanvas(canvas, state.latestImg, 0, 0, 1);
    if (state.latestShowEInk) {
      ditherCanvasBwry(ctx, PANEL_W, PANEL_H);
    }
    $("btn-toggle-latest-eink").textContent = state.latestShowEInk ? "切換回原彩" : "預覽 4 色墨水";
  }

  async function sendReaction(postId, emoji) {
    if (!state.session) return;
    const base = state.cfg.supabaseUrl.replace(/\/$/, "");
    await fetch(`${base}/rest/v1/photo_reactions?on_conflict=post_id,user_id,emoji`, {
      method: "POST",
      headers: { ...headers(state.session.accessToken), Prefer: "resolution=merge-duplicates,return=minimal" },
      body: JSON.stringify({ post_id: postId, user_id: state.session.userId, emoji }),
    });
    refreshLatestPartnerPost();
  }

  // ---------- Touch Panning on Crop Box ----------
  function setupCropGestures() {
    const stage = $("crop-stage");
    let dragging = false;
    let startX = 0;
    let startY = 0;

    stage.addEventListener("pointerdown", (e) => {
      if (!state.srcImg) return;
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
      stage.setPointerCapture(e.pointerId);
    });
    stage.addEventListener("pointermove", (e) => {
      if (!dragging || !state.srcImg) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;
      startX = e.clientX;
      startY = e.clientY;
      state.offsetX = Math.min(1, Math.max(-1, state.offsetX - dx / 180));
      state.offsetY = Math.min(1, Math.max(-1, state.offsetY - dy / 140));
      updateCropPreview();
    });
    stage.addEventListener("pointerup", () => { dragging = false; });
    stage.addEventListener("pointercancel", () => { dragging = false; });
  }

  // ---------- Bootstrap ----------
  function bindEvents() {
    $("btn-unlock").onclick = async () => {
      const val = $("passcode-input").value;
      $("lock-error").classList.add("hidden");
      try {
        const cfg = await decryptConfig(val);
        state.cfg = cfg;
        localStorage.setItem(STORAGE_KEYS.config, JSON.stringify(cfg));
        $("passcode-input").value = "";
        showScreen("persona");
      } catch (_) {
        $("lock-error").textContent = "暗號錯誤，請再試一次";
        $("lock-error").classList.remove("hidden");
      }
    };
    $("passcode-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") $("btn-unlock").click();
    });

    $("btn-pick-judy").onclick = () => selectPersona("judy");
    $("btn-pick-james").onclick = () => selectPersona("james");

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.onclick = () => switchTab(btn.dataset.tab);
    });

    document.querySelectorAll(".chip").forEach((chip) => {
      chip.onclick = () => {
        state.previewMode = Number(chip.dataset.mode);
        document.querySelectorAll(".chip").forEach((c) => c.classList.remove("chip-active"));
        chip.classList.add("chip-active");
        updateCropPreview();
      };
    });

    $("photo-input").addEventListener("change", (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          state.srcImg = img;
          state.offsetX = 0;
          state.offsetY = 0;
          state.zoom = 1;
          $("zoom-slider").value = "1";
          $("zoom-value").textContent = "1.0×";
          $("photo-btn-label").textContent = "更換其他照片";
          updateCropPreview();
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });

    $("zoom-slider").addEventListener("input", (e) => {
      state.zoom = Number(e.target.value);
      $("zoom-value").textContent = `${state.zoom.toFixed(1)}×`;
      updateCropPreview();
    });

    $("caption-input").addEventListener("input", (e) => {
      $("caption-count").textContent = String(e.target.value.length);
      updateCropPreview();
    });

    $("btn-send").onclick = uploadAndSend;
    $("btn-refresh-latest").onclick = refreshLatestPartnerPost;
    $("btn-toggle-latest-eink").onclick = () => {
      state.latestShowEInk = !state.latestShowEInk;
      drawLatestCanvas();
    };

    $("btn-switch-persona").onclick = () => {
      disconnectRealtime();
      state.session = null;
      state.persona = null;
      state.partnerId = null;
      localStorage.removeItem(STORAGE_KEYS.session);
      localStorage.removeItem(STORAGE_KEYS.persona);
      $("persona-status").classList.add("hidden");
      showScreen("persona");
    };

    $("btn-relock").onclick = () => {
      disconnectRealtime();
      state.cfg = null;
      state.session = null;
      state.persona = null;
      localStorage.removeItem(STORAGE_KEYS.config);
      localStorage.removeItem(STORAGE_KEYS.session);
      localStorage.removeItem(STORAGE_KEYS.persona);
      showScreen("lock");
    };

    setupCropGestures();
  }

  function init() {
    bindEvents();
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("sw.js").catch(() => {});
    }

    const savedCfg = localStorage.getItem(STORAGE_KEYS.config);
    if (!savedCfg) {
      showScreen("lock");
      return;
    }
    try {
      state.cfg = JSON.parse(savedCfg);
    } catch (_) {
      showScreen("lock");
      return;
    }

    const savedPersona = localStorage.getItem(STORAGE_KEYS.persona);
    const savedSess = localStorage.getItem(STORAGE_KEYS.session);
    if (savedPersona && PERSONAS[savedPersona] && savedSess) {
      state.persona = PERSONAS[savedPersona];
      state.session = JSON.parse(savedSess);
      enterMain();
    } else {
      showScreen("persona");
    }
  }

  init();
})();
