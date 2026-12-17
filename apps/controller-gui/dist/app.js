(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri ? tauri.core.invoke : async () => { throw new Error("Tauri runtime unavailable"); };
  const listen = tauri ? tauri.event.listen : async () => () => {};

  const VALID_VIEW_MODES = new Set(["fit", "stretch", "cover", "original", "zoom150"]);
  const VIEW_MODE_SHORT_LABELS = {
    fit: "显示: 等比 ▾",
    stretch: "显示: 铺满 ▾",
    cover: "显示: 裁切 ▾",
    original: "显示: 1:1 ▾",
    zoom150: "显示: 150% ▾",
  };
  const VIEW_MODE_AUDIT_NAMES = {
    fit: "等比自适应",
    stretch: "拉伸铺满窗口",
    cover: "等比裁切铺满",
    original: "原始尺寸 1:1",
    zoom150: "放大视图 150%",
  };

  function readSavedViewMode() {
    try {
      const saved = localStorage.getItem("apusdesk.viewMode");
      if (saved && VALID_VIEW_MODES.has(saved)) return saved;
    } catch (_) {}
    return "fit";
  }

  function readSavedAutoFitWindow() {
    try {
      return localStorage.getItem("apusdesk.autoFitWindow") === "1";
    } catch (_) {
      return false;
    }
  }

  const IS_LOCAL_MAC = /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || "");
  const MAC_CMD_AS_CTRL_KEYS = new Set([
    "c",
    "v",
    "x",
    "a",
    "z",
    "y",
    "s",
    "f",
    "w",
    "t",
    "n",
    "r",
    "p",
  ]);
  const QUALITY_SHORT_LABELS = {
    92: "画质: 超清 ▾",
    82: "画质: 高清 ▾",
    68: "画质: 流畅 ▾",
  };

  // Wire-byte index -> CSS cursor name (matches `zerotwo_proto::RemoteCursorShape` `#[repr(u8)]`)
  const REMOTE_CURSOR_CSS_TABLE = [
    "default",     // 0: Default
    "pointer",     // 1: Pointer
    "text",        // 2: Text
    "ew-resize",   // 3: ResizeEW
    "ns-resize",   // 4: ResizeNS
    "nwse-resize", // 5: ResizeNWSE
    "nesw-resize", // 6: ResizeNESW
    "move",        // 7: Move
    "crosshair",   // 8: Crosshair
    "not-allowed", // 9: NotAllowed
    "wait",        // 10: Wait
    "progress",    // 11: Progress
    "grab",        // 12: Grab
    "grabbing",    // 13: Grabbing
    "help",        // 14: Help
    "none",        // 15: Hidden
    "col-resize",  // 16: ResizeCol
    "row-resize",  // 17: ResizeRow
  ];

  const MAX_AUTO_RECONNECT_ATTEMPTS = 4;
  const AUTO_RECONNECT_BACKOFFS_MS = [0, 900, 1400, 1800];
  const AUTO_RECONNECT_DIAL_TIMEOUT_MS = 2600;

  const MCP_GUARD_MODES = new Set([
    "ask_approval",
    "block_high_risk",
    "observe_only",
    "disabled",
    "full_trusted",
  ]);
  const MCP_GUARD_SHORT_LABELS = {
    ask_approval: "AI防护: 审批 ▾",
    block_high_risk: "AI防护: 禁终端 ▾",
    observe_only: "AI防护: 只读 ▾",
    disabled: "AI防护: 已断开 ▾",
    full_trusted: "AI防护: 信任 ▾",
  };
  const MCP_GUARD_AUDIT_NAMES = {
    ask_approval: "高危操作弹窗确认",
    block_high_risk: "禁远端终端与文件读写",
    observe_only: "纯只读视觉观察",
    disabled: "彻底断开 AI MCP 桥接",
    full_trusted: "完全信任被控端",
  };

  function readSavedMcpGuardMode() {
    try {
      const v = localStorage.getItem("apusdesk.mcpGuardMode");
      if (v && MCP_GUARD_MODES.has(v)) return v;
    } catch (_) {}
    return "ask_approval";
  }

  function readSavedBool(key, defaultVal) {
    try {
      const v = localStorage.getItem(key);
      if (v === "1") return true;
      if (v === "0") return false;
    } catch (_) {}
    return defaultVal;
  }

  const state = {
    mode: "direct",
    connected: false,
    reconnecting: false,
    manualDisconnect: false,
    reconnectWakeResolve: null,
    lastConnectParams: null,
    preferredMonitorId: null,
    remoteOs: "",
    isFullscreen: false,
    viewMode: readSavedViewMode(),
    autoFitWindow: readSavedAutoFitWindow(),
    sharpenCanvas: readSavedBool("apusdesk.sharpenCanvas", true),
    clipboardSyncEnabled: readSavedBool("apusdesk.clipboardSync", true),
    allowRemoteClipboardPull: readSavedBool("apusdesk.allowRemoteCbPull", true),
    mcpGuardMode: readSavedMcpGuardMode(),
    approvalQueue: [],
    approvalTimer: null,
    securityToastTimer: null,
    macCmdAsCtrl: readSavedBool("apusdesk.macCmdAsCtrl", true),
    pendingMacMeta: null,
    pointerClientX: 0,
    pointerClientY: 0,
    pointerInWindow: false,
    hudHovered: false,
    hudPinned: false,
    hudCollapseTimer: null,
    tokenHidden: false,
    killSwitchTripped: false,
    monitors: [],
    monitor: { id: 0, logical_x: 0, logical_y: 0, logical_width: 1440, logical_height: 900 },
    framesThisSec: 0,
    motionFramesThisSec: 0,
    mediaStats: null,
    pipeline: null,
    decoderFallback: null,
    latestRttMs: null,
    latestCodecLabel: "",
    aiTarget: null,
    overlayLoopRunning: false,
    overlayDirty: false,
    canvasRect: { left: 0, top: 0, width: 1280, height: 800 },
    canvasRectDirty: true,
    resizeRafPending: false,
    hwDecoder: null,
    hwCodecConfigured: null,
    hwConsecutiveErrors: 0,
    h264AwaitingKeyframe: true,
    lastH264FrameId: null,
    lastPliSentAt: -1000,
    lastPointerSentAt: -1000,
    pointerFlushTimer: null,
    queuedPointer: null,
    wheelAccumX: 0,
    wheelAccumY: 0,
    wheelLastEventAt: -1000,
    wheelBurstDelivered: false,
    wheelRafPending: false,
    wheelTarget: null,
    drainingMedia: false,
    mediaWakeupPending: false,
    mediaSessionGen: 0,
    hostDisplayName: "",
    hasRenderedFrame: false,
    firstFrameTiming: null,
    lastRenderedFrameId: null,
    hiddenDroppedFrames: false,
    remoteCursorByte: null,
    showRemoteCursor: readSavedBool("apusdesk.showRemoteCursor", true),
    remotePosition: null,
    remoteCursorCss: "",
    heldKeys: new Set(),
    codeToHeldKey: new Map(),
    heldButtons: new Set(),
    lastLeftDown: null,
    pendingDoubleDown: null,
    suppressNextDblClick: false,
  };

  const el = (id) => document.getElementById(id);
  const desktopCanvas = el("desktop-canvas");
  const overlayCanvas = el("overlay-canvas");
  const overlayCtx = overlayCanvas.getContext("2d");

  // ==================== 纯 GPU WebGL2 highp (fp32) 视网膜双三次 Catmull-Rom + AMD CAS 渲染器 ====================
  // 1. 升级 WebGL2 (#version 300 es) + highp float (32-bit fp32) + texStorage2D 不可变纹理：
  //    彻底修复 Apple Silicon Metal 下 WebGL1 mediump (fp16 仅 1/2048 精度) 在 1080p/2K/4K 下的 UV 量化偏色与字干模糊！
  // 2. 保留原始纹理，静止后按显示比例重绘：缩小和等比时增强文字，放大时做双三次重构。
  function detectHardwareWebGlKind() {
    for (const kind of ["webgl2", "webgl"]) {
      try {
        const probe = document.createElement("canvas");
        probe.width = 1;
        probe.height = 1;
        const pgl = probe.getContext(kind, { failIfMajorPerformanceCaveat: true });
        if (!pgl) continue;
        const dbg = pgl.getExtension("WEBGL_debug_renderer_info");
        if (dbg) {
          const renderer = String(pgl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "");
          if (/swiftshader|software|llvmpipe|basic render/i.test(renderer)) {
            pgl.getExtension("WEBGL_lose_context")?.loseContext();
            continue;
          }
        }
        pgl.getExtension("WEBGL_lose_context")?.loseContext();
        return kind;
      } catch (_) {}
    }
    return null;
  }

  function createDesktopPresenter(canvas, initialSharpen) {
    const glKind = detectHardwareWebGlKind();
    if (glKind) {
      const glOpts = {
        alpha: false,
        antialias: false,
        depth: false,
        stencil: false,
        preserveDrawingBuffer: false,
        powerPreference: "high-performance",
      };
      const gl = canvas.getContext(glKind, glOpts);
      if (gl) {
        const isWebGl2 = glKind === "webgl2" && typeof gl.texStorage2D === "function";
        const fragPrec =
          isWebGl2 || (gl.getShaderPrecisionFormat?.(gl.FRAGMENT_SHADER, gl.HIGH_FLOAT)?.precision || 0) > 0
            ? "highp"
            : "mediump";

        const vsSrc = isWebGl2
          ? `#version 300 es
            in vec2 a_pos;
            out vec2 v_uv;
            void main() {
              v_uv = vec2((a_pos.x + 1.0) * 0.5, (1.0 - a_pos.y) * 0.5);
              gl_Position = vec4(a_pos, 0.0, 1.0);
            }`
          : `attribute vec2 a_pos;
            varying vec2 v_uv;
            void main() {
              v_uv = vec2((a_pos.x + 1.0) * 0.5, (1.0 - a_pos.y) * 0.5);
              gl_Position = vec4(a_pos, 0.0, 1.0);
            }`;

        // Do NOT set `desynchronized: true` on WebGL2: under Windows DirectComposition it causes
        // tearing and HUD flicker when composited beneath `.floating-hud`.
        const fsSrc = isWebGl2
          ? `#version 300 es
            precision highp float;
            in vec2 v_uv;
            out vec4 outColor;
            uniform sampler2D u_tex;
            uniform vec2 u_src_size;
            uniform vec2 u_inv_src;
            uniform float u_sharpen;
            uniform float u_upscaling;
            uniform float u_hq_pass;

            // For reductions beyond 2:1 a single bilinear fetch can miss entire
            // character strokes. Sample across the output pixel's footprint.
            vec3 sampleDesktop(vec2 uv, vec2 pixel) {
              if (all(lessThanEqual(pixel, 2.01 * u_inv_src))) {
                return texture(u_tex, uv).rgb;
              }
              vec2 d = 0.25 * pixel;
              return 0.25 * (texture(u_tex, uv - d).rgb + texture(u_tex, uv + d).rgb
                          + texture(u_tex, uv + vec2(d.x, -d.y)).rgb
                          + texture(u_tex, uv + vec2(-d.x, d.y)).rgb);
            }

            void main() {
              // Keep the single-fetch motion path.
              if (u_hq_pass < 0.5) {
                outColor = vec4(texture(u_tex, v_uv).rgb, 1.0);
                return;
              }

              if (u_upscaling <= 0.5) {
                vec2 pixel = fwidth(v_uv);
                vec3 c = sampleDesktop(v_uv, pixel);
                if (u_sharpen > 0.001) {
                  vec2 dx = vec2(pixel.x, 0.0), dy = vec2(0.0, pixel.y);
                  vec3 n = sampleDesktop(v_uv - dy, pixel);
                  vec3 s = sampleDesktop(v_uv + dy, pixel);
                  vec3 w = sampleDesktop(v_uv - dx, pixel);
                  vec3 e = sampleDesktop(v_uv + dx, pixel);
                  // Sharpen luminance only; bound the correction to avoid halos
                  // and coloured fringes around high-contrast glyphs.
                  float edge = dot(c - 0.25 * (n + s + w + e), vec3(0.2126, 0.7152, 0.0722));
                  c += clamp(edge * u_sharpen * 0.65, -0.065, 0.065);
                }
                outColor = vec4(clamp(c, 0.0, 1.0), 1.0);
                return;
              }

              // Stationary HQ settle pass (~120ms after motion stops & upscale ratio > 1.05x):
              // Exact 9-Tap hardware-bilinear 4x4 Catmull-Rom bicubic reconstruction + anti-ringing
              // + AMD FidelityFX CAS contrast-adaptive sharpening.
              vec2 pos = v_uv * u_src_size - 0.5;
              vec2 f = fract(pos);
              vec2 tc = floor(pos) + 0.5;
              vec2 f2 = f * f;
              vec2 f3 = f2 * f;
              vec2 w0 = -0.5 * f3 + f2 - 0.5 * f;
              vec2 w1 = 1.5 * f3 - 2.5 * f2 + 1.0;
              vec2 w2 = -1.5 * f3 + 2.0 * f2 + 0.5 * f;
              vec2 w3 = 0.5 * f3 - 0.5 * f2;
              vec2 w12 = w1 + w2;
              vec2 off12 = w2 / max(w12, vec2(0.0001));
              vec2 tc0 = (tc - 1.0) * u_inv_src;
              vec2 tc12 = (tc + off12) * u_inv_src;
              vec2 tc3 = (tc + 2.0) * u_inv_src;

              vec3 c00 = texture(u_tex, vec2(tc0.x,  tc0.y)).rgb;
              vec3 c10 = texture(u_tex, vec2(tc12.x, tc0.y)).rgb;
              vec3 c20 = texture(u_tex, vec2(tc3.x,  tc0.y)).rgb;
              vec3 c01 = texture(u_tex, vec2(tc0.x,  tc12.y)).rgb;
              vec3 c11 = texture(u_tex, vec2(tc12.x, tc12.y)).rgb;
              vec3 c21 = texture(u_tex, vec2(tc3.x,  tc12.y)).rgb;
              vec3 c02 = texture(u_tex, vec2(tc0.x,  tc3.y)).rgb;
              vec3 c12 = texture(u_tex, vec2(tc12.x, tc3.y)).rgb;
              vec3 c22 = texture(u_tex, vec2(tc3.x,  tc3.y)).rgb;

              vec3 row0 = c00 * w0.x + c10 * w12.x + c20 * w3.x;
              vec3 row1 = c01 * w0.x + c11 * w12.x + c21 * w3.x;
              vec3 row2 = c02 * w0.x + c12 * w12.x + c22 * w3.x;
              vec3 bicubic = row0 * w0.y + row1 * w12.y + row2 * w3.y;

              vec3 mn0 = min(c11, min(min(c10, c12), min(c01, c21)));
              vec3 mx0 = max(c11, max(max(c10, c12), max(c01, c21)));
              vec3 c = clamp(bicubic, mn0, mx0);

              if (u_sharpen <= 0.001) {
                outColor = vec4(c, 1.0);
                return;
              }
              float eff_sharp = u_sharpen * 0.84;
              vec3 mn = min(c, mn0);
              vec3 mx = max(c, mx0);
              vec3 amp = clamp(min(mn, 1.0 - mx) / max(mx, vec3(0.0001)), 0.0, 1.0);
              vec3 weight = -sqrt(amp) * (0.125 * eff_sharp);
              vec3 res = (c + (c10 + c12 + c01 + c21) * weight) / (1.0 + 4.0 * weight);
              outColor = vec4(clamp(res, 0.0, 1.0), 1.0);
            }`
          : `precision ${fragPrec} float;
            varying vec2 v_uv;
            uniform sampler2D u_tex;
            uniform vec2 u_inv_src;
            uniform float u_sharpen;
            void main() {
              vec3 c = texture2D(u_tex, v_uv).rgb;
              if (u_sharpen <= 0.001) {
                gl_FragColor = vec4(c, 1.0);
                return;
              }
              vec3 n = texture2D(u_tex, v_uv - vec2(0.0, u_inv_src.y)).rgb;
              vec3 s = texture2D(u_tex, v_uv + vec2(0.0, u_inv_src.y)).rgb;
              vec3 w = texture2D(u_tex, v_uv - vec2(u_inv_src.x, 0.0)).rgb;
              vec3 e = texture2D(u_tex, v_uv + vec2(u_inv_src.x, 0.0)).rgb;
              vec3 mn = min(c, min(min(n, s), min(w, e)));
              vec3 mx = max(c, max(max(n, s), max(w, e)));
              vec3 amp = clamp(min(mn, 1.0 - mx) / max(mx, vec3(0.0001)), 0.0, 1.0);
              vec3 weight = -sqrt(amp) * (0.125 * u_sharpen);
              vec3 res = (c + (n + s + w + e) * weight) / (1.0 + 4.0 * weight);
              gl_FragColor = vec4(clamp(res, 0.0, 1.0), 1.0);
            }`;

        let program = null;
        let tex = null;
        let vao = null;
        let vbo = null;
        let uSrcSizeLoc = null;
        let uInvSrcLoc = null;
        let uSharpenLoc = null;
        let uUpscalingLoc = null;
        let uHqPassLoc = null;
        let hqSettleTimer = null;
        let hqSettleRaf = null;
        let texReady = false;
        let srcW = 0;
        let srcH = 0;
        let desiredCssW = 0;
        let desiredCssH = 0;
        let sharpenOn = Boolean(initialSharpen);

        const allocateSourceTexture = (w, h) => {
          if (tex) {
            gl.deleteTexture(tex);
          }
          tex = gl.createTexture();
          gl.activeTexture(gl.TEXTURE0);
          gl.bindTexture(gl.TEXTURE_2D, tex);
          gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);
          gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false);
          gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
          if (isWebGl2) {
            gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA8, w, h);
          } else {
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
          }
        };

        const compile = (type, src) => {
          const sh = gl.createShader(type);
          gl.shaderSource(sh, src);
          gl.compileShader(sh);
          if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
            gl.deleteShader(sh);
            return null;
          }
          return sh;
        };

        const initGlPipeline = () => {
          texReady = false;
          srcW = 0;
          srcH = 0;
          const vs = compile(gl.VERTEX_SHADER, vsSrc);
          const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
          if (!vs || !fs) return false;
          program = gl.createProgram();
          gl.attachShader(program, vs);
          gl.attachShader(program, fs);
          gl.linkProgram(program);
          if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return false;
          gl.useProgram(program);

          if (isWebGl2 && typeof gl.createVertexArray === "function") {
            vao = gl.createVertexArray();
            gl.bindVertexArray(vao);
          }
          vbo = gl.createBuffer();
          gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
          gl.bufferData(
            gl.ARRAY_BUFFER,
            new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
            gl.STATIC_DRAW
          );
          const posLoc = gl.getAttribLocation(program, "a_pos");
          gl.enableVertexAttribArray(posLoc);
          gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

          gl.uniform1i(gl.getUniformLocation(program, "u_tex"), 0);
          uSrcSizeLoc = gl.getUniformLocation(program, "u_src_size");
          uInvSrcLoc = gl.getUniformLocation(program, "u_inv_src");
          uSharpenLoc = gl.getUniformLocation(program, "u_sharpen");
          uUpscalingLoc = gl.getUniformLocation(program, "u_upscaling");
          uHqPassLoc = gl.getUniformLocation(program, "u_hq_pass");
          gl.uniform1f(uSharpenLoc, sharpenOn ? 0.74 : 0.0);
          if (uUpscalingLoc) gl.uniform1f(uUpscalingLoc, 0.0);
          if (uHqPassLoc) gl.uniform1f(uHqPassLoc, 0.0);
          return true;
        };

        if (initGlPipeline()) {
          const STATIONARY_HQ_DELAY_MS = 120;

          const cancelStationaryHqPass = () => {
            if (hqSettleTimer !== null) {
              clearTimeout(hqSettleTimer);
              hqSettleTimer = null;
            }
            if (hqSettleRaf !== null) {
              cancelAnimationFrame(hqSettleRaf);
              hqSettleRaf = null;
            }
          };

          const computeTargetBackbuffer = () => {
            if (srcW <= 0 || srcH <= 0) return { outW: 1280, outH: 800, upscaling: false };
            if (!isWebGl2 || desiredCssW <= 0 || desiredCssH <= 0) {
              return { outW: srcW, outH: srcH, upscaling: false };
            }
            // Match device pixels even around 1:1: a second browser resample
            // after the shader softens text on fractional-DPI displays.
            const dpr = window.devicePixelRatio || 1;
            const physW = Math.max(1, Math.round(desiredCssW * dpr));
            const physH = Math.max(1, Math.round(desiredCssH * dpr));
            const scale = Math.min(1, Math.max(3840, srcW, srcH) / Math.max(physW, physH),
              Math.sqrt(Math.max(3840 * 2400, srcW * srcH) / (physW * physH)));
            const outW = Math.max(1, Math.round(physW * scale));
            const outH = Math.max(1, Math.round(physH * scale));
            const upscaleRatio = Math.max(outW / Math.max(1, srcW), outH / Math.max(1, srcH));
            return { outW, outH, upscaling: upscaleRatio > 1.05 };
          };

          const syncViewport = () => {
            if (!texReady || gl.isContextLost()) return false;
            const { outW, outH, upscaling } = computeTargetBackbuffer();
            let changed = false;
            if (canvas.width !== outW || canvas.height !== outH) {
              canvas.width = outW;
              canvas.height = outH;
              changed = true;
            }
            gl.viewport(0, 0, outW, outH);
            if (uUpscalingLoc) {
              gl.uniform1f(uUpscalingLoc, upscaling ? 1.0 : 0.0);
            }
            return changed;
          };

          const drawQuad = (hqPass = false) => {
            if (!texReady || gl.isContextLost()) return;
            syncViewport();
            if (uHqPassLoc) {
              gl.uniform1f(uHqPassLoc, hqPass ? 1.0 : 0.0);
            }
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
          };

          const armStationaryHqPass = () => {
            cancelStationaryHqPass();
            if (!isWebGl2) return;
            hqSettleTimer = setTimeout(() => {
              hqSettleTimer = null;
              if (!texReady || gl.isContextLost() || document.hidden || !state.connected) return;
              hqSettleRaf = requestAnimationFrame(() => {
                hqSettleRaf = null;
                if (!texReady || gl.isContextLost() || document.hidden) return;
                drawQuad(true);
              });
            }, STATIONARY_HQ_DELAY_MS);
          };

          const ensureSourceSize = (w, h) => {
            const resized = srcW !== w || srcH !== h;
            if (resized || !texReady) {
              srcW = w;
              srcH = h;
              allocateSourceTexture(w, h);
              if (uSrcSizeLoc) gl.uniform2f(uSrcSizeLoc, w, h);
              if (uInvSrcLoc) gl.uniform2f(uInvSrcLoc, 1.0 / Math.max(1, w), 1.0 / Math.max(1, h));
              texReady = true;
            }
            return resized;
          };

          canvas.addEventListener("webglcontextlost", (ev) => {
            ev.preventDefault();
            cancelStationaryHqPass();
            texReady = false;
          });
          canvas.addEventListener("webglcontextrestored", () => {
            if (initGlPipeline() && state.connected) {
              requestPliKeyframe();
            }
          });

          const uploadRectsOnly = (targetW, targetH, decodedRects) => {
            const resized = ensureSourceSize(targetW, targetH);
            gl.bindTexture(gl.TEXTURE_2D, tex);
            for (const { r, bmp } of decodedRects) {
              if (r.x + bmp.width <= targetW && r.y + bmp.height <= targetH) {
                if (isWebGl2) {
                  gl.texSubImage2D(
                    gl.TEXTURE_2D,
                    0,
                    r.x,
                    r.y,
                    bmp.width,
                    bmp.height,
                    gl.RGBA,
                    gl.UNSIGNED_BYTE,
                    bmp
                  );
                } else {
                  gl.texSubImage2D(gl.TEXTURE_2D, 0, r.x, r.y, gl.RGBA, gl.UNSIGNED_BYTE, bmp);
                }
              }
            }
            return resized;
          };

          return {
            sourceWidth: () => srcW,
            sourceHeight: () => srcH,
            uploadRects(targetW, targetH, decodedRects) {
              if (gl.isContextLost()) return false;
              return uploadRectsOnly(targetW, targetH, decodedRects);
            },
            flushMotionDraw() {
              if (gl.isContextLost()) return;
              drawQuad(false);
              armStationaryHqPass();
            },
            flushStationaryHqDraw() {
              if (gl.isContextLost()) return;
              cancelStationaryHqPass();
              drawQuad(true);
            },
            presentRects(targetW, targetH, decodedRects) {
              if (gl.isContextLost()) return false;
              const resized = uploadRectsOnly(targetW, targetH, decodedRects);
              drawQuad(false);
              armStationaryHqPass();
              return resized;
            },
            presentFull(w, h, source, hqNow = false) {
              if (gl.isContextLost()) return false;
              const resized = ensureSourceSize(w, h);
              gl.bindTexture(gl.TEXTURE_2D, tex);
              if (isWebGl2) {
                gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, w, h, gl.RGBA, gl.UNSIGNED_BYTE, source);
              } else {
                gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, source);
              }
              if (hqNow) {
                cancelStationaryHqPass();
                drawQuad(true);
              } else {
                drawQuad(false);
                armStationaryHqPass();
              }
              return resized;
            },
            resizeViewport(cssW, cssH) {
              desiredCssW = Math.max(0, cssW || 0);
              desiredCssH = Math.max(0, cssH || 0);
              if (texReady && !gl.isContextLost()) {
                if (syncViewport()) {
                  drawQuad(true);
                }
              }
            },
            setSharpen(enabled) {
              sharpenOn = Boolean(enabled);
              if (!gl.isContextLost() && uSharpenLoc) {
                gl.useProgram(program);
                gl.uniform1f(uSharpenLoc, sharpenOn ? 0.74 : 0.0);
                drawQuad(true);
              }
            },
            cancelPendingHq() {
              cancelStationaryHqPass();
            },
          };
        }
      }
    }

    // 无硬件 WebGL 环境（如纯虚拟显卡主机）自动降级为 1:1 零滤波 2D 直通渲染
    const ctx2d =
      canvas.getContext("2d", { alpha: false, desynchronized: true }) ||
      canvas.getContext("2d", { alpha: false });
    ctx2d.imageSmoothingEnabled = false;
    return {
      sourceWidth: () => canvas.width,
      sourceHeight: () => canvas.height,
      presentRects(targetW, targetH, decodedRects) {
        let resized = false;
        if (targetW > 0 && targetH > 0 && (canvas.width !== targetW || canvas.height !== targetH)) {
          canvas.width = targetW;
          canvas.height = targetH;
          ctx2d.imageSmoothingEnabled = false;
          resized = true;
        }
        for (const { r, bmp } of decodedRects) {
          ctx2d.drawImage(bmp, r.x, r.y, r.w, r.h);
        }
        return resized;
      },
      presentFull(w, h, source) {
        let resized = false;
        if (canvas.width !== w || canvas.height !== h) {
          canvas.width = w;
          canvas.height = h;
          ctx2d.imageSmoothingEnabled = false;
          resized = true;
        }
        ctx2d.drawImage(source, 0, 0);
        return resized;
      },
      resizeViewport(_cssW, _cssH) {},
      setSharpen(_enabled) {},
      uploadRects(targetW, targetH, decodedRects) {
        return this.presentRects(targetW, targetH, decodedRects);
      },
      flushMotionDraw() {},
      flushStationaryHqDraw() {},
      cancelPendingHq() {},
    };
  }

  const desktopPresenter = createDesktopPresenter(desktopCanvas, state.sharpenCanvas);

  function invalidateCanvasRect() {
    state.canvasRectDirty = true;
    if (state.remotePosition && state.showRemoteCursor && state.connected) {
      requestAnimationFrame(() => {
        if (state.remotePosition && state.showRemoteCursor && state.connected) {
          renderRemotePointer();
        }
      });
    }
  }

  function getCachedCanvasRect() {
    if (state.canvasRectDirty || state.canvasRect.width <= 1) {
      const r = desktopCanvas.getBoundingClientRect();
      state.canvasRect = {
        left: r.left,
        top: r.top,
        width: Math.max(1, r.width),
        height: Math.max(1, r.height),
      };
      state.canvasRectDirty = false;
    }
    return state.canvasRect;
  }

  const providerNameMap = {
    tailscale: "Tailscale",
    zero_tier: "ZeroTier",
    zerotier: "ZeroTier",
    easy_tier: "EasyTier",
    easytier: "EasyTier",
    wire_guard: "WireGuard",
    wireguard: "WireGuard",
    generic_tun: "虚拟网卡",
  };

  // ==================== 左侧主控台导航切换 ====================
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-nav");
      if (target === "settings" && windowsAccess && !loginBusy) refreshWindowsAccess();
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b === btn));
      ["home", "settings", "ai"].forEach((page) => {
        el(`nav-page-${page}`).classList.toggle("hidden", page !== target);
      });
    });
  });

  // ==================== 拨号模式切换（设备地址直连 vs 连接码） ====================
  function switchTab(mode) {
    state.mode = mode;
    const isDirect = mode === "direct";
    el("tab-direct").classList.toggle("active", isDirect);
    el("tab-ticket").classList.toggle("active", !isDirect);
    el("pane-direct").classList.toggle("hidden", !isDirect);
    el("pane-ticket").classList.toggle("hidden", isDirect);
  }
  el("tab-direct").addEventListener("click", () => switchTab("direct"));
  el("tab-ticket").addEventListener("click", () => switchTab("ticket"));

  // ==================== 设置页画质预设 <-> 顶部悬浮栏实时画质双向同步 ====================
  function selectedQuality() {
    const q = Number(el("quality-select")?.value);
    return Number.isFinite(q) && q >= 25 ? q : 92;
  }

  function updateQualityHudLabel() {
    const q = selectedQuality();
    const btn = el("hud-quality-btn");
    if (btn) {
      btn.textContent = QUALITY_SHORT_LABELS[q] || "画质: 超清 ▾";
    }
  }

  function applySharpenCanvasPref(enabled) {
    state.sharpenCanvas = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.sharpenCanvas", state.sharpenCanvas ? "1" : "0");
    } catch (_) {}
    desktopPresenter.setSharpen(state.sharpenCanvas);
    if (el("sharpen-canvas-check")) {
      el("sharpen-canvas-check").checked = state.sharpenCanvas;
    }
  }

  const PRESET_STORAGE_KEYS = [
    ["preset-quality-select", "quality-select", "apusdesk.quality"],
    ["preset-codec-select", "codec-select", "apusdesk.codec"],
    ["preset-fps-select", "fps-select", "apusdesk.fps"],
    ["preset-res-select", "res-select", "apusdesk.maxDimension"],
  ];

  function restoreSavedVideoPresets() {
    for (const [pId, sId, storageKey] of PRESET_STORAGE_KEYS) {
      try {
        const saved = localStorage.getItem(storageKey);
        if (!saved) continue;
        const pEl = el(pId);
        const sEl = el(sId);
        if (pEl && Array.from(pEl.options).some((o) => o.value === saved)) {
          pEl.value = saved;
        }
        if (sEl && Array.from(sEl.options).some((o) => o.value === saved)) {
          sEl.value = saved;
        }
      } catch (_) {}
    }
    const autoRecEl = el("auto-reconnect-check");
    if (autoRecEl) {
      autoRecEl.checked = readSavedBool("apusdesk.autoReconnect", true);
    }
    const selfEnEl = el("self-enabled-check");
    if (selfEnEl) {
      selfEnEl.checked = readSavedBool("apusdesk.hostedAgentEnabled", true);
    }
    [
      ["remember-secret-check", "apusdesk.rememberSecret", true],
      ["remember-ticket-check", "apusdesk.rememberTicket", true],
      ["rendezvous-check", "apusdesk.rendezvous", true],
    ].forEach(([cid, skey, defVal]) => {
      const box = el(cid);
      if (!box) return;
      box.checked = readSavedBool(skey, defVal);
      box.addEventListener("change", () => {
        try {
          localStorage.setItem(skey, box.checked ? "1" : "0");
        } catch (_) {}
      });
    });
  }

  function persistCurrentVideoPresets() {
    for (const [pId, _sId, storageKey] of PRESET_STORAGE_KEYS) {
      const pEl = el(pId);
      if (!pEl) continue;
      try {
        localStorage.setItem(storageKey, pEl.value);
      } catch (_) {}
    }
  }

  function syncQualityPresets(fromPreset) {
    for (const [pId, sId] of PRESET_STORAGE_KEYS) {
      if (!el(pId) || !el(sId)) continue;
      if (fromPreset) {
        el(sId).value = el(pId).value;
      } else {
        el(pId).value = el(sId).value;
      }
    }
    persistCurrentVideoPresets();
    updateQualityHudLabel();
  }

  restoreSavedVideoPresets();

  [
    "preset-quality-select",
    "preset-codec-select",
    "preset-fps-select",
    "preset-res-select",
  ].forEach((id) => {
    el(id).addEventListener("change", () => {
      syncQualityPresets(true);
      onQualityChange();
      showNoticeToast("✓ 默认画面设置已保存");
    });
  });

  el("auto-reconnect-check")?.addEventListener("change", (ev) => {
    try {
      localStorage.setItem("apusdesk.autoReconnect", ev.target.checked ? "1" : "0");
    } catch (_) {}
    showNoticeToast(ev.target.checked ? "✓ 已开启断线自动重连" : "✓ 已关闭断线自动重连");
  });

  applySharpenCanvasPref(state.sharpenCanvas);
  updateQualityHudLabel();
  el("sharpen-canvas-check").addEventListener("change", (ev) => {
    applySharpenCanvasPref(ev.target.checked);
  });

  // ==================== 画面比例显示模式 & 主控窗口比例贴合 ====================
  function formatAspectRatio(w, h) {
    if (!w || !h) return "—";
    const ratio = w / h;
    const known = [
      [16 / 9, "16:9"],
      [16 / 10, "16:10"],
      [4 / 3, "4:3"],
      [21 / 9, "21:9"],
      [32 / 9, "32:9"],
      [3 / 2, "3:2"],
      [5 / 4, "5:4"],
      [9 / 16, "9:16"],
      [10 / 16, "10:16"],
      [3 / 4, "3:4"],
    ];
    for (const [target, label] of known) {
      if (Math.abs(ratio - target) < 0.025) return label;
    }
    const gcd = (a, b) => (b === 0 ? a : gcd(b, a % b));
    const g = gcd(Math.round(w), Math.round(h)) || 1;
    const rw = Math.round(w / g);
    const rh = Math.round(h / g);
    if (rw <= 40 && rh <= 40) return `${rw}:${rh}`;
    return `${ratio.toFixed(2)}:1`;
  }

  function getRemoteLogicalSize() {
    const mw = Number(state.monitor?.logical_width);
    const mh = Number(state.monitor?.logical_height);
    if (Number.isFinite(mw) && mw > 0 && Number.isFinite(mh) && mh > 0) {
      return { w: mw, h: mh };
    }
    return {
      w: Math.max(1, desktopPresenter.sourceWidth() || desktopCanvas.width || 1280),
      h: Math.max(1, desktopPresenter.sourceHeight() || desktopCanvas.height || 800),
    };
  }

  function getRemotePixelSize() {
    const { w, h } = getRemoteLogicalSize();
    // xcap reports CoreGraphics points on macOS but DEVMODE pixels on Windows.
    const scale = state.remoteOs === "macos" && state.monitors.length
      ? Number(state.monitor?.scale_factor) || 1 : 1;
    return { w: Math.round(w * scale), h: Math.round(h * scale) };
  }

  function applyViewModeLayout(centerScroll = false) {
    const stage = el("stage-container");
    const wrap = el("canvas-wrap");
    if (!stage || !wrap) return;

    const { w: remoteW, h: remoteH } = getRemoteLogicalSize();
    const pixels = getRemotePixelSize();
    const stageW = Math.max(1, window.innerWidth || stage.clientWidth || 1280);
    const stageH = Math.max(1, window.innerHeight || stage.clientHeight || 800);

    let displayW = stageW;
    let displayH = stageH;

    switch (state.viewMode) {
      case "stretch": {
        displayW = stageW;
        displayH = stageH;
        break;
      }
      case "cover": {
        const s = Math.max(stageW / remoteW, stageH / remoteH);
        displayW = Math.max(1, Math.round(remoteW * s));
        displayH = Math.max(1, Math.round(remoteH * s));
        break;
      }
      case "original":
      case "zoom150": {
        // Keep layout stable during temporary transport downscaling.
        const ratio = (state.viewMode === "zoom150" ? 1.5 : 1) / (window.devicePixelRatio || 1);
        displayW = Math.max(1, pixels.w * ratio);
        displayH = Math.max(1, pixels.h * ratio);
        break;
      }
      case "fit":
      default: {
        const s = Math.min(stageW / remoteW, stageH / remoteH);
        displayW = Math.max(1, Math.round(remoteW * s));
        displayH = Math.max(1, Math.round(remoteH * s));
        break;
      }
    }

    const isCover = state.viewMode === "cover" && (displayW > stageW + 1 || displayH > stageH + 1);
    const isScrollable =
      (state.viewMode === "original" || state.viewMode === "zoom150") &&
      (displayW > stageW + 1 || displayH > stageH + 1);

    stage.classList.toggle("stage-cover-pan", isCover);
    stage.classList.toggle("stage-scrollable", isScrollable);
    wrap.style.width = `${displayW}px`;
    wrap.style.height = `${displayH}px`;
    desktopPresenter.resizeViewport(displayW, displayH);
    invalidateCanvasRect();

    if (centerScroll && (isCover || isScrollable)) {
      requestAnimationFrame(() => {
        stage.scrollLeft = Math.max(0, Math.round((displayW - stage.clientWidth) / 2));
        stage.scrollTop = Math.max(0, Math.round((displayH - stage.clientHeight) / 2));
        invalidateCanvasRect();
      });
    }

    const viewBtn = el("hud-view-btn");
    if (viewBtn) {
      viewBtn.textContent = VIEW_MODE_SHORT_LABELS[state.viewMode] || "显示: 等比 ▾";
    }
    const resLabel = el("hud-remote-res-label");
    if (resLabel) {
      resLabel.textContent = `被控端分辨率: ${pixels.w} × ${pixels.h} (${formatAspectRatio(pixels.w, pixels.h)})`;
    }
    const presetSel = el("preset-viewmode-select");
    if (presetSel && presetSel.value !== state.viewMode) {
      presetSel.value = state.viewMode;
    }
    document.querySelectorAll("[data-view-mode]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-view-mode") === state.viewMode);
    });
  }

  function setViewMode(nextMode, announce = false) {
    if (!VALID_VIEW_MODES.has(nextMode)) return;
    state.viewMode = nextMode;
    try {
      localStorage.setItem("apusdesk.viewMode", nextMode);
    } catch (_) {}
    applyViewModeLayout(true);
    if (announce && state.connected) {
      pushAuditLine(`已切换画面显示模式为「${VIEW_MODE_AUDIT_NAMES[nextMode] || nextMode}」`);
    }
  }

  function setAutoFitWindowPref(enabled) {
    state.autoFitWindow = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.autoFitWindow", state.autoFitWindow ? "1" : "0");
    } catch (_) {}
    if (el("auto-fit-window-check")) el("auto-fit-window-check").checked = state.autoFitWindow;
    if (el("settings-auto-fit-window-check")) {
      el("settings-auto-fit-window-check").checked = state.autoFitWindow;
    }
  }

  async function fitControllerWindowToRemote(scale = 1.0, center = false) {
    const { w, h } = getRemoteLogicalSize();
    try {
      if (state.viewMode !== "fit") {
        setViewMode("fit", false);
      }
      const resized = await invoke("fit_window_to_remote", {
        remoteWidth: Math.round(w),
        remoteHeight: Math.round(h),
        scale,
        center,
      });
      await updateFullscreenUi(false);
      applyViewModeLayout(true);
      setTimeout(() => applyViewModeLayout(false), 60);
      if (Array.isArray(resized) && resized.length === 2) {
        const pct = Math.round(scale * 100);
        pushAuditLine(
          `主控窗口已按被控比例 (${w}×${h}, ${pct}%) 贴合调整为 ${resized[0]}×${resized[1]}`
        );
      }
    } catch (e) {
      console.warn("fit_window_to_remote:", e);
    }
  }

  el("preset-viewmode-select").value = state.viewMode;
  setAutoFitWindowPref(state.autoFitWindow);
  applyViewModeLayout(false);

  el("preset-viewmode-select").addEventListener("change", (ev) => {
    setViewMode(ev.target.value, true);
  });

  el("auto-fit-window-check").addEventListener("change", (ev) => {
    setAutoFitWindowPref(ev.target.checked);
    if (state.autoFitWindow && state.connected && !state.isFullscreen) {
      fitControllerWindowToRemote(1.0, false);
    }
  });

  el("settings-auto-fit-window-check").addEventListener("change", (ev) => {
    setAutoFitWindowPref(ev.target.checked);
  });

  function scheduleLayoutRefresh() {
    invalidateCanvasRect();
    if (state.resizeRafPending) return;
    state.resizeRafPending = true;
    requestAnimationFrame(() => {
      state.resizeRafPending = false;
      applyViewModeLayout(false);
    });
  }

  window.addEventListener("resize", scheduleLayoutRefresh, { passive: true });
  document.addEventListener("fullscreenchange", scheduleLayoutRefresh);
  el("stage-container").addEventListener("scroll", invalidateCanvasRect, { passive: true });

  // ==================== 顶部自动收起式悬浮控制条交互 ====================
  const hud = el("floating-hud");
  const qualityPopover = el("hud-quality-popover");
  const viewPopover = el("hud-view-popover");
  const clipboardPopover = el("hud-clipboard-popover");
  const shieldPopover = el("hud-shield-popover");
  const popovers = [...hud.querySelectorAll(".hud-popover")];

  function anyHudPopoverOpen() {
    return popovers.some((p) => !p.classList.contains("hidden"));
  }

  function closeAllHudPopovers() {
    for (const p of popovers) p.classList.add("hidden");
  }

  function clearHudCollapseTimer() {
    if (state.hudCollapseTimer) {
      clearTimeout(state.hudCollapseTimer);
      state.hudCollapseTimer = null;
    }
  }

  function expandHud() {
    clearHudCollapseTimer();
    hud.classList.remove("collapsed");
  }

  function scheduleHudCollapse(delayMs = 1100) {
    clearHudCollapseTimer();
    if (state.hudPinned || anyHudPopoverOpen()) return;
    state.hudCollapseTimer = setTimeout(() => {
      if (!state.hudPinned && !anyHudPopoverOpen()) {
        hud.classList.add("collapsed");
      }
    }, delayMs);
  }

  el("hud-mini-tab").addEventListener("mouseenter", expandHud);
  el("hud-mini-tab").addEventListener("click", expandHud);
  hud.addEventListener("mouseenter", () => {
    state.hudHovered = true;
    clearHudCollapseTimer();
  });
  hud.addEventListener("mouseleave", () => {
    state.hudHovered = false;
    scheduleHudCollapse(950);
  });

  el("hud-pin-btn").addEventListener("click", () => {
    state.hudPinned = !state.hudPinned;
    el("hud-pin-btn").classList.toggle("active-pin", state.hudPinned);
    if (state.hudPinned) {
      expandHud();
    } else {
      scheduleHudCollapse(1200);
    }
    el("stage-container").focus();
  });

  for (const popover of popovers) {
    el(popover.id.replace("-popover", "-btn")).addEventListener("click", (ev) => {
      ev.stopPropagation();
      const open = popover.classList.contains("hidden");
      closeAllHudPopovers();
      if (open) popover.classList.remove("hidden");
    });
  }

  document.querySelectorAll("[data-view-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-view-mode");
      setViewMode(mode, true);
      viewPopover.classList.add("hidden");
      scheduleHudCollapse(850);
      el("stage-container").focus();
    });
  });

  document.querySelectorAll(".win-scale-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scale = Number(btn.getAttribute("data-win-scale")) || 1.0;
      viewPopover.classList.add("hidden");
      await fitControllerWindowToRemote(scale, false);
      scheduleHudCollapse(850);
      el("stage-container").focus();
    });
  });

  const dropLabels = { to_remote: "单向", both: "双向", disabled: "禁用" };
  const dragTray = el("file-drag-tray");
  const dropHint = el("file-drop-hint");
  let dropMode = "to_remote";
  let dragPending = false;
  let dragGeneration = 0;
  let dragOrigin = null;
  let canDragFiles = false;

  function resetFileDrag() {
    dragGeneration++;
    dragPending = false;
    dragOrigin = null;
    dragTray.classList.add("hidden");
    dropHint.classList.add("hidden");
  }

  function setDropMode(mode) {
    if (!Object.hasOwn(dropLabels, mode)) mode = "to_remote";
    if (mode !== dropMode) {
      if (dragPending && dragOrigin) invoke("release_all_inputs").catch(() => {});
      resetFileDrag();
    }
    dropMode = mode;
    try { localStorage.setItem("apusdesk.dropMode", mode); } catch (_) {}
    el("hud-drop-btn").textContent = `拖放: ${dropLabels[mode]} ▾`;
    for (const option of hud.querySelectorAll("[data-drop-mode]")) {
      option.classList.toggle("active", option.dataset.dropMode === mode);
      option.setAttribute("aria-pressed", String(option.dataset.dropMode === mode));
    }
    el("prepare-copied-files").classList.toggle("hidden", mode !== "both");
    invoke("set_file_drop_mode", { mode }).catch((e) => {
      if (tauri) showNoticeToast(`拖放设置失败：${e}`);
    });
  }
  try { dropMode = localStorage.getItem("apusdesk.dropMode") || dropMode; } catch (_) {}
  setDropMode(dropMode);
  hud.querySelectorAll("[data-drop-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setDropMode(btn.dataset.dropMode);
      closeAllHudPopovers();
      scheduleHudCollapse();
      el("stage-container").focus();
    });
  });
  listen("tauri://drag-enter", () => {
    if (!state.connected) return;
    if (dropMode === "disabled") return showNoticeToast("文件拖放已禁用");
    if (!canDragFiles) return showNoticeToast("文件拖放需要被控端授予完全控制权限");
    dropHint.classList.remove("hidden");
  });
  for (const event of ["tauri://drag-leave", "tauri://drag-drop"]) {
    listen(event, () => dropHint.classList.add("hidden"));
  }
  listen("zerotwo://file-progress", ({ payload: [upload, done, total] }) => {
    if (state.connected) showNoticeToast(`${upload ? "发送" : "接收"}文件 ${Math.floor(done * 100 / total)}%`);
  });
  listen("zerotwo://file-drop-result", ({ payload }) => {
    if (state.connected) showNoticeToast(payload);
  });

  function dragPreparedFiles() {
    invoke("start_file_drag").catch((e) => showNoticeToast(`拖出失败：${e}`));
  }
  el("file-drag-ready").addEventListener("mousedown", (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    dragPreparedFiles();
  });
  el("file-drag-close").addEventListener("click", () => {
    dragTray.classList.add("hidden");
    invoke("clear_file_drag").catch(() => {});
  });

  async function takeRemoteFiles(fromDrag) {
    if (!state.connected || dropMode !== "both" || dragPending) return;
    const generation = dragGeneration;
    dragPending = true;
    closeAllHudPopovers();
    if (fromDrag) {
      state.heldButtons.delete("left");
      cancelPendingPointerFlush();
    }
    try {
      const names = await invoke("prepare_file_drag", { fromDrag });
      if (generation !== dragGeneration) return;
      const label = names.length > 1 ? `${names.length} 个文件` : names[0];
      el("file-drag-ready").textContent = `拖至本机文件夹 · ${label}`;
      el("file-drag-ready").title = names.join("\n");
      dragTray.classList.remove("hidden");
      if (fromDrag && dragOrigin) dragPreparedFiles();
      showNoticeToast("文件已就绪，可拖至本机文件夹");
    } catch (e) {
      if (generation !== dragGeneration) return;
      if (fromDrag) invoke("release_all_inputs").catch(() => {});
      if (!fromDrag || !String(e).includes("没有正在拖动的文件")) showNoticeToast(`取回失败：${e}`);
    } finally {
      if (generation === dragGeneration) {
        dragPending = false;
        dragOrigin = null;
      }
    }
  }
  el("prepare-copied-files").addEventListener("click", () => takeRemoteFiles(false));

  function tryDragOut(ev) {
    if (!dragOrigin || !state.heldButtons.has("left") || !(ev.buttons & 1) || dragPending) return false;
    const x = ev.clientX, y = ev.clientY;
    if (Math.min(x, y, innerWidth - x, innerHeight - y) > 4 ||
        Math.hypot(x - dragOrigin.x, y - dragOrigin.y) < 12) return false;
    takeRemoteFiles(true);
    return true;
  }

  // ==================== 双向剪贴板同步控制 & 反投毒单向隔离 & 主控 AI 防火墙 ====================
  function currentClipboardStatusText() {
    if (!state.clipboardSyncEnabled) {
      return "已暂停自动同步（可手动推拉）";
    }
    return state.allowRemoteClipboardPull
      ? "✓ 双向实时同步中（反投毒已开启）"
      : "🛡️ 仅本机 → 远端单向同步（禁止远端写回）";
  }

  function applyClipboardSyncPref(enabled) {
    state.clipboardSyncEnabled = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.clipboardSync", state.clipboardSyncEnabled ? "1" : "0");
    } catch (_) {}
    if (el("hud-clipboard-sync-check")) {
      el("hud-clipboard-sync-check").checked = state.clipboardSyncEnabled;
    }
    if (el("settings-clipboard-sync-check")) {
      el("settings-clipboard-sync-check").checked = state.clipboardSyncEnabled;
    }
    const stEl = el("hud-clipboard-status");
    if (stEl) {
      stEl.textContent = currentClipboardStatusText();
    }
    invoke("set_clipboard_sync_enabled", { enabled: state.clipboardSyncEnabled }).catch(() => {});
  }

  function applyAllowRemoteClipboardPullPref(allowed, announce = false) {
    state.allowRemoteClipboardPull = Boolean(allowed);
    try {
      localStorage.setItem(
        "apusdesk.allowRemoteCbPull",
        state.allowRemoteClipboardPull ? "1" : "0"
      );
    } catch (_) {}
    if (el("hud-allow-remote-cb-pull-check")) {
      el("hud-allow-remote-cb-pull-check").checked = state.allowRemoteClipboardPull;
    }
    if (el("settings-allow-remote-cb-pull-check")) {
      el("settings-allow-remote-cb-pull-check").checked = state.allowRemoteClipboardPull;
    }
    const stEl = el("hud-clipboard-status");
    if (stEl) {
      stEl.textContent = currentClipboardStatusText();
    }
    invoke("set_allow_remote_clipboard_pull", {
      allowed: state.allowRemoteClipboardPull,
    }).catch(() => {});
    if (announce) {
      pushAuditLine(
        state.allowRemoteClipboardPull
          ? "已允许远端剪贴板同步回本机（自动剥离终端转义与恶意脚本载荷）"
          : "已开启严格单向剪贴板隔离：禁止远端内容写回本机"
      );
    }
  }

  function applyMcpGuardModePref(mode, announce = false) {
    if (!MCP_GUARD_MODES.has(mode)) return;
    state.mcpGuardMode = mode;
    try {
      localStorage.setItem("apusdesk.mcpGuardMode", mode);
    } catch (_) {}
    if (el("hud-shield-btn")) {
      el("hud-shield-btn").textContent = MCP_GUARD_SHORT_LABELS[mode] || "AI防护: 审批 ▾";
    }
    if (el("settings-mcp-guard-select") && el("settings-mcp-guard-select").value !== mode) {
      el("settings-mcp-guard-select").value = mode;
    }
    document.querySelectorAll(".shield-mode-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-guard-mode") === mode);
    });
    if (mode !== "ask_approval") {
      state.approvalQueue.length = 0;
      renderActiveApprovalBanner();
    }
    invoke("set_controller_mcp_guard_mode", { mode }).catch(() => {});
    if (announce) {
      pushAuditLine(`主控端 AI 防火墙已切换为「${MCP_GUARD_AUDIT_NAMES[mode] || mode}」`);
    }
  }

  function showSecurityToast(msg, tone = "security") {
    const box = el("security-toast");
    if (!box || !msg) return;
    box.textContent = msg;
    box.classList.toggle("info-toast", tone === "info");
    box.classList.remove("hidden");
    if (state.securityToastTimer) {
      clearTimeout(state.securityToastTimer);
    }
    state.securityToastTimer = setTimeout(() => {
      box.classList.add("hidden");
    }, 4200);
  }

  function showNoticeToast(msg) {
    showSecurityToast(msg, "info");
  }

  let inputWarningTimer;
  let lastInputError = -Infinity;
  function updateInputWarning(restricted) {
    clearTimeout(inputWarningTimer);
    const visible = restricted && state.connected && el("human-control-toggle").checked;
    el("input-warning").classList.toggle("hidden", !visible);
    if (visible) {
      // The host refreshes this condition on its 200–600 ms heartbeat.
      inputWarningTimer = setTimeout(() => updateInputWarning(false), 3000);
    }
  }
  listen("zerotwo://input-restriction", ({ payload }) => updateInputWarning(payload === true));

  function inputFailed(error) {
    const now = performance.now();
    if (!state.connected || !el("human-control-toggle").checked ||
        !el("input-warning").classList.contains("hidden") || now - lastInputError < 4000) return;
    lastInputError = now;
    showSecurityToast(`键鼠操作失败：${error}`);
  }

  const pointer = el("remote-pointer");
  function renderRemotePointer() {
    const m = state.monitor;
    const p = state.remotePosition;
    if (!state.showRemoteCursor || !state.connected || !m || !p || state.remoteCursorCss === "none") {
      pointer.classList.add("hidden");
      return;
    }
    const x = (p.x - m.logical_x) / m.logical_width;
    const y = (p.y - m.logical_y) / m.logical_height;
    const rect = getCachedCanvasRect();
    const overlapsLocal = state.pointerInWindow &&
      Math.hypot(rect.left + x * rect.width - state.pointerClientX,
                 rect.top + y * rect.height - state.pointerClientY) < 5;
    const px = x * rect.width - 1;
    const py = y * rect.height - 1;
    pointer.classList.toggle("hidden", overlapsLocal || !(x >= 0 && x < 1 && y >= 0 && y < 1));
    pointer.style.transform = `translate3d(${px.toFixed(1)}px, ${py.toFixed(1)}px, 0)`;
  }

  listen("zerotwo://cursor-position", ({ payload }) => {
    if (!state.connected || !state.showRemoteCursor || !payload) return;
    state.remotePosition = payload;
    renderRemotePointer();
  });

  const cursorChecks = [el("settings-remote-cursor-check"), el("hud-remote-cursor-check")];
  for (const check of cursorChecks) {
    check.checked = state.showRemoteCursor;
    check.addEventListener("change", () => {
      state.showRemoteCursor = check.checked;
      for (const other of cursorChecks) other.checked = check.checked;
      try { localStorage.setItem("apusdesk.showRemoteCursor", check.checked ? "1" : "0"); } catch (_) {}
      resetRemoteCursorStyle();
      syncStageCursorStyle();
      if (state.connected) onQualityChange();
    });
  }

  function syncStageCursorStyle() {
    renderRemotePointer();
    const stage = el("stage-container");
    if (!stage) return;
    const controlActive = state.connected && Boolean(el("human-control-toggle")?.checked);
    const desired = controlActive && state.showRemoteCursor ? state.remoteCursorCss : "";
    if (stage.style.cursor !== desired) {
      stage.style.cursor = desired;
    }
  }

  function applyRemoteCursorShapeByte(cursorByte) {
    if (!state.showRemoteCursor) return;
    if (typeof cursorByte !== "number" || cursorByte < 0 || cursorByte >= REMOTE_CURSOR_CSS_TABLE.length) {
      return;
    }
    if (state.remoteCursorByte === cursorByte) return;
    state.remoteCursorByte = cursorByte;
    state.remoteCursorCss = REMOTE_CURSOR_CSS_TABLE[cursorByte] || "default";
    syncStageCursorStyle();
  }

  function resetRemoteCursorStyle() {
    state.remotePosition = null;
    pointer.classList.add("hidden");
    state.remoteCursorByte = null;
    state.remoteCursorCss = "";
    const stage = el("stage-container");
    if (stage && stage.style.cursor !== "") {
      stage.style.cursor = "";
    }
  }

  function renderActiveApprovalBanner() {
    const banner = el("mcp-approval-banner");
    if (!banner) return;
    if (state.approvalTimer) {
      clearInterval(state.approvalTimer);
      state.approvalTimer = null;
    }
    if (state.approvalQueue.length === 0) {
      banner.classList.add("hidden");
      return;
    }
    const cur = state.approvalQueue[0];
    const extra = state.approvalQueue.length > 1 ? ` (队列共 ${state.approvalQueue.length} 项)` : "";
    el("mcp-approval-title").textContent = `${cur.title}${extra}`;
    el("mcp-approval-detail").textContent = cur.detail || "";
    const updateCountdown = () => {
      const rem = Math.max(0, Math.ceil((cur.expiresAt - Date.now()) / 1000));
      el("mcp-approval-timer").textContent = `${rem}s 后自动拒绝`;
    };
    updateCountdown();
    state.approvalTimer = setInterval(updateCountdown, 500);
    banner.classList.remove("hidden");
  }

  async function submitMcpApprovalDecision(decision) {
    if (state.approvalQueue.length === 0) return;
    const cur = state.approvalQueue.shift();
    renderActiveApprovalBanner();
    await invoke("resolve_mcp_approval", { id: cur.id, decision }).catch(() => {});
    if (decision === "allow_once") {
      pushAuditLine(`已批准 AI 高危操作: ${cur.title}`);
    } else if (decision === "deny_and_trip_kill_switch") {
      setKillSwitchUi(true);
      pushAuditLine(`🛡️ 已拒绝 AI 高危操作「${cur.title}」并立即触发紧急急停！`, true);
    } else {
      pushAuditLine(`🛡️ 已拒绝本次 AI 高危操作: ${cur.title}`);
    }
    if (state.connected) {
      el("stage-container").focus();
    }
  }

  el("mcp-approve-allow-btn").addEventListener("click", () => {
    submitMcpApprovalDecision("allow_once");
  });
  el("mcp-approve-deny-btn").addEventListener("click", () => {
    submitMcpApprovalDecision("deny_once");
  });
  el("mcp-approve-kill-btn").addEventListener("click", () => {
    submitMcpApprovalDecision("deny_and_trip_kill_switch");
  });

  document.querySelectorAll(".shield-mode-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-guard-mode");
      applyMcpGuardModePref(mode, true);
      shieldPopover.classList.add("hidden");
      scheduleHudCollapse(850);
      if (state.connected) el("stage-container").focus();
    });
  });

  el("settings-mcp-guard-select").addEventListener("change", (ev) => {
    applyMcpGuardModePref(ev.target.value, true);
  });

  listen("zerotwo://mcp-approval-request", (event) => {
    const p = event.payload;
    if (!p) return;
    state.approvalQueue.push({
      id: p.id,
      title: p.title,
      detail: p.detail,
      expiresAt: Date.now() + (Number(p.timeout_secs) || 30) * 1000,
    });
    pushAuditLine(`🛡️ 主控安全盾挂起 AI 高危请求: ${p.title}`);
    renderActiveApprovalBanner();
  });

  listen("zerotwo://mcp-approval-expired", (event) => {
    const p = event.payload;
    if (!p) return;
    state.approvalQueue = state.approvalQueue.filter((item) => item.id !== p.id);
    renderActiveApprovalBanner();
    pushAuditLine(`🛡️ AI 高危请求超时未确认，已自动拒绝: ${p.title}`);
  });

  listen("zerotwo://security-alert", (event) => {
    const msg = event.payload?.message;
    if (msg) {
      showSecurityToast(msg);
      pushAuditLine(msg, true);
    }
  });

  function applyMacCmdCtrlPref(enabled) {
    state.macCmdAsCtrl = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.macCmdAsCtrl", state.macCmdAsCtrl ? "1" : "0");
    } catch (_) {}
    if (el("hud-mac-cmd-ctrl-check")) {
      el("hud-mac-cmd-ctrl-check").checked = state.macCmdAsCtrl;
    }
  }

  applyClipboardSyncPref(state.clipboardSyncEnabled);
  applyAllowRemoteClipboardPullPref(state.allowRemoteClipboardPull, false);
  applyMcpGuardModePref(state.mcpGuardMode, false);
  applyMacCmdCtrlPref(state.macCmdAsCtrl);

  el("hud-clipboard-sync-check").addEventListener("change", (ev) => {
    applyClipboardSyncPref(ev.target.checked);
  });
  el("settings-clipboard-sync-check").addEventListener("change", (ev) => {
    applyClipboardSyncPref(ev.target.checked);
  });
  el("hud-allow-remote-cb-pull-check").addEventListener("change", (ev) => {
    applyAllowRemoteClipboardPullPref(ev.target.checked, true);
  });
  el("settings-allow-remote-cb-pull-check").addEventListener("change", (ev) => {
    applyAllowRemoteClipboardPullPref(ev.target.checked, true);
  });
  el("hud-mac-cmd-ctrl-check").addEventListener("change", (ev) => {
    applyMacCmdCtrlPref(ev.target.checked);
  });

  function flashClipboardStatus(msg) {
    const stEl = el("hud-clipboard-status");
    if (!stEl) return;
    stEl.textContent = msg;
    setTimeout(() => {
      stEl.textContent = currentClipboardStatusText();
    }, 1800);
  }

  el("cb-push-btn").addEventListener("click", async () => {
    try {
      const chars = await invoke("sync_local_clipboard_to_remote", { force: true });
      flashClipboardStatus(chars > 0 ? `✓ 已同步 ${chars} 字到远端` : "本机剪贴板为空");
    } catch (e) {
      flashClipboardStatus(`同步失败: ${e}`);
    }
    el("stage-container").focus();
  });

  el("cb-pull-btn").addEventListener("click", async () => {
    try {
      const chars = await invoke("pull_remote_clipboard_to_local", { force: true });
      flashClipboardStatus(chars > 0 ? `✓ 已提取远端 ${chars} 字到本机` : "远端剪贴板为空");
    } catch (e) {
      flashClipboardStatus(`提取失败: ${e}`);
    }
    el("stage-container").focus();
  });

  el("cb-type-btn").addEventListener("click", async () => {
    clipboardPopover.classList.add("hidden");
    el("stage-container").focus();
    try {
      const chars = await invoke("type_local_clipboard_to_remote");
      pushAuditLine(`已将本机剪贴板 (${chars} 字) 模拟键入到远端窗口`);
    } catch (e) {
      pushAuditLine(`模拟键入剪贴板失败: ${e}`);
    }
  });

  listen("zerotwo://clipboard-synced", (event) => {
    const p = event.payload;
    if (!p) return;
    if (p.direction === "to_remote") {
      flashClipboardStatus(`↑ 已自动同步 ${p.chars} 字到远端`);
    } else if (p.direction === "to_local") {
      flashClipboardStatus(`↓ 已自动同步远端 ${p.chars} 字到本机`);
    }
  });

  window.addEventListener("focus", () => {
    if (state.connected && state.clipboardSyncEnabled) {
      invoke("sync_local_clipboard_to_remote", { force: false }).catch(() => {});
    }
  });

  el("hud-refresh-idr-btn").addEventListener("click", () => {
    requestPliKeyframe();
    qualityPopover.classList.add("hidden");
    el("stage-container").focus();
  });

  window.addEventListener("mousedown", (ev) => {
    if (anyHudPopoverOpen() && !hud.contains(ev.target)) {
      closeAllHudPopovers();
      scheduleHudCollapse(600);
    }
  });

  // 原生全屏模式切换
  async function updateFullscreenUi(nextVal) {
    state.isFullscreen = Boolean(nextVal);
    el("hud-fullscreen-btn").textContent = state.isFullscreen ? "退出全屏" : "全屏";
    setTimeout(() => applyViewModeLayout(false), 50);
  }

  el("hud-fullscreen-btn").addEventListener("click", async () => {
    try {
      const next = await invoke("toggle_fullscreen");
      await updateFullscreenUi(next);
    } catch (_) {
      if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen().catch(() => {});
        await updateFullscreenUi(true);
      } else {
        await document.exitFullscreen().catch(() => {});
        await updateFullscreenUi(false);
      }
    }
    el("stage-container").focus();
  });

  // Serialize native transitions so a fast disconnect can't race the initial fit.
  let windowTransition = Promise.resolve();
  function switchSessionWindow(inSession) {
    const autoFit = inSession && state.autoFitWindow && !state.isFullscreen;
    windowTransition = windowTransition.then(async () => {
      await invoke("set_remote_session_mode", { inSession, autoFit });
      if (autoFit && state.connected && !state.isFullscreen) {
        await fitControllerWindowToRemote(1.0, true);
      }
    }).catch((err) => console.warn("set_remote_session_mode:", err));
    return windowTransition;
  }

  function enterImmersiveSessionView(deviceName, rttMs) {
    document.body.classList.add("in-session");
    el("session-view").classList.remove("hidden");
    switchSessionWindow(true);
    el("hud-mini-title").textContent = deviceName || "远程桌面";
    el("hud-mini-rtt").textContent = `${rttMs} ms`;
    closeAllHudPopovers();
    applyViewModeLayout(true);
    expandHud();
    // 连接成功后短暂展示 2.2 秒工具条，随后自动收起为顶部微胶囊，把 100% 画面留给远程桌面
    scheduleHudCollapse(2200);
    setTimeout(() => el("stage-container").focus(), 30);
  }

  async function exitImmersiveSessionView() {
    clearHudCollapseTimer();
    closeAllHudPopovers();
    if (document.fullscreenElement) {
      await document.exitFullscreen().catch(() => {});
    }
    await switchSessionWindow(false);
    await updateFullscreenUi(false);
    el("session-view").classList.add("hidden");
    document.body.classList.remove("in-session");
    refreshHostedAgentInfo();
  }

  function selectedMonitorId() {
    const raw = el("monitor-select").value;
    if (raw !== "") {
      const parsed = Number(raw);
      if (Number.isFinite(parsed)) return parsed;
    }
    if (state.monitors.length > 0 && typeof state.monitor?.id === "number") {
      return state.monitor.id;
    }
    return null;
  }

  function selectedCodec() {
    const chosen = el("codec-select").value || "h264_annex_b";
    if (chosen === "h264_annex_b" && !("VideoDecoder" in window)) {
      return "jpeg";
    }
    return chosen;
  }

  function showError(msg) {
    const box = el("conn-error");
    if (!msg) {
      box.classList.add("hidden");
      box.textContent = "";
    } else {
      box.textContent = msg;
      box.classList.remove("hidden");
    }
  }

  function setKillSwitchUi(tripped) {
    state.killSwitchTripped = tripped;
    const btn = el("kill-switch-btn");
    const dot = el("status-badge");
    const miniDot = el("hud-mini-dot");
    if (tripped) {
      btn.textContent = "恢复 AI";
      btn.classList.add("armed-resume");
      dot.className = "hud-dot-halted";
      miniDot.className = "hud-dot-halted";
      expandHud();
    } else {
      btn.textContent = "急停 AI";
      btn.classList.remove("armed-resume");
      dot.className = "hud-dot-ok";
      miniDot.className = "hud-dot";
    }
  }

  function pushAuditLine(text, isAiTarget = false) {
    const feed = el("audit-feed");
    if (feed.querySelector(".muted-empty")) feed.innerHTML = "";
    const li = document.createElement("li");
    li.className = isAiTarget ? "audit-item ai-target" : "audit-item";
    const ts = new Date().toLocaleTimeString();
    li.textContent = `[${ts}] ${text}`;
    feed.prepend(li);
    while (feed.children.length > 40) {
      feed.removeChild(feed.lastChild);
    }
  }

  function stripSocketAddrPort(addrStr) {
    if (!addrStr) return "";
    if (addrStr.startsWith("[")) {
      const end = addrStr.indexOf("]");
      return end > 1 ? addrStr.slice(1, end) : addrStr;
    }
    const lastColon = addrStr.lastIndexOf(":");
    return lastColon > 0 ? addrStr.slice(0, lastColon) : addrStr;
  }

  function seqIsNewer(candidate, reference) {
    if (reference === null || reference === undefined) return true;
    const diff = (candidate - reference) >>> 0;
    return diff !== 0 && diff < 0x80000000;
  }

  function clearPendingDoubleDown() {
    if (state.pendingDoubleDown) {
      clearTimeout(state.pendingDoubleDown.timer);
      state.pendingDoubleDown = null;
    }
  }

  function flushPendingDoubleDown() {
    if (!state.pendingDoubleDown) return;
    const pending = state.pendingDoubleDown;
    clearTimeout(pending.timer);
    state.pendingDoubleDown = null;
    state.suppressNextDblClick = true;
    if (!state.connected || !el("human-control-toggle").checked) return;
    state.heldButtons.add("left");
    invoke("send_mouse_button", {
      monitorId: pending.monitorId,
      logicalX: pending.lx,
      logicalY: pending.ly,
      button: "left",
      pressed: true,
      double: false,
    }).catch(inputFailed);
  }

  function clearInputTimers() {
    if (state.pointerFlushTimer) {
      clearTimeout(state.pointerFlushTimer);
      state.pointerFlushTimer = null;
    }
    state.queuedPointer = null;
    state.wheelAccumX = 0;
    state.wheelAccumY = 0;
    state.wheelBurstDelivered = false;
    state.wheelTarget = null;
  }

  function releaseAllHeldInputs() {
    dragOrigin = null;
    clearPendingDoubleDown();
    clearInputTimers();
    state.suppressNextDblClick = false;
    state.pendingMacMeta = null;
    const hadHeld = state.heldKeys.size > 0 || state.heldButtons.size > 0;
    state.heldKeys.clear();
    state.codeToHeldKey.clear();
    state.heldButtons.clear();
    if (state.connected && hadHeld) {
      invoke("release_all_inputs").catch(() => {});
    }
  }

  let pendingVideoFrame = null;
  let pendingBitmapBatches = [];
  let vsyncRafId = null;

  function clearPendingBitmapBatches() {
    for (const batch of pendingBitmapBatches) {
      for (const item of batch.decoded) {
        item?.bmp?.close?.();
      }
    }
    pendingBitmapBatches = [];
  }

  function hasPendingDecodedFrames() {
    if (pendingVideoFrame !== null) return true;
    return pendingBitmapBatches.some(
      (batch) => Array.isArray(batch?.decoded) && batch.decoded.length > 0
    );
  }

  function discardPendingFrames() {
    if (state.connected && document.hidden && hasPendingDecodedFrames()) {
      state.hiddenDroppedFrames = true;
    }
    pendingVideoFrame?.close();
    pendingVideoFrame = null;
    clearPendingBitmapBatches();
  }

  function vsyncPresentTick() {
    vsyncRafId = null;
    if (!state.connected || document.hidden) {
      discardPendingFrames();
      return;
    }

    const vFrame = pendingVideoFrame;
    pendingVideoFrame = null;
    if (vFrame) {
      try {
        const vw = vFrame.displayWidth;
        const vh = vFrame.displayHeight;
        if (desktopPresenter.presentFull(vw, vh, vFrame)) {
          overlayCanvas.width = vw;
          overlayCanvas.height = vh;
          applyViewModeLayout(false);
        }
        state.framesThisSec++;
        state.hasRenderedFrame = true;
      } finally {
        vFrame.close();
      }
    }

    if (pendingBitmapBatches.length > 0) {
      const batches = pendingBitmapBatches;
      pendingBitmapBatches = [];
      let anyUploaded = false;
      let anyMotionBatch = false;
      let anyResized = false;
      let latestW = 0;
      let latestH = 0;
      for (const batch of batches) {
        try {
          const { width, height, decoded, codecLabel, frameId, stationarySharpen, motionCount } = batch;
          if (!decoded || decoded.length === 0) continue;
          if (!stationarySharpen) {
            anyMotionBatch = true;
          }
          const { r, bmp } = decoded[0];
          const effW = width || bmp.width;
          const effH = height || bmp.height;
          latestW = effW;
          latestH = effH;
          const full =
            decoded.length === 1 &&
            !r.x &&
            !r.y &&
            (!r.w || r.w === effW) &&
            (!r.h || r.h === effH);
          if (full && batches.length === 1) {
            if (
              desktopPresenter.presentFull(
                bmp.width,
                bmp.height,
                bmp,
                Boolean(stationarySharpen)
              )
            ) {
              anyResized = true;
            }
          } else {
            if (desktopPresenter.uploadRects(effW, effH, decoded)) {
              anyResized = true;
            }
            anyUploaded = true;
          }
          state.latestCodecLabel = codecLabel;
          state.lastRenderedFrameId = frameId;
          state.hasRenderedFrame = true;
          if (!stationarySharpen) {
            state.motionFramesThisSec += motionCount;
            state.framesThisSec++;
          }
        } finally {
          for (const item of batch.decoded) {
            item?.bmp?.close?.();
          }
        }
      }
      if (anyUploaded) {
        if (anyMotionBatch) {
          desktopPresenter.flushMotionDraw();
        } else {
          desktopPresenter.flushStationaryHqDraw();
        }
      }
      if (anyResized && latestW > 0 && latestH > 0) {
        overlayCanvas.width = latestW;
        overlayCanvas.height = latestH;
        applyViewModeLayout(false);
      }
    }
    if (state.hasRenderedFrame && state.firstFrameTiming) {
      const { start, connected, label, handshake } = state.firstFrameTiming;
      state.firstFrameTiming = null;
      const total = Math.round(performance.now() - start);
      pushAuditLine(`${label}首帧 ${total} ms（连接 ${Math.round(connected - start)} ms，${handshake}）`);
    }
  }

  function scheduleVsyncPresent() {
    if (vsyncRafId !== null) return;
    if (!state.connected || document.hidden) return;
    vsyncRafId = requestAnimationFrame(vsyncPresentTick);
  }

  function closeHardwareDecoder() {
    if (vsyncRafId !== null) {
      cancelAnimationFrame(vsyncRafId);
      vsyncRafId = null;
    }
    desktopPresenter.cancelPendingHq();
    discardPendingFrames();
    if (state.hwDecoder) {
      try {
        if (state.hwDecoder.state !== "closed") {
          state.hwDecoder.close();
        }
      } catch (_) {}
      state.hwDecoder = null;
    }
    state.hwCodecConfigured = null;
    state.h264AwaitingKeyframe = true;
    state.lastH264FrameId = null;
  }

  function requestPliKeyframe(force = false) {
    if (!state.connected) return;
    const now = performance.now();
    if (!force && now - state.lastPliSentAt < 120) return;
    state.lastPliSentAt = now;
    invoke("request_keyframe").catch(() => {});
  }

  async function resetDisconnectedUi(reasonText = null) {
    resetFileDrag();
    clearPendingDoubleDown();
    clearInputTimers();
    state.suppressNextDblClick = false;
    state.heldKeys.clear();
    state.codeToHeldKey.clear();
    state.heldButtons.clear();
    state.hwConsecutiveErrors = 0;
    closeHardwareDecoder();
    state.connected = false;
    updateInputWarning(false);
    state.mediaSessionGen = (state.mediaSessionGen + 1) >>> 0;
    state.mediaWakeupPending = false;
    state.hasRenderedFrame = false;
    state.lastRenderedFrameId = null;
    state.hiddenDroppedFrames = false;
    resetRemoteCursorStyle();
    state.approvalQueue.length = 0;
    renderActiveApprovalBanner();
    await exitImmersiveSessionView();
    refreshConnectionHistory();
    if (reasonText) pushAuditLine(reasonText);
  }

  // Probe local Virtual Overlay IPs & IPC Hub path on startup
  async function initProbe() {
    try {
      const res = await invoke("probe_local_network");
      el("ipc-path-box").textContent = res.ipc_hub_path;
      const list = el("local-ips-list");
      list.innerHTML = "";
      if (!res.candidates || res.candidates.length === 0) {
        list.innerHTML = '<li class="muted-empty">未检测到可用外部网卡</li>';
      } else {
        const kindNameMap = {
          lan: "局域网",
          public_ipv6: "公网 IPv6",
          stun_reflexive: "STUN 公网映射",
        };
        for (const c of res.candidates) {
          const li = document.createElement("li");
          li.className = "ip-item";
          const prov = c.kind.provider ? (providerNameMap[c.kind.provider] || c.kind.provider) : "";
          const kindLabel = c.kind.kind === "virtual_overlay"
            ? `外部虚拟网 (${prov})`
            : (kindNameMap[c.kind.kind] || c.kind.kind);
          const ipSpan = document.createElement("span");
          ipSpan.textContent = c.addr;
          const rightWrap = document.createElement("span");
          rightWrap.className = "ip-item-right";
          const kindSpan = document.createElement("span");
          kindSpan.className = "ip-kind";
          kindSpan.textContent = kindLabel;
          const copyBtn = document.createElement("button");
          copyBtn.className = "icon-btn";
          copyBtn.style.padding = "2px 7px";
          copyBtn.style.fontSize = "11px";
          copyBtn.textContent = "复制";
          copyBtn.title = `一键复制 ${c.addr}`;
          copyBtn.addEventListener("click", async () => {
            await navigator.clipboard.writeText(c.addr).catch(() => {});
            copyBtn.textContent = "已复制";
            setTimeout(() => { copyBtn.textContent = "复制"; }, 1200);
          });
          rightWrap.appendChild(kindSpan);
          rightWrap.appendChild(copyBtn);
          li.appendChild(ipSpan);
          li.appendChild(rightWrap);
          list.appendChild(li);
        }
      }
    } catch (e) {
      console.warn("probe_local_network:", e);
    }
  }

  // LAN Zero-Config Auto-Discovery
  async function scanLanPeers() {
    const btn = el("scan-lan-btn");
    const list = el("lan-peers-list");
    btn.disabled = true;
    btn.textContent = "扫描中...";
    try {
      const peers = await invoke("discover_lan_devices", { waitMs: 550 });
      list.innerHTML = "";
      if (!peers || peers.length === 0) {
        list.innerHTML = '<li class="muted-empty">暂未发现其他局域网设备（跨网请输入对方 Tailscale/EasyTier/IPv6/公网 IP 或使用免输连接码连接）</li>';
      } else {
        for (const p of peers) {
          const isSelf = Boolean(selfCertFingerprint && p.cert_fingerprint === selfCertFingerprint);
          const li = document.createElement("li");
          li.className = "lan-peer-item";
          li.title = isSelf ? "这是当前电脑本机" : "点击自动填入地址并绑定证书指纹";

          const top = document.createElement("div");
          top.className = "lan-peer-top";
          const nameSpan = document.createElement("span");
          nameSpan.textContent = isSelf ? `${p.device_name} (本机)` : p.device_name;
          const osSpan = document.createElement("span");
          osSpan.className = "ip-kind";
          osSpan.textContent = `${p.os}/${p.arch}`;
          top.appendChild(nameSpan);
          top.appendChild(osSpan);

          const sub = document.createElement("div");
          sub.className = "lan-peer-sub";
          sub.textContent = `${p.primary_addr}`;

          li.appendChild(top);
          li.appendChild(sub);
          li.addEventListener("click", () => {
            switchTab("direct");
            el("direct-addr").value = p.primary_addr;
            el("direct-fp").value = p.cert_fingerprint;
            showError(null);
            pushAuditLine(`已选中局域网设备 '${p.device_name}' (${p.primary_addr})`);
            el("direct-token").focus();
          });
          list.appendChild(li);
        }
      }
    } catch (e) {
      list.innerHTML = '<li class="muted-empty">局域网扫描暂不可用</li>';
      console.warn("discover_lan_devices:", e);
    } finally {
      btn.disabled = false;
      btn.textContent = "刷新列表";
    }
  }

  el("scan-lan-btn").addEventListener("click", scanLanPeers);

  // ==================== 发起远程桌面连接 & 断线自动重连状态机 ====================
  function wakeReconnectWaiter() {
    if (state.reconnectWakeResolve) {
      const resolve = state.reconnectWakeResolve;
      state.reconnectWakeResolve = null;
      resolve();
    }
  }

  function waitReconnectDelay(ms) {
    return new Promise((resolve) => {
      let timer = null;
      state.reconnectWakeResolve = () => {
        if (timer) clearTimeout(timer);
        state.reconnectWakeResolve = null;
        resolve();
      };
      timer = setTimeout(() => {
        state.reconnectWakeResolve = null;
        resolve();
      }, ms);
    });
  }

  function applyConnectedSessionInfo(info, isReconnect, start) {
    state.firstFrameTiming = {
      start,
      connected: performance.now(),
      label: isReconnect ? "重连" : "连接",
      handshake: info.used_zero_rtt ? "QUIC 0-RTT" : "QUIC 1-RTT",
    };
    resetFileDrag();
    canDragFiles = info.system?.permission === "full_access";
    state.connected = true;
    lastInputError = -Infinity;
    updateInputWarning(false);
    state.reconnecting = false;
    state.manualDisconnect = false;
    state.mediaSessionGen = (state.mediaSessionGen + 1) >>> 0;
    state.mediaWakeupPending = false;
    state.lastRenderedFrameId = null;
    state.hiddenDroppedFrames = false;
    state.mediaStats = null;
    state.pipeline = null;
    state.decoderFallback = null;
    state.latestCodecLabel = "";
    state.framesThisSec = state.motionFramesThisSec = 0;
    fpsSampleAt = performance.now();
    el("codec-metric").textContent = "—";
    el("codec-metric").title = "";
    el("codec-metric").classList.remove("fallback");
    el("pipeline-details").textContent = "等待视频统计…";
    state.hasRenderedFrame = false;
    state.h264AwaitingKeyframe = true;
    state.lastH264FrameId = null;
    resetRemoteCursorStyle();
    state.remoteOs = (info.system?.os || "").toLowerCase();

    el("reconnect-overlay").classList.add("hidden");

    const monSelect = el("monitor-select");
    monSelect.innerHTML = "";
    let needResendMonitorStream = false;
    if (info.system && info.system.monitors && info.system.monitors.length > 0) {
      state.monitors = info.system.monitors;
      const primary = info.system.monitors.find((m) => m.is_primary) || info.system.monitors[0];
      const preferred =
        isReconnect && state.preferredMonitorId !== null
          ? info.system.monitors.find((m) => m.id === state.preferredMonitorId)
          : null;
      const chosen = preferred || primary;
      state.monitor = chosen;
      if (preferred && preferred.id !== primary.id) {
        needResendMonitorStream = true;
      }
      for (const m of info.system.monitors) {
        const opt = document.createElement("option");
        opt.value = String(m.id);
        opt.textContent = `${m.name} (${m.logical_width}x${m.logical_height})`;
        if (m.id === chosen.id) opt.selected = true;
        monSelect.appendChild(opt);
      }
      monSelect.classList.toggle("hidden", info.system.monitors.length <= 1);
    } else {
      state.monitors = [];
      monSelect.classList.add("hidden");
    }

    const hostTitle = info.device_name || info.remote_addr;
    state.hostDisplayName = hostTitle;
    const isExtOverlay = String(info.path_label || "").startsWith("Virtual Overlay");
    const routeTag = isExtOverlay ? "虚拟网" : "直连";
    const badgedTitle = `${hostTitle} · ${routeTag}`;
    el("path-badge").textContent = badgedTitle;
    el("path-badge").title = `${hostTitle} (${info.remote_addr || ""} · ${info.path_label || routeTag})`;
    el("hud-mini-title").textContent = badgedTitle;
    el("rtt-metric").textContent = `${info.rtt_ms} ms`;
    el("hud-mini-rtt").textContent = `${info.rtt_ms} ms`;
    el("ipc-path-box").textContent = info.ipc_hub_path;
    setKillSwitchUi(Boolean(info.system && info.system.kill_switch_tripped));

    if (needResendMonitorStream) {
      invoke("update_stream_quality", {
        monitorId: state.monitor.id,
        hideCursor: !state.showRemoteCursor,
        fps: Number(el("fps-select").value),
        maxDimension: Number(el("res-select").value),
        quality: selectedQuality(),
        codec: selectedCodec(),
      }).catch(() => {});
    }

    if (state.lastConnectParams && info.cert_fingerprint) {
      state.lastConnectParams.fingerprint = info.cert_fingerprint;
    }

    if (isReconnect) {
      applyViewModeLayout(false);
      pushAuditLine(`网络已恢复，已自动重新连接 ${hostTitle} (${info.path_label})`);
      scheduleHudCollapse(1600);
      setTimeout(() => el("stage-container").focus(), 30);
    } else {
      pushAuditLine(`已连接远程桌面 ${hostTitle}：${info.path_label} (${info.remote_addr})`);
      enterImmersiveSessionView(hostTitle, info.rtt_ms);
    }
    drainMediaFrames();
  }

  async function cancelReconnectAndExit(reasonText = "已退出远控连接") {
    state.manualDisconnect = true;
    state.reconnecting = false;
    wakeReconnectWaiter();
    el("reconnect-overlay").classList.add("hidden");
    releaseAllHeldInputs();
    await invoke("disconnect_session").catch(() => {});
    await resetDisconnectedUi(reasonText);
  }

  async function runAutoReconnectLoop() {
    if (state.reconnecting || state.manualDisconnect || !state.lastConnectParams) return;
    const reconnectStart = performance.now();
    resetFileDrag();
    state.reconnecting = true;
    state.connected = false;
    updateInputWarning(false);

    clearPendingDoubleDown();
    clearInputTimers();
    resetRemoteCursorStyle();
    state.suppressNextDblClick = false;
    state.heldKeys.clear();
    state.codeToHeldKey.clear();
    state.heldButtons.clear();
    closeHardwareDecoder();
    state.mediaSessionGen = (state.mediaSessionGen + 1) >>> 0;
    state.mediaWakeupPending = false;
    state.hiddenDroppedFrames = false;

    el("status-badge").className = "hud-dot-warn";
    el("hud-mini-dot").className = "hud-dot-warn";
    el("reconnect-overlay").classList.remove("hidden");
    pushAuditLine("检测到连接中断，正在尝试快速自动重连...");

    for (
      let attempt = 1;
      attempt <= MAX_AUTO_RECONNECT_ATTEMPTS && !state.manualDisconnect;
      attempt++
    ) {
      const backoffMs =
        AUTO_RECONNECT_BACKOFFS_MS[attempt - 1] ??
        AUTO_RECONNECT_BACKOFFS_MS[AUTO_RECONNECT_BACKOFFS_MS.length - 1];
      el("reconnect-title").textContent = `连接中断，正在自动重连 (${attempt}/${MAX_AUTO_RECONNECT_ATTEMPTS})...`;
      el("reconnect-sub").textContent =
        attempt === 1
          ? "正在立即尝试恢复加密远控通道（也可随时点击“返回主界面”）..."
          : `正在等待网络恢复（约 ${Math.ceil(backoffMs / 1000)} 秒后第 ${attempt} 次重试，未恢复将自动返回主界面）`;
      el("reconnect-now-btn").disabled = false;

      if (backoffMs > 0) await waitReconnectDelay(backoffMs);
      if (state.manualDisconnect) break;

      el("reconnect-title").textContent = `正在重连远程设备 (${attempt}/${MAX_AUTO_RECONNECT_ATTEMPTS})...`;
      el("reconnect-sub").textContent = "正在握手并恢复画面流，请稍候...";
      el("reconnect-now-btn").disabled = true;

      const dialParams = {
        ...state.lastConnectParams,
        hide_cursor: !state.showRemoteCursor,
        fps: Number(el("fps-select").value),
        max_dimension: Number(el("res-select").value),
        quality: selectedQuality(),
        codec: selectedCodec(),
        timeout_ms: AUTO_RECONNECT_DIAL_TIMEOUT_MS,
      };

      try {
        const info = await invoke("connect_session", { params: dialParams });
        if (state.manualDisconnect) {
          await invoke("disconnect_session").catch(() => {});
          break;
        }
        applyConnectedSessionInfo(info, true, reconnectStart);
        return;
      } catch (err) {
        el("reconnect-now-btn").disabled = false;
        if (state.manualDisconnect) break;
        const msg = String(err);
        if (msg.includes("authentication rejected")) {
          await cancelReconnectAndExit("自动重连终止：对方配对密钥已变更");
          showError("对方配对密钥已刷新或变更，请输入新配对密钥后重新连接。");
          return;
        }
        if (attempt < MAX_AUTO_RECONNECT_ATTEMPTS) {
          el("reconnect-sub").textContent = `第 ${attempt}/${MAX_AUTO_RECONNECT_ATTEMPTS} 次重连未响应，即将继续重试...`;
        }
      }
    }

    if (!state.manualDisconnect) {
      const offlineMsg = "被控端已离线或已关闭，已返回主界面";
      await cancelReconnectAndExit(offlineMsg);
      showNoticeToast(offlineMsg);
      return;
    }
    el("reconnect-overlay").classList.add("hidden");
    state.reconnecting = false;
  }

  el("reconnect-now-btn").addEventListener("click", () => {
    wakeReconnectWaiter();
  });
  el("reconnect-cancel-btn").addEventListener("click", () => {
    cancelReconnectAndExit("已取消自动重连并返回主界面");
  });

  // ==================== 历史连接记录（一键直连 / 星标置顶 / 行内备注 / 删除） ====================
  ["remember-secret-check", "remember-ticket-check"].forEach((id, idx) => {
    const otherId = idx === 0 ? "remember-ticket-check" : "remember-secret-check";
    el(id).addEventListener("change", () => {
      el(otherId).checked = el(id).checked;
    });
  });

  function formatRelativeTime(unixMs) {
    if (!unixMs) return "";
    const diffSec = Math.max(0, Math.floor((Date.now() - unixMs) / 1000));
    if (diffSec < 60) return "刚刚";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
    const d = new Date(unixMs);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function formatOsBadge(osStr) {
    const low = (osStr || "").toLowerCase();
    if (low.includes("win")) return "Windows";
    if (low.includes("mac") || low.includes("darwin")) return "macOS";
    if (low.includes("linux")) return "Linux";
    return "远程主机";
  }

  async function dialWithExplicitParams(params) {
    const dialStart = performance.now();
    if (ticketPrewarmTimer) clearTimeout(ticketPrewarmTimer);
    showError(null);
    state.manualDisconnect = false;
    state.reconnecting = false;
    const btns = [el("connect-btn"), el("connect-ticket-btn")];
    btns.forEach((b) => { b.disabled = true; b.textContent = "正在连接..."; });
    try {
      closeHardwareDecoder();
      const info = await invoke("connect_session", {
        params: { ...params, hide_cursor: !state.showRemoteCursor },
      });
      state.lastConnectParams = { ...params };
      state.preferredMonitorId = null;
      refreshConnectionHistory();
      applyConnectedSessionInfo(info, false, dialStart);
    } catch (err) {
      const raw = String(err || "连接失败");
      if (
        raw.includes("100.126.x.y") ||
        raw.includes("连接码使用了自定义信令节点") ||
        raw.includes("authentication rejected") ||
        raw.includes("配对密钥") ||
        raw.includes("Invalid IP:Port") ||
        raw.includes("InvalidTicket")
      ) {
        showError(raw);
      } else if (raw.includes("timed out waiting for serverless rendezvous answer")) {
        showError(
          `P2P 打洞信令未收到被控端响应（直接尝试的候选地址也均未连通）。\n` +
          `请确认两端都已升级到支持 WSS 的版本，使用相同的信令节点，并从被控端重新复制最新的 ad1_... 连接码。\n` +
          `原始信息：${raw}`
        );
      } else if (
        raw.includes("all P2P candidate paths failed") ||
        raw.includes("QUIC handshake") ||
        raw.includes("timed out") ||
        raw.includes("信令")
      ) {
        showError(
          `P2P 直连未能穿透当前网络（可能处于双侧严格对称 NAT 或被防火墙拦截）。\n` +
          `建议方案：1) 开启路由器 UPnP 或双方公网 IPv6；2) 同局域网请直接输入内网 IP；3) 跨网复杂环境推荐配合 Tailscale / EasyTier / ZeroTier 虚拟网 IP 高速直连。\n` +
          `原始信息：${raw}`
        );
      } else {
        showError(raw);
      }
    } finally {
      btns.forEach((b) => { b.disabled = false; b.textContent = "远程连接"; });
    }
  }

  async function connectFromHistoryEntry(entry, triggerBtn) {
    const hasDirectSecret = entry.mode === "direct" && entry.direct_addr && entry.token;
    const hasTicketSecret = entry.mode !== "direct" && entry.ticket;

    // 同步回填到上方拨号表单，方便查看
    if (entry.mode === "direct") {
      switchTab("direct");
      el("direct-addr").value = entry.direct_addr || "";
      el("direct-token").value = entry.token || "";
      el("direct-fp").value = entry.cert_fingerprint || "";
    } else {
      switchTab("ticket");
      el("ticket-input").value = entry.ticket || "";
      el("rendezvous-check").checked = Boolean(entry.rendezvous);
    }

    if (entry.mode === "direct" && /^100\.126\./.test(String(entry.direct_addr || "").trim())) {
      showError(
        "v0.7.0 已移除内置 100.126.x.y 公共中转，请改用对方局域网 IP、Tailscale/EasyTier 虚拟网 IP、IPv6 或免输连接码 (ad1_...) 进行高速直连"
      );
      return;
    }

    if (!hasDirectSecret && !hasTicketSecret) {
      showError(null);
      if (entry.mode === "direct") {
        el("direct-token").focus();
      } else {
        el("ticket-input").focus();
      }
      return;
    }

    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "连接中...";
    }
    try {
      await dialWithExplicitParams({
        mode: entry.mode,
        ticket: entry.ticket || null,
        direct_addr: entry.direct_addr || null,
        token: entry.token || null,
        fingerprint: entry.cert_fingerprint || null,
        rendezvous: entry.rendezvous !== false,
        signal_endpoint: null,
        fps: Number(el("fps-select").value),
        max_dimension: Number(el("res-select").value),
        quality: selectedQuality(),
        codec: selectedCodec(),
        remember_secret: true,
      });
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = "一键连接";
      }
    }
  }

  function renderConnectionHistory(entries) {
    const card = el("history-card");
    const list = el("history-list");
    const countEl = el("history-count");
    if (!Array.isArray(entries) || entries.length === 0) {
      card.classList.add("hidden");
      list.innerHTML = "";
      countEl.textContent = "0";
      return;
    }

    card.classList.remove("hidden");
    countEl.textContent = String(entries.length);
    list.innerHTML = "";

    for (const entry of entries) {
      const li = document.createElement("li");
      li.className = entry.pinned ? "history-tile is-pinned" : "history-tile";
      if (entry.mode === "ticket" && entry.ticket && entry.rendezvous !== false) {
        const triggerPrewarm = () => scheduleTicketSignalingPrewarm(entry.ticket);
        li.addEventListener("pointerenter", triggerPrewarm);
        li.addEventListener("focusin", triggerPrewarm);
      }

      const top = document.createElement("div");
      top.className = "hist-top";

      const titleWrap = document.createElement("div");
      titleWrap.className = "hist-title-wrap";

      const osBadge = document.createElement("span");
      osBadge.className = "os-badge";
      osBadge.textContent = formatOsBadge(entry.os);

      const displayName = entry.alias || entry.device_name || entry.direct_addr || "远程设备";
      const nameSpan = document.createElement("span");
      nameSpan.className = "hist-name";
      nameSpan.textContent = displayName;
      nameSpan.title = entry.alias
        ? `${entry.alias} (主机名: ${entry.device_name})`
        : displayName;

      titleWrap.appendChild(osBadge);
      titleWrap.appendChild(nameSpan);

      const tools = document.createElement("div");
      tools.className = "hist-tools";

      const pinBtn = document.createElement("button");
      pinBtn.className = entry.pinned ? "tool-mini-btn pinned-star" : "tool-mini-btn";
      pinBtn.textContent = entry.pinned ? "★" : "☆";
      pinBtn.title = entry.pinned ? "取消置顶" : "置顶常用设备";
      pinBtn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const updated = await invoke("toggle_pin_connection_history", { id: entry.id }).catch(() => null);
        if (updated) renderConnectionHistory(updated);
      });

      const editBtn = document.createElement("button");
      editBtn.className = "tool-mini-btn";
      editBtn.textContent = "✎";
      editBtn.title = "设置设备备注名称（如：移动云电脑）";
      editBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (titleWrap.querySelector("input")) return;
        const inp = document.createElement("input");
        inp.type = "text";
        inp.className = "hist-rename-input";
        inp.value = entry.alias || entry.device_name || "";
        inp.placeholder = "输入备注名称，回车保存";
        nameSpan.classList.add("hidden");
        titleWrap.appendChild(inp);
        inp.focus();
        inp.select();

        let committed = false;
        const commitRename = async (cancel = false) => {
          if (committed) return;
          committed = true;
          if (cancel) {
            inp.remove();
            nameSpan.classList.remove("hidden");
            return;
          }
          const nextAlias = inp.value.trim();
          const updated = await invoke("rename_connection_history", {
            id: entry.id,
            alias: nextAlias.length > 0 && nextAlias !== entry.device_name ? nextAlias : null,
          }).catch(() => null);
          if (updated) {
            renderConnectionHistory(updated);
          } else {
            inp.remove();
            nameSpan.classList.remove("hidden");
          }
        };

        inp.addEventListener("keydown", (ke) => {
          if (ke.key === "Enter") {
            ke.preventDefault();
            commitRename(false);
          } else if (ke.key === "Escape") {
            ke.preventDefault();
            commitRename(true);
          }
        });
        inp.addEventListener("blur", () => commitRename(false));
      });

      const delBtn = document.createElement("button");
      delBtn.className = "tool-mini-btn del-btn";
      delBtn.textContent = "✕";
      delBtn.title = "删除此条历史记录";
      delBtn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const updated = await invoke("delete_connection_history", { id: entry.id }).catch(() => null);
        if (updated) renderConnectionHistory(updated);
      });

      tools.appendChild(pinBtn);
      tools.appendChild(editBtn);
      tools.appendChild(delBtn);
      top.appendChild(titleWrap);
      top.appendChild(tools);

      const mid = document.createElement("div");
      mid.className = "hist-mid";
      const addrSpan = document.createElement("span");
      addrSpan.className = "hist-addr";
      addrSpan.textContent = entry.mode === "direct"
        ? (entry.direct_addr || "IP 直连")
        : `连接码 · ${entry.direct_addr || "P2P"}`;
      const timeSpan = document.createElement("span");
      timeSpan.className = "hist-time";
      timeSpan.textContent = formatRelativeTime(entry.last_connected_ms);
      mid.appendChild(addrSpan);
      mid.appendChild(timeSpan);

      const foot = document.createElement("div");
      foot.className = "hist-foot";
      const hasSecret =
        (entry.mode === "direct" && Boolean(entry.token)) ||
        (entry.mode !== "direct" && Boolean(entry.ticket));
      const secretTag = document.createElement("span");
      secretTag.className = hasSecret ? "saved-tag" : "saved-tag no-secret";
      secretTag.textContent = hasSecret ? "已保存密钥" : "需输入密钥";

      const dialBtn = document.createElement("button");
      dialBtn.className = "btn-quick-dial";
      dialBtn.textContent = hasSecret ? "一键连接" : "填入地址";
      dialBtn.addEventListener("click", () => connectFromHistoryEntry(entry, hasSecret ? dialBtn : null));

      foot.appendChild(secretTag);
      foot.appendChild(dialBtn);

      li.appendChild(top);
      li.appendChild(mid);
      li.appendChild(foot);
      list.appendChild(li);
    }
  }

  async function refreshConnectionHistory() {
    try {
      const entries = await invoke("list_connection_history");
      renderConnectionHistory(entries);
    } catch (e) {
      console.warn("list_connection_history:", e);
    }
  }

  el("clear-history-btn").addEventListener("click", async () => {
    const updated = await invoke("clear_connection_history").catch(() => null);
    if (updated) renderConnectionHistory(updated);
  });

  async function startRemoteConnection() {
    const params = {
      mode: state.mode,
      ticket: el("ticket-input").value,
      direct_addr: el("direct-addr").value,
      token: el("direct-token").value,
      fingerprint: el("direct-fp").value,
      rendezvous: el("rendezvous-check").checked,
      signal_endpoint: null,
      fps: Number(el("fps-select").value),
      max_dimension: Number(el("res-select").value),
      quality: selectedQuality(),
      codec: selectedCodec(),
      remember_secret: el("remember-secret-check").checked,
    };
    await dialWithExplicitParams(params);
  }

  // 粘贴/输入连接码或悬停历史连接卡片时提前预热 WSS 信令连接（省去点击后 TCP+TLS+WS+鉴权 4 个 RTT）
  let ticketPrewarmTimer = null;
  let lastPrewarmedTicket = "";
  let lastPrewarmAt = 0;
  function scheduleTicketSignalingPrewarm(raw) {
    const trimmed = String(raw || "").trim();
    if (trimmed.length < 32 || (!trimmed.startsWith("ad1_") && !trimmed.startsWith("zt1_"))) {
      return;
    }
    const now = Date.now();
    if (trimmed === lastPrewarmedTicket && now - lastPrewarmAt < 18000) {
      return;
    }
    if (ticketPrewarmTimer) clearTimeout(ticketPrewarmTimer);
    ticketPrewarmTimer = setTimeout(() => {
      ticketPrewarmTimer = null;
      lastPrewarmedTicket = trimmed;
      lastPrewarmAt = Date.now();
      invoke("prewarm_ticket_signaling", { ticket: trimmed }).catch(() => {});
    }, 100);
  }
  const ticketInputEl = el("ticket-input");
  if (ticketInputEl) {
    ticketInputEl.addEventListener("input", () => {
      if (el("rendezvous-check").checked) {
        scheduleTicketSignalingPrewarm(ticketInputEl.value);
      }
    });
    ticketInputEl.addEventListener("paste", () => {
      setTimeout(() => {
        if (el("rendezvous-check").checked) {
          scheduleTicketSignalingPrewarm(ticketInputEl.value);
        }
      }, 0);
    });
  }

  // 支持直接把“IP:19020 配对密钥”一次性粘贴进地址框并自动拆分填充两项
  function trySplitAddrAndTokenInput() {
    const raw = el("direct-addr").value.trim();
    const parts = raw.split(/[\s,|]+/).filter(Boolean);
    if (parts.length >= 2 && parts[0].includes(":")) {
      el("direct-addr").value = parts[0];
      el("direct-token").value = parts[1];
    }
  }
  el("direct-addr").addEventListener("input", trySplitAddrAndTokenInput);
  el("direct-addr").addEventListener("paste", () => setTimeout(trySplitAddrAndTokenInput, 0));

  el("connect-btn").addEventListener("click", startRemoteConnection);
  el("connect-ticket-btn").addEventListener("click", startRemoteConnection);
  [el("direct-addr"), el("direct-token")].forEach((inp) => {
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        startRemoteConnection();
      }
    });
  });

  el("disconnect-btn").addEventListener("click", async () => {
    await cancelReconnectAndExit("已主动断开远控连接");
  });

  // Dynamic Display, Codec, FPS & Resolution tuning
  const onQualityChange = () => {
    syncQualityPresets(false);
    const selectedMonId = selectedMonitorId();
    if (selectedMonId !== null) {
      state.preferredMonitorId = selectedMonId;
    }
    if (selectedMonId !== null && state.monitors.length > 0) {
      const found = state.monitors.find((m) => m.id === selectedMonId);
      if (found) {
        const changedMon = !state.monitor || state.monitor.id !== found.id;
        state.monitor = found;
        renderRemotePointer();
        applyViewModeLayout(true);
        if (changedMon && state.connected && state.autoFitWindow && !state.isFullscreen) {
          fitControllerWindowToRemote(1.0, false);
        }
      }
    }
    const chosenCodec = selectedCodec();
    if (chosenCodec !== "h264_annex_b" && chosenCodec !== "hevc_annex_b") {
      closeHardwareDecoder();
    }
    state.h264AwaitingKeyframe = true;
    state.lastH264FrameId = null;
    if (!state.connected) return;
    invoke("update_stream_quality", {
      monitorId: selectedMonId,
      hideCursor: !state.showRemoteCursor,
      fps: Number(el("fps-select").value),
      maxDimension: Number(el("res-select").value),
      quality: selectedQuality(),
      codec: chosenCodec,
    }).catch((e) => console.warn("update_stream_quality:", e));
    el("stage-container").focus();
  };
  el("monitor-select").addEventListener("change", onQualityChange);
  el("quality-select").addEventListener("change", onQualityChange);
  el("codec-select").addEventListener("change", () => {
    state.decoderFallback = null;
    onQualityChange();
  });
  el("fps-select").addEventListener("change", onQualityChange);
  el("res-select").addEventListener("change", onQualityChange);

  // Emergency AI Kill Switch button + Ctrl+Alt+Esc global shortcut
  async function toggleKillSwitch(forceTrip = null) {
    if (!state.connected) return;
    const target = forceTrip !== null ? forceTrip : !state.killSwitchTripped;
    try {
      const tripped = await invoke("set_kill_switch", {
        tripped: target,
        reason: target ? "主控端点击紧急停止按钮" : null,
      });
      setKillSwitchUi(tripped);
      pushAuditLine(tripped ? "已触发紧急停止 — AI 操作已冻结！" : "已解除急停 — 恢复 AI 控制权限", tripped);
    } catch (e) {
      console.warn("set_kill_switch:", e);
    }
    el("stage-container").focus();
  }

  el("kill-switch-btn").addEventListener("click", () => toggleKillSwitch(null));
  window.addEventListener("keydown", (ev) => {
    if (ev.ctrlKey && ev.altKey && ev.key === "Escape") {
      ev.preventDefault();
      toggleKillSwitch(true);
    }
  });

  el("copy-mcp-btn").addEventListener("click", async () => {
    const snippet = JSON.stringify(
      {
        mcpServers: {
          apusdesk: {
            command: selfExecutablePath || "ApusDesk",
            args: ["mcp"],
          },
        },
      },
      null,
      2
    );
    await navigator.clipboard.writeText(snippet).catch(() => {});
    el("copy-mcp-btn").textContent = "已复制 MCP 配置！";
    setTimeout(() => { el("copy-mcp-btn").textContent = "复制 MCP 配置 (JSON)"; }, 1400);
  });

  // Parse exact RFC 6381 `avc1.PPCCLL` codec string from H.264 Annex-B SPS NAL unit (type 7)
  function extractAvcCodecFromAnnexB(bytes) {
    const hex2 = (n) => n.toString(16).padStart(2, "0");
    for (let i = 0; i + 7 < bytes.length; i++) {
      let nalStart = -1;
      if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 1) {
        nalStart = i + 3;
      } else if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 0 && bytes[i + 3] === 1) {
        nalStart = i + 4;
      }
      if (nalStart >= 0 && nalStart + 3 < bytes.length) {
        const nalType = bytes[nalStart] & 0x1f;
        if (nalType === 7) {
          const profile = bytes[nalStart + 1];
          const constraints = bytes[nalStart + 2];
          const level = bytes[nalStart + 3];
          return `avc1.${hex2(profile)}${hex2(constraints)}${hex2(level)}`;
        }
        i = nalStart;
      }
    }
    return "avc1.42e02a";
  }

  // WebCodecs hardware H.264/HEVC decoder + GPU ImageBitmap JPEG/WebP renderer
  function ensureWebCodecsDecoder(codecKind, annexBBytes, isKeyframe, frameWidth, frameHeight) {
    if (!("VideoDecoder" in window)) return null;
    let codecStr = state.hwCodecConfigured ? state.hwCodecConfigured.split(":")[0] : null;
    if (codecKind === "h264_annex_b") {
      if (isKeyframe || !codecStr) {
        codecStr = extractAvcCodecFromAnnexB(annexBBytes);
      }
    } else {
      codecStr = "hvc1.1.6.L93.B0";
    }
    const configKey = `${codecStr}:${frameWidth || 0}x${frameHeight || 0}`;

    if (state.hwDecoder && state.hwCodecConfigured === configKey && state.hwDecoder.state === "configured") {
      return state.hwDecoder;
    }
    if (!isKeyframe) {
      return null;
    }
    try {
      closeHardwareDecoder();
      const decoder = new VideoDecoder({
        output: (videoFrame) => {
          if (decoder !== state.hwDecoder || !state.connected || document.hidden) {
            if (decoder === state.hwDecoder && state.connected && document.hidden) {
              state.hiddenDroppedFrames = true;
            }
            videoFrame.close();
            return;
          }
          state.hwConsecutiveErrors = 0;
          // Replace any unpresented older VideoFrame and align presentation strictly to display VSync
          // via a single requestAnimationFrame callback (zero 14ms setTimeout artificial beat jitter).
          pendingVideoFrame?.close();
          pendingVideoFrame = videoFrame;
          scheduleVsyncPresent();
        },
        error: (e) => {
          if (decoder !== state.hwDecoder) return;
          console.warn("WebCodecs VideoDecoder error:", e);
          if (state.connected && document.hidden) {
            state.hiddenDroppedFrames = true;
          }
          state.hwConsecutiveErrors++;
          closeHardwareDecoder();
          if (state.hwConsecutiveErrors >= 3 && el("codec-select").value === "h264_annex_b") {
            state.hwConsecutiveErrors = 0;
            el("codec-select").value = "jpeg";
            state.decoderFallback = "主控端 WebCodecs 连续解码失败，已切换至 JPEG";
            pushAuditLine(state.decoderFallback);
            onQualityChange();
            return;
          }
          requestPliKeyframe();
        },
      });
      state.hwDecoder = decoder;
      state.hwDecoder.configure({
        codec: codecStr,
        optimizeForLatency: true,
        hardwareAcceleration: "prefer-hardware",
      });
      state.hwCodecConfigured = configKey;
      return state.hwDecoder;
    } catch (e) {
      console.warn("WebCodecs configure fallback:", e);
      closeHardwareDecoder();
      if (el("codec-select").value === "h264_annex_b") {
        state.decoderFallback = "主控端无法初始化 H.264 解码器，已切换至 JPEG";
        el("codec-select").value = "jpeg";
        onQualityChange();
      }
      return null;
    }
  }

  const FAST_BITMAP_OPTS = {
    premultiplyAlpha: "none",
    colorSpaceConversion: "none",
  };

  const ZTFB_MAGIC = 0x5a544642; // "ZTFB"

  function toUint8View(rawResp) {
    if (!rawResp) return null;
    if (rawResp instanceof Uint8Array) return rawResp;
    if (rawResp instanceof ArrayBuffer) return new Uint8Array(rawResp);
    if (ArrayBuffer.isView(rawResp)) {
      return new Uint8Array(rawResp.buffer, rawResp.byteOffset, rawResp.byteLength);
    }
    if (Array.isArray(rawResp)) return Uint8Array.from(rawResp);
    return null;
  }

  async function consumeZtfbBatch(bytes, sessionGen, previous) {
    const len = bytes.byteLength;
    if (len < 12) return;
    const view = new DataView(bytes.buffer, bytes.byteOffset, len);
    if (view.getUint32(0, false) !== ZTFB_MAGIC) return;

    state.latestRttMs = view.getUint32(4, false);
    const entryCount = view.getUint16(8, false);
    const batchFlags = bytes[10];
    const cursorByte = bytes[11];
    if ((batchFlags & 0x01) !== 0) {
      applyRemoteCursorShapeByte(cursorByte);
    }
    if (entryCount === 0) return;
    let offset = 12;

    for (let eIdx = 0; eIdx < entryCount; eIdx++) {
      if (!state.connected || state.mediaSessionGen !== sessionGen) return;
      if (offset + 16 > len) break;

      const frameId = view.getUint32(offset, false);
      const codecByte = bytes[offset + 4];
      const flags = bytes[offset + 5];
      const keyframe = (flags & 0x01) !== 0;
      const stationarySharpen = (flags & 0x02) !== 0;
      const width = view.getUint16(offset + 6, false);
      const height = view.getUint16(offset + 8, false);
      const motionCount = view.getUint16(offset + 10, false);
      const rectCount = view.getUint16(offset + 12, false);
      offset += 16;

      const rects = [];
      let truncated = false;
      for (let rIdx = 0; rIdx < rectCount; rIdx++) {
        if (offset + 12 > len) {
          truncated = true;
          break;
        }
        const rx = view.getUint16(offset, false);
        const ry = view.getUint16(offset + 2, false);
        const rw = view.getUint16(offset + 4, false);
        const rh = view.getUint16(offset + 6, false);
        const dataLen = view.getUint32(offset + 8, false);
        offset += 12;
        if (offset + dataLen > len) {
          truncated = true;
          break;
        }
        const dataView = bytes.subarray(offset, offset + dataLen);
        offset += dataLen;
        rects.push({ x: rx, y: ry, w: rw, h: rh, data: dataView });
      }
      if (truncated) break;
      if (rects.length === 0) continue;

      // 1. Hardware VideoToolbox / MediaFoundation H.264 & HEVC Annex-B Zero-Copy Path
      if (codecByte === 2 || codecByte === 3) {
        await previous;
        if (!state.connected || state.mediaSessionGen !== sessionGen) return;
        const wanted = selectedCodec();
        if (wanted !== "h264_annex_b" && wanted !== "hevc_annex_b") {
          continue;
        }
        const codecKind = codecByte === 2 ? "h264_annex_b" : "hevc_annex_b";
        state.latestCodecLabel = codecByte === 2 ? "H.264" : "HEVC";
        if (!keyframe && !seqIsNewer(frameId, state.lastRenderedFrameId)) {
          continue;
        }

        if (!keyframe) {
          const expectedNextId = state.lastH264FrameId !== null ? ((state.lastH264FrameId + 1) >>> 0) : null;
          if (state.h264AwaitingKeyframe || expectedNextId === null || frameId !== expectedNextId) {
            state.h264AwaitingKeyframe = true;
            requestPliKeyframe();
            continue;
          }
        }

        let annexB;
        if (rects.length === 1) {
          annexB = rects[0].data;
        } else {
          let totalBytes = 0;
          for (const r of rects) totalBytes += r.data.byteLength;
          annexB = new Uint8Array(totalBytes);
          let pos = 0;
          for (const r of rects) {
            annexB.set(r.data, pos);
            pos += r.data.byteLength;
          }
        }

        const dec = ensureWebCodecsDecoder(codecKind, annexB, keyframe, width, height);
        if (!dec) {
          state.h264AwaitingKeyframe = true;
          requestPliKeyframe();
          continue;
        }
        try {
          dec.decode(
            new EncodedVideoChunk({
              type: keyframe ? "key" : "delta",
              timestamp: Math.round(performance.now() * 1000),
              data: annexB,
            })
          );
          state.motionFramesThisSec++;
          state.h264AwaitingKeyframe = false;
          state.lastH264FrameId = frameId;
          state.lastRenderedFrameId = frameId;
        } catch (e) {
          console.warn("EncodedVideoChunk decode exception:", e);
          if (state.connected && document.hidden) {
            state.hiddenDroppedFrames = true;
          }
          closeHardwareDecoder();
          requestPliKeyframe();
        }
        continue;
      }

      // Independent JPEG/WebP patches can decode ahead of the preceding batch,
      // but must reach the canvas in wire order, including overlapping tiles.
      const mime = codecByte === 1 ? "image/webp" : "image/jpeg";
      const decoded = await Promise.allSettled(
        rects.map(async (r) => {
          const bmp = await createImageBitmap(new Blob([r.data], { type: mime }), FAST_BITMAP_OPTS);
          return { r, bmp };
        })
      );
      let handedToVsync = false;
      try {
        await previous;
        if (!state.connected || state.mediaSessionGen !== sessionGen) return;
        const failure = decoded.find((result) => result.status === "rejected");
        if (failure) throw failure.reason;
        if (!keyframe && !seqIsNewer(frameId, state.lastRenderedFrameId)) continue;
        if (state.hwDecoder) closeHardwareDecoder();
        if (document.hidden) {
          state.hiddenDroppedFrames = true;
          state.lastRenderedFrameId = frameId;
          discardPendingFrames();
          continue;
        }
        if (keyframe && pendingBitmapBatches.length > 0) {
          clearPendingBitmapBatches();
        }
        pendingBitmapBatches.push({
          width,
          height,
          decoded: decoded.map((result) => result.value),
          codecLabel: codecByte === 1 ? "WebP" : "JPEG",
          frameId,
          stationarySharpen,
          motionCount,
        });
        state.lastRenderedFrameId = frameId;
        handedToVsync = true;
        scheduleVsyncPresent();
      } finally {
        if (!handedToVsync) {
          for (const result of decoded) result.value?.bmp.close();
        }
      }
    }
  }

  // Dual-concurrent pipelined `pull_media_frames` IPC readers + monotonic `batchSeq` resequencer:
  // Reader #2 stays parked in Rust while Reader #1 transfers & decodes Frame N, eliminating
  // single-queue serial IPC empty windows without corrupting order when a small delta response
  // finishes IPC transfer ahead of an earlier large keyframe response.
  const MAX_PULL_CONCURRENCY = 2;
  const BATCH_REORDER_FLUSH_MS = 80;
  let activePullWorkers = 0;
  let inFlightDecodeBatches = 0;
  let activeRender = Promise.resolve();
  let nextExpectedBatchSeq = 1;
  const outOfOrderBatches = new Map();
  let batchReorderFlushTimer = null;

  function nextU16BatchSeq(seq) {
    return seq >= 65535 ? 1 : seq + 1;
  }

  function u16BatchSeqDistance(cand, exp) {
    return cand >= exp ? cand - exp : 65535 - exp + cand;
  }

  function u16BatchSeqAhead(cand, exp) {
    if (cand === exp) return false;
    const diff = u16BatchSeqDistance(cand, exp);
    return diff > 0 && diff < 32768;
  }

  function scheduleZtfbDecode(bytes, sessionGen) {
    if (!bytes || !state.connected || state.mediaSessionGen !== sessionGen) return null;
    const previous = activeRender;
    inFlightDecodeBatches++;
    const currentBatch = consumeZtfbBatch(bytes, sessionGen, previous)
      .catch((e) => {
        if (state.mediaSessionGen !== sessionGen) return;
        console.warn("Media decode failed:", e);
        if (state.connected && document.hidden) {
          state.hiddenDroppedFrames = true;
        }
        requestPliKeyframe();
      })
      .finally(() => {
        inFlightDecodeBatches = Math.max(0, inFlightDecodeBatches - 1);
      });
    activeRender = currentBatch;
    return previous;
  }

  function drainReadyOrderedBatches() {
    let lastPrev = null;
    while (outOfOrderBatches.has(nextExpectedBatchSeq)) {
      const nextItem = outOfOrderBatches.get(nextExpectedBatchSeq);
      outOfOrderBatches.delete(nextExpectedBatchSeq);
      const prev = scheduleZtfbDecode(nextItem.bytes, nextItem.sessionGen);
      if (prev) lastPrev = prev;
      nextExpectedBatchSeq = nextU16BatchSeq(nextExpectedBatchSeq);
    }
    if (outOfOrderBatches.size === 0 && batchReorderFlushTimer !== null) {
      clearTimeout(batchReorderFlushTimer);
      batchReorderFlushTimer = null;
    }
    return lastPrev;
  }

  function flushStalledOutOfOrderBatches() {
    batchReorderFlushTimer = null;
    while (outOfOrderBatches.size > 0) {
      let earliestSeq = null;
      let earliestDist = Infinity;
      for (const seq of outOfOrderBatches.keys()) {
        const dist = u16BatchSeqDistance(seq, nextExpectedBatchSeq);
        if (dist < earliestDist) {
          earliestDist = dist;
          earliestSeq = seq;
        }
      }
      if (earliestSeq === null) break;
      nextExpectedBatchSeq = earliestSeq;
      drainReadyOrderedBatches();
    }
  }

  function enqueueOrderedZtfbBatch(bytes, sessionGen) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (view.getUint32(0, false) !== ZTFB_MAGIC) return null;
    const entryCount = view.getUint16(8, false);
    if (entryCount === 0 || bytes.byteLength < 28) {
      return scheduleZtfbDecode(bytes, sessionGen);
    }
    const batchSeq = view.getUint16(26, false);
    if (batchSeq === 0) {
      return scheduleZtfbDecode(bytes, sessionGen);
    }
    const validBytes = state.connected && state.mediaSessionGen === sessionGen ? bytes : null;
    if (batchSeq === nextExpectedBatchSeq) {
      let lastPrev = scheduleZtfbDecode(validBytes, sessionGen);
      nextExpectedBatchSeq = nextU16BatchSeq(nextExpectedBatchSeq);
      const drainedPrev = drainReadyOrderedBatches();
      if (drainedPrev) lastPrev = drainedPrev;
      return lastPrev;
    }
    if (u16BatchSeqAhead(batchSeq, nextExpectedBatchSeq)) {
      outOfOrderBatches.set(batchSeq, { bytes: validBytes, sessionGen });
      if (batchReorderFlushTimer === null) {
        batchReorderFlushTimer = setTimeout(flushStalledOutOfOrderBatches, BATCH_REORDER_FLUSH_MS);
      }
    }
    return null;
  }

  async function runMediaPullWorker() {
    activePullWorkers++;
    try {
      while (state.connected && !document.hidden) {
        const sessionGen = state.mediaSessionGen;
        const rawResp = await invoke("pull_media_frames");
        const bytes = toUint8View(rawResp);
        if (!bytes || bytes.byteLength < 12) {
          // Idle timeout with zero pending frames -> go dormant until next `zerotwo://media-wakeup`.
          break;
        }
        const previous = enqueueOrderedZtfbBatch(bytes, sessionGen);
        if (!state.connected || document.hidden || state.mediaSessionGen !== sessionGen) {
          break;
        }
        // Ensure companion pipelined reader is active during motion bursts.
        if (activePullWorkers < MAX_PULL_CONCURRENCY) {
          drainMediaFrames();
        }
        // Only apply backpressure when >= 3 batches are concurrently decoding; otherwise
        // immediately re-park this reader in Rust for zero IPC round-trip gap!
        if (inFlightDecodeBatches >= 3 && previous) {
          await previous;
        }
      }
    } catch (e) {
      console.warn("drainMediaFrames worker error:", e);
    } finally {
      activePullWorkers = Math.max(0, activePullWorkers - 1);
      state.drainingMedia = activePullWorkers > 0;
    }
  }

  function drainMediaFrames() {
    if (document.hidden || !state.connected) return;
    while (activePullWorkers < MAX_PULL_CONCURRENCY) {
      state.drainingMedia = true;
      runMediaPullWorker();
    }
  }

  listen("zerotwo://media-wakeup", () => {
    if (!state.connected) return;
    drainMediaFrames();
  });

  listen("zerotwo://route-upgraded", (event) => {
    if (!state.connected || !event.payload) return;
    updateInputWarning(false);
    resetFileDrag();
    state.mediaSessionGen = (state.mediaSessionGen + 1) >>> 0;
    state.mediaStats = null;
    state.pipeline = null;
    state.framesThisSec = state.motionFramesThisSec = 0;
    fpsSampleAt = performance.now();
    closeHardwareDecoder();
    const { remote_addr, path_label, rtt_ms } = event.payload;
    state.lastRenderedFrameId = null;
    state.hiddenDroppedFrames = false;
    const hostTitle = state.hostDisplayName || remote_addr;
    const isExtOverlay = String(path_label || "").startsWith("Virtual Overlay");
    const routeTag = isExtOverlay ? "虚拟网" : "直连";
    const badgedTitle = `${hostTitle} · ${routeTag}`;
    el("path-badge").textContent = badgedTitle;
    el("path-badge").title = `${hostTitle} (${remote_addr || ""} · ${path_label || routeTag})`;
    el("hud-mini-title").textContent = badgedTitle;
    if (typeof rtt_ms === "number") {
      state.latestRttMs = rtt_ms;
      el("rtt-metric").textContent = `${rtt_ms} ms`;
      el("hud-mini-rtt").textContent = `${rtt_ms} ms`;
    }
    pushAuditLine(`已无缝升级为 P2P 原生直连：${path_label} (${remote_addr} · ${rtt_ms} ms)`);
    drainMediaFrames();
  });

  listen("zerotwo://session-closed", async (event) => {
    const hostClosed = Boolean(event?.payload?.host_closed);
    const reason =
      event?.payload?.reason ||
      (hostClosed ? "被控端已关闭，已返回主界面" : "远端会话已断开，已返回主界面");

    if (hostClosed) {
      if (state.manualDisconnect || (!state.connected && !state.reconnecting)) return;
      await cancelReconnectAndExit(reason);
      showNoticeToast(reason);
      return;
    }

    if (state.manualDisconnect || state.reconnecting) return;
    if (!state.connected) return;
    if (el("auto-reconnect-check").checked && state.lastConnectParams) {
      runAutoReconnectLoop();
    } else {
      await resetDisconnectedUi(reason);
      showNoticeToast(reason);
    }
  });

  // Render AI Co-Pilot Red Target Reticle Overlay (strictly on-demand — 0 Hz when idle!)
  const EDGE_PAN_ZONE = 44;

  function isEdgePanCandidateNow() {
    if (!state.connected || !state.pointerInWindow) return false;
    if (
      state.viewMode !== "cover" &&
      state.viewMode !== "original" &&
      state.viewMode !== "zoom150"
    ) {
      return false;
    }
    if (state.hudHovered || anyHudPopoverOpen()) return false;
    const vw = Math.max(1, window.innerWidth);
    const vh = Math.max(1, window.innerHeight);
    const px = state.pointerClientX;
    const py = state.pointerClientY;
    return (
      px < EDGE_PAN_ZONE ||
      px > vw - EDGE_PAN_ZONE ||
      py < EDGE_PAN_ZONE ||
      py > vh - EDGE_PAN_ZONE
    );
  }

  function tickEdgeAutoPan() {
    if (!isEdgePanCandidateNow()) return false;
    const stage = el("stage-container");
    if (!stage) return false;
    const maxScrollX = stage.scrollWidth - stage.clientWidth;
    const maxScrollY = stage.scrollHeight - stage.clientHeight;
    if (maxScrollX <= 1 && maxScrollY <= 1) return false;

    const vw = Math.max(1, window.innerWidth);
    const vh = Math.max(1, window.innerHeight);
    const px = state.pointerClientX;
    const py = state.pointerClientY;
    const MAX_SPEED = 14;
    let moved = false;

    if (maxScrollX > 1) {
      if (px < EDGE_PAN_ZONE && stage.scrollLeft > 0) {
        stage.scrollLeft -= Math.ceil(MAX_SPEED * ((EDGE_PAN_ZONE - px) / EDGE_PAN_ZONE));
        moved = true;
      } else if (px > vw - EDGE_PAN_ZONE && stage.scrollLeft < maxScrollX) {
        stage.scrollLeft += Math.ceil(MAX_SPEED * ((px - (vw - EDGE_PAN_ZONE)) / EDGE_PAN_ZONE));
        moved = true;
      }
    }
    if (maxScrollY > 1) {
      if (py < EDGE_PAN_ZONE && stage.scrollTop > 0) {
        stage.scrollTop -= Math.ceil(MAX_SPEED * ((EDGE_PAN_ZONE - py) / EDGE_PAN_ZONE));
        moved = true;
      } else if (py > vh - EDGE_PAN_ZONE && stage.scrollTop < maxScrollY) {
        stage.scrollTop += Math.ceil(MAX_SPEED * ((py - (vh - EDGE_PAN_ZONE)) / EDGE_PAN_ZONE));
        moved = true;
      }
    }
    if (moved) {
      invalidateCanvasRect();
    }
    return moved;
  }

  function renderOverlayTick() {
    state.overlayLoopRunning = false;
    const panned = tickEdgeAutoPan();

    const now = performance.now();
    const hasActiveAiTarget =
      Boolean(state.aiTarget) &&
      now < state.aiTarget.expiresAt &&
      (state.aiTarget.monitorId === null ||
        state.aiTarget.monitorId === undefined ||
        state.aiTarget.monitorId === state.monitor.id);

    if (hasActiveAiTarget) {
      if (overlayCanvas.classList.contains("hidden")) {
        overlayCanvas.classList.remove("hidden");
      }
      overlayCtx.clearRect(0, 0, overlayCanvas.width, overlayCanvas.height);
      state.overlayDirty = true;

      const m = state.monitor;
      const normX = (state.aiTarget.lx - m.logical_x) / Math.max(1, m.logical_width);
      const normY = (state.aiTarget.ly - m.logical_y) / Math.max(1, m.logical_height);
      const cx = normX * overlayCanvas.width;
      const cy = normY * overlayCanvas.height;

      const pulse = 18 + 6 * Math.sin(now / 110);
      overlayCtx.save();
      overlayCtx.strokeStyle = "#ff386c";
      overlayCtx.lineWidth = 2.5;
      overlayCtx.strokeRect(cx - pulse, cy - pulse, pulse * 2, pulse * 2);

      overlayCtx.beginPath();
      overlayCtx.moveTo(cx - pulse - 8, cy);
      overlayCtx.lineTo(cx + pulse + 8, cy);
      overlayCtx.moveTo(cx, cy - pulse - 8);
      overlayCtx.lineTo(cx, cy + pulse + 8);
      overlayCtx.stroke();

      overlayCtx.fillStyle = "rgba(255, 56, 108, 0.9)";
      overlayCtx.font = "bold 13px sans-serif";
      const label = `AI: ${state.aiTarget.action} (${state.aiTarget.lx}, ${state.aiTarget.ly})`;
      overlayCtx.fillRect(cx + pulse + 6, cy - 12, overlayCtx.measureText(label).width + 12, 22);
      overlayCtx.fillStyle = "#fff";
      overlayCtx.fillText(label, cx + pulse + 12, cy + 4);
      overlayCtx.restore();
    } else if (state.overlayDirty) {
      overlayCtx.clearRect(0, 0, overlayCanvas.width, overlayCanvas.height);
      overlayCanvas.classList.add("hidden");
      state.overlayDirty = false;
      state.aiTarget = null;
    }

    if (hasActiveAiTarget || panned || isEdgePanCandidateNow()) {
      ensureOverlayLoop();
    }
  }

  function ensureOverlayLoop() {
    if (state.overlayLoopRunning) return;
    state.overlayLoopRunning = true;
    requestAnimationFrame(renderOverlayTick);
  }

  listen("zerotwo://agent-events", (event) => {
    for (const ev of event.payload.events) {
      const k = ev.kind;
      if (k.type === "ai_pointer_target") {
        state.aiTarget = {
          monitorId: k.monitor_id,
          lx: k.logical_x,
          ly: k.logical_y,
          action: k.action,
          expiresAt: performance.now() + 2600,
        };
        ensureOverlayLoop();
        pushAuditLine(`AI 鼠标操作 ${k.action} @ (${k.logical_x}, ${k.logical_y})`, true);
      } else if (k.type === "ai_tool_invoked") {
        pushAuditLine(`AI 调用 ${k.tool}: ${k.summary}`);
      } else if (k.type === "kill_switch_changed") {
        setKillSwitchUi(k.tripped);
      }
    }
  });

  window.addEventListener(
    "mousemove",
    (ev) => {
      state.pointerClientX = ev.clientX;
      state.pointerClientY = ev.clientY;
      state.pointerInWindow = true;
      if (state.remotePosition && state.showRemoteCursor) renderRemotePointer();
      if (!state.overlayLoopRunning && isEdgePanCandidateNow()) {
        ensureOverlayLoop();
      }
    },
    { passive: true }
  );
  document.addEventListener("mouseleave", (ev) => {
    tryDragOut(ev);
    state.pointerInWindow = false;
    renderRemotePointer();
  });

  setInterval(() => {
    if (document.hidden || !state.connected) return;
    if (state.latestRttMs !== null) {
      const rttStr = `${state.latestRttMs} ms`;
      if (el("rtt-metric").textContent !== rttStr) el("rtt-metric").textContent = rttStr;
      if (el("hud-mini-rtt").textContent !== rttStr) el("hud-mini-rtt").textContent = rttStr;
    }
    if (state.latestCodecLabel) {
      if (el("codec-metric").textContent !== state.latestCodecLabel) {
        el("codec-metric").textContent = state.latestCodecLabel;
      }
    }
  }, 500);

  listen("zerotwo://media-stats", ({ payload: [stats, incoming] }) => {
    if (state.connected) state.mediaStats = { ...stats, incoming, at: performance.now() };
  });
  listen("zerotwo://media-pipeline", ({ payload }) => {
    if (state.connected) state.pipeline = { ...payload, at: performance.now() };
  });
  let fpsSampleAt = performance.now();
  setInterval(() => {
    const now = performance.now();
    const seconds = (now - fpsSampleAt) / 1000;
    if (seconds < 0.5) return;
    fpsSampleAt = now;
    const count = Math.round(state.framesThisSec / seconds);
    const received = Math.round(state.motionFramesThisSec / seconds);
    state.framesThisSec = 0;
    state.motionFramesThisSec = 0;
    if (document.hidden || !state.connected) return;
    const s = state.mediaStats;
    const stages = s && now - s.at < 3000
      ? `采集 ${s.captured} · 编码 ${s.encoded} · 接收 ${s.incoming} · 平均编码 ${s.encode_ms} ms · 等待发送 ${s.blocked_ms} ms\n`
      : "";
    const pipeline = state.pipeline && now - state.pipeline.at < 3000 ? state.pipeline : null;
    const decoderFallback = el("codec-select").value === "h264_annex_b" && !("VideoDecoder" in window)
      ? "主控端不支持 WebCodecs，已使用 JPEG" : state.decoderFallback;
    const reason = [pipeline?.fallback_reason, decoderFallback].filter(Boolean).join("；");
    const details = [
      state.hasRenderedFrame
        ? `接收画面：${desktopPresenter.sourceWidth()} × ${desktopPresenter.sourceHeight()} · ${state.latestCodecLabel || "—"}`
        : "",
      pipeline ? `采集：${pipeline.capture}\n编码器：${pipeline.encoder}\n转换：${pipeline.conversion}` : "暂无被控端编码器统计",
      reason ? `回退：${reason}` : "",
    ].filter(Boolean).join("\n");
    el("codec-metric").title = details;
    el("codec-metric").classList.toggle("fallback", Boolean(reason));
    if (el("pipeline-details").textContent !== details) el("pipeline-details").textContent = details;
    const stats = {
      target_fps: Number(el("fps-select").value), submitted_fps: received, drawn_fps: count,
      width: desktopPresenter.sourceWidth() || 0, height: desktopPresenter.sourceHeight() || 0,
      codec: state.latestCodecLabel, decoder_fallback: decoderFallback,
    };
    invoke("report_render_stats", { stats }).catch(() => {});
    el("fps-metric").title = `目标 ${stats.target_fps} FPS · ${stats.width} × ${stats.height}\n${stages}送入渲染 ${received} FPS · 绘制 ${count} FPS\n${details}`;
    const fpsText =
      count > 0
        ? `${count} FPS`
        : state.hasRenderedFrame
          ? "画面静止"
          : "0 FPS";
    if (el("fps-metric").textContent !== fpsText) {
      el("fps-metric").textContent = fpsText;
    }
  }, 1000);

  // ==================== 远程桌面键鼠事件精准转发 ====================
  function canvasEventToLogical(ev) {
    const rect = getCachedCanvasRect();
    const nx = Math.min(1, Math.max(0, (ev.clientX - rect.left) / rect.width));
    const ny = Math.min(1, Math.max(0, (ev.clientY - rect.top) / rect.height));
    const m = state.monitor;
    const w = Math.max(1, m.logical_width);
    const h = Math.max(1, m.logical_height);
    const rawX = Math.round(m.logical_x + nx * w);
    const rawY = Math.round(m.logical_y + ny * h);
    return {
      lx: Math.min(m.logical_x + w - 1, Math.max(m.logical_x, rawX)),
      ly: Math.min(m.logical_y + h - 1, Math.max(m.logical_y, rawY)),
    };
  }

  const POINTER_INTERVAL_MS = 8; // 125Hz ProMotion pointer cadence with guaranteed trailing-edge arrival

  function cancelPendingPointerFlush() {
    if (state.pointerFlushTimer) {
      clearTimeout(state.pointerFlushTimer);
      state.pointerFlushTimer = null;
    }
    state.queuedPointer = null;
  }

  function dispatchFastPointer(monId, lx, ly) {
    cancelPendingPointerFlush();
    state.lastPointerSentAt = performance.now();
    invoke("send_fast_pointer", {
      monitorId: monId !== null ? monId : 0,
      logicalX: lx,
      logicalY: ly,
    }).catch(inputFailed);
  }

  function handlePointerMove(ev) {
    if (!state.connected || !el("human-control-toggle").checked) return;
    if (tryDragOut(ev) || (dragPending && dragOrigin)) return;
    if (ev.target !== desktopCanvas && state.heldButtons.size === 0 && !state.pendingDoubleDown) {
      return;
    }

    const { lx, ly } = canvasEventToLogical(ev);
    if (
      state.pendingDoubleDown &&
      Math.hypot(lx - state.pendingDoubleDown.lx, ly - state.pendingDoubleDown.ly) > 4
    ) {
      flushPendingDoubleDown();
    }

    const monId = selectedMonitorId();
    const now = performance.now();
    const elapsed = now - state.lastPointerSentAt;
    if (elapsed >= POINTER_INTERVAL_MS) {
      dispatchFastPointer(monId, lx, ly);
      return;
    }

    state.queuedPointer = { monId, lx, ly };
    if (!state.pointerFlushTimer) {
      const waitMs = Math.max(1, Math.ceil(POINTER_INTERVAL_MS - elapsed));
      state.pointerFlushTimer = setTimeout(() => {
        state.pointerFlushTimer = null;
        const q = state.queuedPointer;
        state.queuedPointer = null;
        if (!q || !state.connected || !el("human-control-toggle").checked) return;
        dispatchFastPointer(q.monId, q.lx, q.ly);
      }, waitMs);
    }
  }

  desktopCanvas.addEventListener("mousemove", handlePointerMove);
  window.addEventListener("mousemove", (ev) => {
    if (ev.target !== desktopCanvas && (state.heldButtons.size > 0 || state.pendingDoubleDown)) {
      handlePointerMove(ev);
    }
  });

  desktopCanvas.addEventListener("contextmenu", (ev) => ev.preventDefault());

  desktopCanvas.addEventListener("mousedown", (ev) => {
    el("stage-container").focus();
    if (!state.connected || !el("human-control-toggle").checked) return;
    cancelPendingPointerFlush();
    const rawCoords = canvasEventToLogical(ev);
    const monId = selectedMonitorId();
    const button = ev.button === 2 ? "right" : ev.button === 1 ? "middle" : "left";

    if (
      button === "left" &&
      ev.detail >= 2 &&
      ev.detail % 2 === 0 &&
      state.lastLeftDown &&
      performance.now() - state.lastLeftDown.at < 500 &&
      Math.hypot(rawCoords.lx - state.lastLeftDown.lx, rawCoords.ly - state.lastLeftDown.ly) <= 6
    ) {
      clearPendingDoubleDown();
      state.suppressNextDblClick = false;
      const snappedX = state.lastLeftDown.lx;
      const snappedY = state.lastLeftDown.ly;
      const timer = setTimeout(() => {
        flushPendingDoubleDown();
      }, 210);
      state.pendingDoubleDown = { monitorId: monId, lx: snappedX, ly: snappedY, timer };
      return;
    }

    if (button === "left") {
      dragOrigin = dropMode === "both" && canDragFiles && !dragPending
        ? { x: ev.clientX, y: ev.clientY } : null;
      state.suppressNextDblClick = false;
      state.lastLeftDown = { lx: rawCoords.lx, ly: rawCoords.ly, at: performance.now() };
    }
    state.heldButtons.add(button);
    invoke("send_mouse_button", {
      monitorId: monId,
      logicalX: rawCoords.lx,
      logicalY: rawCoords.ly,
      button,
      pressed: true,
      double: false,
    }).catch(inputFailed);
  });

  function handleMouseUp(ev) {
    if (!state.connected || !el("human-control-toggle").checked) return;
    cancelPendingPointerFlush();
    const button = ev.button === 2 ? "right" : ev.button === 1 ? "middle" : "left";
    if (button === "left") {
      dragOrigin = null;
      if (dragPending && !state.heldButtons.has(button)) return;
    }
    if (button === "left" && state.pendingDoubleDown) {
      if (ev.target !== desktopCanvas) {
        const pending = state.pendingDoubleDown;
        clearPendingDoubleDown();
        invoke("send_mouse_button", {
          monitorId: pending.monitorId,
          logicalX: pending.lx,
          logicalY: pending.ly,
          button: "left",
          pressed: null,
          double: true,
        }).catch(inputFailed);
      }
      return;
    }
    if (!state.heldButtons.has(button)) {
      return;
    }
    state.heldButtons.delete(button);
    const { lx, ly } = canvasEventToLogical(ev);
    invoke("send_mouse_button", {
      monitorId: selectedMonitorId(),
      logicalX: lx,
      logicalY: ly,
      button,
      pressed: false,
      double: false,
    }).catch(inputFailed);
  }

  desktopCanvas.addEventListener("mouseup", handleMouseUp);
  window.addEventListener("mouseup", (ev) => {
    if (ev.target !== desktopCanvas) {
      handleMouseUp(ev);
    }
  });

  desktopCanvas.addEventListener("dblclick", (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    if (ev.button !== 0) return;
    ev.preventDefault();
    cancelPendingPointerFlush();
    if (state.suppressNextDblClick) {
      state.suppressNextDblClick = false;
      return;
    }
    let target = canvasEventToLogical(ev);
    let monId = selectedMonitorId();
    if (state.pendingDoubleDown) {
      target = { lx: state.pendingDoubleDown.lx, ly: state.pendingDoubleDown.ly };
      monId = state.pendingDoubleDown.monitorId;
      clearPendingDoubleDown();
    }
    state.heldButtons.delete("left");
    invoke("send_mouse_button", {
      monitorId: monId,
      logicalX: target.lx,
      logicalY: target.ly,
      button: "left",
      pressed: null,
      double: true,
    }).catch(inputFailed);
  });

  const WHEEL_PIXELS_PER_TICK = 40;

  function flushCoalescedWheel() {
    state.wheelRafPending = false;
    if (!state.connected || !el("human-control-toggle").checked || !state.wheelTarget) {
      state.wheelAccumX = 0;
      state.wheelAccumY = 0;
      state.wheelBurstDelivered = false;
      return;
    }
    let ticksX = Math.trunc(state.wheelAccumX / WHEEL_PIXELS_PER_TICK);
    let ticksY = Math.trunc(state.wheelAccumY / WHEEL_PIXELS_PER_TICK);
    if (ticksX !== 0) {
      state.wheelAccumX -= ticksX * WHEEL_PIXELS_PER_TICK;
    }
    if (ticksY !== 0) {
      state.wheelAccumY -= ticksY * WHEEL_PIXELS_PER_TICK;
    }
    // Preserve single-notch physical mouse wheel detents (|delta| = 4..15px on macOS) without
    // swallowing slow single clicks, while keeping continuous trackpad gestures proportional!
    if (!state.wheelBurstDelivered && ticksX === 0 && ticksY === 0) {
      if (Math.abs(state.wheelAccumY) >= 2) {
        ticksY = Math.sign(state.wheelAccumY);
        state.wheelAccumY = 0;
      }
      if (Math.abs(state.wheelAccumX) >= 2) {
        ticksX = Math.sign(state.wheelAccumX);
        state.wheelAccumX = 0;
      }
    }
    if (ticksX === 0 && ticksY === 0) return;
    state.wheelBurstDelivered = true;
    const clampedX = Math.max(-24, Math.min(24, ticksX));
    const clampedY = Math.max(-24, Math.min(24, ticksY));
    const { monitorId, lx, ly } = state.wheelTarget;
    invoke("send_mouse_wheel", {
      monitorId,
      logicalX: lx,
      logicalY: ly,
      deltaX: clampedX,
      deltaY: clampedY,
    }).catch(inputFailed);
  }

  desktopCanvas.addEventListener("wheel", (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    ev.preventDefault();
    const now = performance.now();
    if (now - state.wheelLastEventAt > 180) {
      state.wheelAccumX = 0;
      state.wheelAccumY = 0;
      state.wheelBurstDelivered = false;
    }
    state.wheelLastEventAt = now;

    const unitScale = ev.deltaMode === 1 ? 40 : ev.deltaMode === 2 ? 400 : 1;
    state.wheelAccumX += ev.deltaX * unitScale;
    state.wheelAccumY -= ev.deltaY * unitScale;

    const { lx, ly } = canvasEventToLogical(ev);
    state.wheelTarget = { monitorId: selectedMonitorId(), lx, ly };
    if (!state.wheelRafPending) {
      state.wheelRafPending = true;
      requestAnimationFrame(flushCoalescedWheel);
    }
  }, { passive: false });

  function mapDomKey(ev) {
    const map = {
      Enter: "enter",
      Escape: "escape",
      Backspace: "backspace",
      Tab: "tab",
      " ": "space",
      Delete: "delete",
      ArrowUp: "up",
      ArrowDown: "down",
      ArrowLeft: "left",
      ArrowRight: "right",
      Home: "home",
      End: "end",
      PageUp: "pageup",
      PageDown: "pagedown",
      CapsLock: "capslock",
      Meta: "cmd",
      Control: "ctrl",
      Alt: "alt",
      Shift: "shift",
      F1: "f1",
      F2: "f2",
      F3: "f3",
      F4: "f4",
      F5: "f5",
      F6: "f6",
      F7: "f7",
      F8: "f8",
      F9: "f9",
      F10: "f10",
      F11: "f11",
      F12: "f12",
    };
    if (map[ev.key]) return map[ev.key];
    if (ev.key.length === 1) return ev.key.toLowerCase();
    return null;
  }

  const MODIFIER_KEYS = new Set(["cmd", "ctrl", "alt", "shift"]);

  function shouldTranslateMacCmdToRemoteCtrl() {
    return (
      IS_LOCAL_MAC &&
      state.macCmdAsCtrl &&
      state.remoteOs !== "macos" &&
      state.remoteOs !== "darwin"
    );
  }

  async function pushClipboardBeforeRemotePaste() {
    if (!state.clipboardSyncEnabled) return;
    await Promise.race([
      invoke("sync_local_clipboard_to_remote", { force: false }).catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 350)),
    ]);
  }

  function schedulePullClipboardAfterRemoteCopy() {
    if (!state.clipboardSyncEnabled) return;
    setTimeout(() => {
      invoke("pull_remote_clipboard_to_local", { force: false }).catch(() => {});
    }, 120);
  }

  el("stage-container").addEventListener("keydown", async (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    if (ev.ctrlKey && ev.altKey && ev.key === "Escape") return;
    const k = mapDomKey(ev);
    if (!k) return;
    ev.preventDefault();
    if (ev.repeat && MODIFIER_KEYS.has(k)) return;

    const translateMacCmd = shouldTranslateMacCmdToRemoteCtrl();

    // 1. Mac 控制 Windows/Linux 时：按住 ⌘ 暂不立刻下发 Win 键（避免松开弹出开始菜单），待后续按键决定映射为 Ctrl+<Key> 还是 Win+<Key>
    if (translateMacCmd && k === "cmd" && !ev.ctrlKey && !ev.altKey) {
      if (!state.pendingMacMeta) {
        state.pendingMacMeta = {
          downAt: performance.now(),
          flushedAsWin: false,
          usedAsCtrl: false,
        };
      }
      return;
    }

    if (
      translateMacCmd &&
      (state.pendingMacMeta || ev.metaKey) &&
      !ev.ctrlKey &&
      !ev.altKey &&
      !MODIFIER_KEYS.has(k)
    ) {
      if (MAC_CMD_AS_CTRL_KEYS.has(k)) {
        if (state.pendingMacMeta) state.pendingMacMeta.usedAsCtrl = true;
        if (k === "v") {
          await pushClipboardBeforeRemotePaste();
        }
        const mods = ev.shiftKey ? ["ctrl", "shift", k] : ["ctrl", k];
        await invoke("send_remote_hotkey", { keys: mods }).catch(inputFailed);
        if (k === "c" || k === "x") {
          schedulePullClipboardAfterRemoteCopy();
        }
        return;
      }
      // 非编辑类快捷键（如 ⌘+D / ⌘+E / ⌘+L）：补发真实的远端 Win 键按下
      if (state.pendingMacMeta && !state.pendingMacMeta.flushedAsWin) {
        state.pendingMacMeta.flushedAsWin = true;
        state.heldKeys.add("cmd");
        await invoke("send_key_event", { key: "cmd", pressed: true }).catch(inputFailed);
      }
    }

    // 2. 原生 Ctrl+V / Ctrl+C / Ctrl+X（以及 Mac 控制 Mac 时的 ⌘+V / ⌘+C / ⌘+X）：粘贴前即时推送剪贴板、复制后即时拉取剪贴板
    const isNativePasteChord =
      k === "v" && ((ev.ctrlKey && !ev.altKey) || (!translateMacCmd && ev.metaKey && !ev.altKey));
    const isNativeCopyChord =
      (k === "c" || k === "x") &&
      ((ev.ctrlKey && !ev.altKey) || (!translateMacCmd && ev.metaKey && !ev.altKey));

    if (isNativePasteChord) {
      await pushClipboardBeforeRemotePaste();
    }

    if (ev.code && !state.codeToHeldKey.has(ev.code)) {
      state.codeToHeldKey.set(ev.code, k);
    }
    state.heldKeys.add(k);
    invoke("send_key_event", { key: k, pressed: true }).catch(inputFailed);

    if (isNativeCopyChord) {
      schedulePullClipboardAfterRemoteCopy();
    }
  });

  el("stage-container").addEventListener("keyup", (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    let k = null;
    if (ev.code && state.codeToHeldKey.has(ev.code)) {
      k = state.codeToHeldKey.get(ev.code);
      state.codeToHeldKey.delete(ev.code);
    } else {
      k = mapDomKey(ev);
    }
    if (!k) return;
    ev.preventDefault();

    if (k === "cmd" && state.pendingMacMeta) {
      const pm = state.pendingMacMeta;
      state.pendingMacMeta = null;
      if (pm.flushedAsWin) {
        state.heldKeys.delete("cmd");
        invoke("send_key_event", { key: "cmd", pressed: false }).catch(inputFailed);
      } else if (!pm.usedAsCtrl && performance.now() - pm.downAt < 420) {
        // 单独轻按 ⌘ 键 -> 触发远端 Windows 开始菜单
        invoke("send_key_event", { key: "cmd", pressed: null }).catch(inputFailed);
      }
    } else {
      if (!state.heldKeys.has(k)) {
        return;
      }
      state.heldKeys.delete(k);
      invoke("send_key_event", { key: k, pressed: false }).catch(inputFailed);
    }

    if (k === "cmd") {
      for (const [code, heldKey] of Array.from(state.codeToHeldKey.entries())) {
        if (!MODIFIER_KEYS.has(heldKey)) {
          state.codeToHeldKey.delete(code);
          state.heldKeys.delete(heldKey);
          invoke("send_key_event", { key: heldKey, pressed: false }).catch(inputFailed);
        }
      }
      for (const heldKey of Array.from(state.heldKeys)) {
        if (!MODIFIER_KEYS.has(heldKey)) {
          state.heldKeys.delete(heldKey);
          invoke("send_key_event", { key: heldKey, pressed: false }).catch(inputFailed);
        }
      }
    }
  });

  window.addEventListener("blur", releaseAllHeldInputs);
  el("stage-container").addEventListener("blur", releaseAllHeldInputs);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      releaseAllHeldInputs();
      if (vsyncRafId !== null) {
        cancelAnimationFrame(vsyncRafId);
        vsyncRafId = null;
      }
      desktopPresenter.cancelPendingHq();
      discardPendingFrames();
    } else if (state.connected) {
      const needHiddenRecoveryPli = state.hiddenDroppedFrames || Boolean(state.hwDecoder);
      state.hiddenDroppedFrames = false;
      scheduleLayoutRefresh();
      if (pendingVideoFrame || pendingBitmapBatches.length > 0) {
        scheduleVsyncPresent();
      }
      if (needHiddenRecoveryPli) {
        requestPliKeyframe(true);
      }
      drainMediaFrames();
    } else {
      refreshHostedAgentInfo();
    }
  });
  el("human-control-toggle").addEventListener("change", (ev) => {
    const on = ev.target.checked;
    el("hud-input-label").textContent = on ? "键鼠控制" : "仅观看";
    if (!on) updateInputWarning(false);
    if (!on) releaseAllHeldInputs();
    syncStageCursorStyle();
    el("stage-container").focus();
  });

  // ==================== 本机被控服务状态渲染与快捷复制 ====================
  let selfAgentTicket = "";
  let selfAgentToken = "";
  let selfDirectAddr = "";
  let selfCertFingerprint = "";
  let selfExecutablePath = "";

  function renderTokenDisplay() {
    if (!selfAgentToken) {
      el("self-token").textContent = "—";
      return;
    }
    el("self-token").textContent = state.tokenHidden ? "••••••••••••••••" : selfAgentToken;
    el("toggle-token-vis-btn").textContent = state.tokenHidden ? "显示" : "隐藏";
  }

  el("toggle-token-vis-btn").addEventListener("click", () => {
    state.tokenHidden = !state.tokenHidden;
    renderTokenDisplay();
  });

  function renderHostedAgentUi(info) {
    if (!info) return;
    if (info.executable_path) selfExecutablePath = info.executable_path;
    const hostedOn = Boolean(info.enabled);
    el("self-enabled-check").checked = hostedOn;
    try {
      localStorage.setItem("apusdesk.hostedAgentEnabled", hostedOn ? "1" : "0");
    } catch (_) {}
    if (!loginBusy) showLoginState(Boolean(info.autostart_enabled));
    externalHost = info.mode === "external_daemon";
    renderWindowsAccess();
    if (info.permission) {
      el("self-perm-select").value = info.permission;
    }
    if (info.app_version && el("app-version-label")) {
      el("app-version-label").textContent = `v${info.app_version}`;
    }
    const credMode = info.credential_mode === "fixed" ? "fixed" : "daily";
    if (el("self-cred-mode-select")) {
      el("self-cred-mode-select").value = credMode;
    }
    el("cred-mode-daily-btn")?.classList.toggle("active", credMode === "daily");
    el("cred-mode-fixed-btn")?.classList.toggle("active", credMode === "fixed");
    if (el("self-ticket-tip")) {
      el("self-ticket-tip").textContent =
        credMode === "fixed"
          ? "当前为固定密钥与连接码模式（跨天/重启长期有效），点击右上角刷新可更换新固定码"
          : "当前为每日自动刷新模式（每天自动轮换防泄露），也可随时点击右上角手动刷新";
    }

    const badge = el("self-agent-badge");
    const peersEl = el("self-incoming-peers");

    if (!info.enabled || !info.descriptor) {
      selfAgentTicket = "";
      selfAgentToken = "";
      selfDirectAddr = "";
      badge.textContent = "● 被控服务已关闭";
      badge.className = "status-pill status-idle";
      el("self-direct-addr").textContent = "已暂停监听";
      if (el("self-ticket-preview")) el("self-ticket-preview").textContent = "已暂停监听";
      renderTokenDisplay();
      el("copy-addr-btn").disabled = true;
      el("copy-token-btn").disabled = true;
      el("copy-combo-btn").disabled = true;
      el("copy-self-ticket-btn").disabled = true;
      el("regen-self-token-btn").disabled = true;
      if (el("refresh-self-ticket-btn")) el("refresh-self-ticket-btn").disabled = true;
      peersEl.textContent = "已关闭外部连入";
      peersEl.style.color = "var(--muted)";
      return;
    }

    const d = info.descriptor;
    selfAgentTicket = d.ticket || "";
    selfAgentToken = d.pairing_token || "";
    selfCertFingerprint = d.cert_fingerprint || "";
    selfDirectAddr = info.preferred_addr || `0.0.0.0:${d.bound_port}`;

    const activePeers = Array.isArray(info.active_controllers) ? info.active_controllers : [];
    if (info.local_kill_switch_tripped) {
      badge.textContent = "● 本机 AI 已急停";
      badge.className = "status-pill status-halted";
    } else if (activePeers.length > 0) {
      badge.textContent = `● 正在被控 (${activePeers.length}台)`;
      badge.className = "status-pill status-ok";
    } else {
      badge.textContent = "● 本机服务已就绪";
      badge.className = "status-pill status-ok";
    }

    el("self-direct-addr").textContent = selfDirectAddr;
    if (el("self-ticket-preview")) {
      el("self-ticket-preview").textContent = selfAgentTicket || "正在生成连接码...";
    }
    renderTokenDisplay();
    el("copy-addr-btn").disabled = !selfDirectAddr;
    el("copy-token-btn").disabled = !selfAgentToken;
    el("copy-combo-btn").disabled = !(selfDirectAddr && selfAgentToken);
    el("copy-self-ticket-btn").disabled = !selfAgentTicket;
    el("regen-self-token-btn").disabled = info.mode === "external_daemon";
    if (el("refresh-self-ticket-btn")) {
      el("refresh-self-ticket-btn").disabled = info.mode === "external_daemon";
    }

    if (activePeers.length > 0) {
      peersEl.textContent = `正在连入: ${activePeers.join(", ")}`;
      peersEl.style.color = "var(--ok)";
    } else {
      peersEl.textContent = "待机中";
      peersEl.style.color = "var(--muted)";
    }
  }

  async function refreshHostedAgentInfo() {
    try {
      const info = await invoke("get_hosted_agent_info");
      renderHostedAgentUi(info);
    } catch (e) {
      const badge = el("self-agent-badge");
      badge.textContent = "● 服务未就绪";
      badge.className = "status-pill status-idle";
      console.warn("get_hosted_agent_info:", e);
    }
  }

  el("self-enabled-check").addEventListener("change", async (ev) => {
    const want = ev.target.checked;
    try {
      const info = await invoke("set_hosted_agent_enabled", { enabled: want });
      renderHostedAgentUi(info);
      pushAuditLine(want ? "已开启本机被控服务" : "已关闭本机被控服务");
      showNoticeToast(want ? "✓ 已开启允许控制本机（已保存）" : "✓ 已关闭允许控制本机（已保存）");
    } catch (e) {
      ev.target.checked = !want;
      showError(`切换本机被控状态失败: ${e}`);
    }
  });

  el("self-perm-select").addEventListener("change", async (ev) => {
    const perm = ev.target.value;
    try {
      const info = await invoke("set_hosted_agent_permission", { permission: perm });
      renderHostedAgentUi(info);
      showNoticeToast("✓ 本机被控权限已保存");
    } catch (e) {
      showError(`切换被控权限失败: ${e}`);
    }
  });

  async function applyCredentialMode(mode) {
    const cleanMode = mode === "fixed" ? "fixed" : "daily";
    try {
      const info = await invoke("set_hosted_credential_mode", { mode: cleanMode });
      renderHostedAgentUi(info);
      showNoticeToast(
        cleanMode === "fixed"
          ? "✓ 已切换为固定配对密钥与连接码（跨天/重启长期有效）"
          : "✓ 已切换为每日自动刷新模式（每天自动轮换防泄露）"
      );
      pushAuditLine(
        cleanMode === "fixed"
          ? "已将本机配对密钥与连接码设为长期固定模式"
          : "已将本机配对密钥与连接码设为每日自动刷新模式"
      );
    } catch (e) {
      showError(`切换凭证刷新模式失败: ${e}`);
    }
  }

  el("cred-mode-daily-btn")?.addEventListener("click", () => applyCredentialMode("daily"));
  el("cred-mode-fixed-btn")?.addEventListener("click", () => applyCredentialMode("fixed"));
  el("self-cred-mode-select")?.addEventListener("change", (ev) => {
    applyCredentialMode(ev.target.value);
  });

  el("regen-self-token-btn").addEventListener("click", async () => {
    const btn = el("regen-self-token-btn");
    btn.disabled = true;
    try {
      const info = await invoke("regenerate_hosted_agent_token");
      renderHostedAgentUi(info);
      pushAuditLine("已手动刷新本机配对密钥与连接码");
      showNoticeToast(
        info.credential_mode === "fixed"
          ? "✓ 已生成新的固定配对密钥与连接码（旧凭证已失效）"
          : "✓ 已手动刷新配对密钥与连接码（旧凭证已失效）"
      );
    } catch (e) {
      btn.disabled = false;
      showError(`刷新配对密钥失败: ${e}`);
    }
  });

  el("refresh-self-ticket-btn")?.addEventListener("click", async () => {
    const btn = el("refresh-self-ticket-btn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "刷新中...";
    }
    try {
      const info = await invoke("refresh_hosted_agent_ticket");
      renderHostedAgentUi(info);
      pushAuditLine("已手动刷新本机免输连接码与配对密钥");
      showNoticeToast(
        info.credential_mode === "fixed"
          ? "✓ 已刷新生成新的固定连接码（将长期保持不变，旧连接码已失效）"
          : "✓ 已手动刷新连接码与网络候选地址（旧连接码已失效）"
      );
    } catch (e) {
      showError(`刷新连接码失败: ${e}`);
    } finally {
      if (btn) {
        btn.textContent = "刷新";
      }
    }
  });

  async function copyAddrWithFeedback() {
    if (!selfDirectAddr) return;
    await navigator.clipboard.writeText(selfDirectAddr).catch(() => {});
    const btn = el("copy-addr-btn");
    btn.textContent = "已复制！";
    setTimeout(() => { btn.textContent = "复制 IP"; }, 1300);
  }

  async function copyTokenWithFeedback() {
    if (!selfAgentToken) return;
    await navigator.clipboard.writeText(selfAgentToken).catch(() => {});
    const btn = el("copy-token-btn");
    btn.textContent = "已复制！";
    setTimeout(() => { btn.textContent = "复制"; }, 1300);
  }

  el("copy-combo-btn").addEventListener("click", async () => {
    if (!selfDirectAddr || !selfAgentToken) return;
    await navigator.clipboard.writeText(`${selfDirectAddr} ${selfAgentToken}`).catch(() => {});
    const btn = el("copy-combo-btn");
    btn.textContent = "已复制 IP + 密钥！";
    setTimeout(() => { btn.textContent = "一键复制 IP + 密钥"; }, 1500);
  });

  el("self-direct-addr").addEventListener("click", copyAddrWithFeedback);
  el("copy-addr-btn").addEventListener("click", copyAddrWithFeedback);
  el("self-token").addEventListener("click", copyTokenWithFeedback);
  el("copy-token-btn").addEventListener("click", copyTokenWithFeedback);

  async function copyTicketWithFeedback() {
    if (!selfAgentTicket) return;
    const btn = el("copy-self-ticket-btn");
    await navigator.clipboard.writeText(selfAgentTicket).catch(() => {});
    if (btn) {
      btn.textContent = "已复制连接码！";
      setTimeout(() => { btn.textContent = "一键复制连接码"; }, 1400);
    }
  }

  el("copy-self-ticket-btn").addEventListener("click", copyTicketWithFeedback);
  el("self-ticket-preview")?.addEventListener("click", copyTicketWithFeedback);

  let windowsAccess = null;
  let externalHost = false;
  let loginBusy = false;
  let restarting = false;

  function showLoginState(enabled) {
    el("self-autostart-check").checked = enabled;
    el("home-autostart-check").checked = enabled;
  }

  function renderWindowsAccess() {
    el("self-autostart-check").disabled = el("home-autostart-check").disabled = restarting || loginBusy;
    if (!windowsAccess) return;
    const { elevated, can_elevate, admin_login, installed } = windowsAccess;
    el("windows-access-row").classList.remove("hidden");
    el("admin-login-row").classList.remove("hidden");
    el("windows-access-level").textContent = elevated ? "管理员" : "普通权限";
    el("windows-access-note").textContent = externalHost
      ? "被控服务由另一进程提供，请在本机重启该进程。"
      : elevated ? "ApusDesk 正以管理员身份运行，包括已授权的远程命令和文件操作。"
      : can_elevate ? "控制管理员窗口需要在本机确认 UAC。重启会断开连接，已授权的远程命令和文件操作也将获得管理员权限。"
      : "当前账户无法直接提升权限，请使用本机管理员账户。";
    el("restart-admin-btn").classList.toggle("hidden", elevated || !can_elevate || externalHost);
    el("restart-admin-btn").disabled = restarting || loginBusy;
    const login = el("admin-login-check");
    login.checked = admin_login === true;
    login.disabled = restarting || loginBusy || !elevated || admin_login == null || (!installed && !admin_login);
    el("admin-login-note").textContent = admin_login == null
      ? "无法读取任务计划程序，请检查 Windows 服务和账户权限。"
      : !elevated ? "请先以管理员身份重启 ApusDesk，再更改此选项。"
      : !installed && !admin_login ? "请将程序放到 %ProgramFiles%\\ApusDesk\\ApusDesk.exe 后重新打开。"
      : "仅在当前账户登录后运行，自动开启最小化自启。关闭此项将恢复普通权限自启。";
  }

  async function refreshWindowsAccess() {
    try {
      windowsAccess = await invoke("get_windows_host_access");
      renderWindowsAccess();
    } catch (e) {
      showSecurityToast(`无法读取 Windows 运行权限：${e}`);
    }
  }

  el("restart-admin-btn").addEventListener("click", async () => {
    if (restarting || loginBusy) return;
    restarting = true;
    renderWindowsAccess();
    try {
      await invoke("restart_as_admin");
    } catch (e) {
      restarting = false;
      renderWindowsAccess();
      showSecurityToast(String(e));
    }
  });

  async function handleAutostartToggle(want, admin = false) {
    if (loginBusy || restarting) return;
    loginBusy = true;
    renderWindowsAccess();
    try {
      const actual = Boolean(await invoke("set_agent_autostart", { enabled: want, admin }));
      showLoginState(actual);
      const msg = !actual ? "已关闭开机自启" : admin ? "已开启管理员登录自启" : "已开启普通登录自启";
      pushAuditLine(msg);
      showNoticeToast(msg);
    } catch (e) {
      showSecurityToast(`开机自启设置失败：${e}`);
    } finally {
      if (windowsAccess) await refreshWindowsAccess();
      loginBusy = false;
      renderWindowsAccess();
      refreshHostedAgentInfo();
    }
  }

  el("admin-login-check").addEventListener("change", (ev) => handleAutostartToggle(true, ev.target.checked));
  el("self-autostart-check").addEventListener("change", (ev) => handleAutostartToggle(ev.target.checked));
  el("home-autostart-check").addEventListener("change", (ev) => handleAutostartToggle(ev.target.checked));

  invoke("get_close_to_taskbar")
    .then((on) => {
      el("close-to-taskbar-check").checked = Boolean(on);
    })
    .catch(() => {});

  el("close-to-taskbar-check").addEventListener("change", async (ev) => {
    const want = ev.target.checked;
    try {
      const actual = await invoke("set_close_to_taskbar", { enabled: want });
      ev.target.checked = Boolean(actual);
      showNoticeToast(actual ? "✓ 关闭窗口时将常驻任务栏（已保存）" : "✓ 关闭窗口时将直接退出程序（已保存）");
    } catch (_) {
      ev.target.checked = !want;
    }
  });

  let currentAppVersion = "0.8.5";
  let latestUpdateReport = null;
  let lastSavedCustomMirror = "";
  let updateChecking = false;
  let updateCheckManual = false;
  let updateCheckPromise = null;
  let updateInstalling = false;

  function renderVersionTagBadge() {
    const tag = el("app-version-label");
    if (!tag) return;
    if (latestUpdateReport && latestUpdateReport.update_available) {
      tag.textContent = `v${currentAppVersion} · 新版 v${latestUpdateReport.latest_version} ↑`;
      tag.classList.add("has-update");
      tag.title = `发现新版本 v${latestUpdateReport.latest_version}，点击前往一键热更新`;
    } else {
      tag.textContent = `v${currentAppVersion}`;
      tag.classList.remove("has-update");
      tag.title = "点击检查软件热更新";
    }
  }

  invoke("get_app_version")
    .then((ver) => {
      if (ver) {
        currentAppVersion = String(ver);
        renderVersionTagBadge();
        const headline = el("update-version-headline");
        if (headline && !latestUpdateReport) {
          headline.textContent = `当前版本 v${currentAppVersion}`;
        }
      }
    })
    .catch(() => {});

  // ==================== P2P 跨网打洞信令节点与私网隔离口令配置 ====================
  const BUILTIN_SIGNAL = "wss://apusdesk.alienware.eu.org";

  function syncMeshPresetRowVisibility() {
    const preset = el("mesh-preset-select")?.value || "builtin";
    const customRow = el("mesh-custom-broker-row");
    if (customRow) {
      customRow.classList.toggle("hidden", preset !== "custom");
    }
    el("mesh-wss-token-row").classList.toggle("hidden", preset !== "custom");
  }

  el("mesh-custom-broker-input").addEventListener("input", () => {
    el("mesh-wss-token").value = "";
    syncMeshPresetRowVisibility();
  });

  function customMeshBroker() {
    const address = el("mesh-custom-broker-input").value.trim();
    const token = el("mesh-wss-token").value.trim();
    return address.startsWith("wss://") && token
      ? `wss://${token}@${address.slice(6)}` : address;
  }

  function currentFormMeshBroker() {
    const preset = el("mesh-preset-select")?.value || "builtin";
    if (preset === "custom") {
      return customMeshBroker();
    }
    return BUILTIN_SIGNAL;
  }

  function renderMeshSettingsUi(cfg) {
    if (!cfg) return;
    const presetSel = el("mesh-preset-select");
    const customInp = el("mesh-custom-broker-input");
    const keyInp = el("mesh-key-input");
    const pill = el("mesh-active-status-pill");
    if (presetSel) presetSel.value = cfg.preset || "builtin";
    const saved = cfg.custom_broker || "";
    const wss = saved.match(/^wss:\/\/([a-f0-9]{64})@(.+)$/);
    if (customInp) customInp.value = wss ? `wss://${wss[2]}` : saved;
    el("mesh-wss-token").value = wss ? wss[1] : "";
    if (keyInp) keyInp.value = cfg.mesh_key || "";
    syncMeshPresetRowVisibility();
    if (pill) {
      const nsTag = cfg.namespace_isolated ? " · 信令已隔离" : "";
      pill.textContent = `${cfg.effective_broker || BUILTIN_SIGNAL}${nsTag}`;
      pill.style.color = cfg.namespace_isolated ? "var(--ok)" : "var(--accent)";
    }
    const homeHint = el("home-mesh-hint");
    if (homeHint) {
      homeHint.textContent = cfg.namespace_isolated
        ? `纯原生 P2P 直连 · 私网打洞信令已隔离 (${cfg.effective_broker || BUILTIN_SIGNAL})`
        : `纯原生 P2P 直连（零中转）· 打洞信令: ${cfg.effective_broker || BUILTIN_SIGNAL}`;
    }
  }

  function setMeshFeedback(text, tone = "muted") {
    const msg = el("mesh-feedback-msg");
    if (!msg) return;
    msg.textContent = text;
    msg.style.color =
      tone === "ok"
        ? "var(--ok)"
        : tone === "err"
          ? "var(--danger)"
          : "var(--muted)";
  }

  async function loadVirtualMeshSettings() {
    try {
      const cfg = await invoke("get_virtual_mesh_settings");
      renderMeshSettingsUi(cfg);
    } catch (e) {
      console.warn("get_virtual_mesh_settings:", e);
    }
  }

  el("mesh-preset-select")?.addEventListener("change", () => {
    syncMeshPresetRowVisibility();
    if (el("mesh-preset-select").value === "custom") {
      el("mesh-custom-broker-input")?.focus();
    }
  });

  el("toggle-mesh-key-vis-btn")?.addEventListener("click", () => {
    const inp = el("mesh-key-input");
    const btn = el("toggle-mesh-key-vis-btn");
    if (!inp || !btn) return;
    const hidden = inp.type === "password";
    inp.type = hidden ? "text" : "password";
    btn.textContent = hidden ? "隐藏" : "显示";
  });

  el("gen-mesh-key-btn")?.addEventListener("click", () => {
    const inp = el("mesh-key-input");
    const visBtn = el("toggle-mesh-key-vis-btn");
    if (!inp) return;
    const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
    const bytes = new Uint8Array(12);
    if (window.crypto?.getRandomValues) {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
    }
    const raw = Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
    inp.value = `apus-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
    inp.type = "text";
    if (visBtn) visBtn.textContent = "隐藏";
    setMeshFeedback("已生成随机私网信令隔离口令，请点击右侧「保存并应用信令配置」，并在另一台设备填入相同口令", "ok");
  });

  el("copy-mesh-key-btn")?.addEventListener("click", async () => {
    const val = (el("mesh-key-input")?.value || "").trim();
    if (!val) {
      setMeshFeedback("当前私网信令隔离口令为空，可先输入自定义短语或点击「随机」生成", "err");
      return;
    }
    await navigator.clipboard.writeText(val).catch(() => {});
    const btn = el("copy-mesh-key-btn");
    if (btn) {
      btn.textContent = "已复制";
      setTimeout(() => { btn.textContent = "复制"; }, 1300);
    }
  });

  el("test-mesh-broker-btn")?.addEventListener("click", async () => {
    const btn = el("test-mesh-broker-btn");
    const targetBroker = currentFormMeshBroker();
    if (!targetBroker) {
      setMeshFeedback("请先填写自定义信令地址再进行测速", "err");
      return;
    }
    btn.disabled = true;
    btn.textContent = "测速中...";
    setMeshFeedback("正在测试信令连通性与往返延迟...", "muted");
    try {
      const res = await invoke("test_virtual_mesh_broker", { broker: targetBroker });
      setMeshFeedback(`✓ ${res.broker} 信令连通正常 · 往返延迟 ${res.rtt_ms} ms`, "ok");
    } catch (e) {
      setMeshFeedback(String(e), "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "测速延迟";
    }
  });

  async function saveVirtualMeshSettings() {
    const btn = el("save-mesh-settings-btn");
    const preset = el("mesh-preset-select")?.value || "builtin";
    const customBroker = customMeshBroker();
    const meshKey = (el("mesh-key-input")?.value || "").trim();
    if (btn) {
      btn.disabled = true;
      btn.textContent = "正在应用...";
    }
    setMeshFeedback("正在保存并应用 P2P 打洞信令配置...", "muted");
    try {
      const updated = await invoke("set_virtual_mesh_settings", {
        preset,
        customBroker,
        meshKey,
      });
      renderMeshSettingsUi(updated);
      const nsNote = updated.namespace_isolated ? "（已启用私网信令隔离）" : "（默认公开信令前缀）";
      setMeshFeedback(`✓ 信令配置已保存！当前节点 ${updated.effective_broker} ${nsNote}`, "ok");
      showNoticeToast(`✓ P2P 信令配置已保存 ${nsNote}`);
      pushAuditLine(`已更新 P2P 打洞信令节点为 ${updated.effective_broker} ${nsNote}`);
      refreshHostedAgentInfo();
      initProbe();
    } catch (e) {
      setMeshFeedback(String(e), "err");
      showNoticeToast(`保存失败：${e}`);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "保存并应用信令配置";
      }
    }
  }

  listen("zerotwo://mesh-settings-applied", () => {
    refreshHostedAgentInfo();
    initProbe();
  });

  el("save-mesh-settings-btn")?.addEventListener("click", saveVirtualMeshSettings);
  [el("mesh-custom-broker-input"), el("mesh-wss-token"), el("mesh-key-input")].forEach((inp) => {
    inp?.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        saveVirtualMeshSettings();
      }
    });
  });

  // ==================== 软件二进制热更新 (GitHub Releases 直连 + ML-DSA-65 后量子签名) ====================
  function hostFromBaseUrl(url) {
    return String(url || "https://github.com")
      .replace(/^https?:\/\//i, "")
      .split("/")[0] || "github.com";
  }

  function setUpdateFeedback(text, tone = "muted") {
    const msg = el("update-feedback-msg");
    if (!msg) return;
    msg.textContent = text;
    msg.style.color =
      tone === "ok"
        ? "var(--ok)"
        : tone === "err"
          ? "var(--danger)"
          : "var(--muted)";
  }

  function resetPendingUpdateUi(cfg) {
    latestUpdateReport = null;
    renderVersionTagBadge();
    el("install-update-btn")?.classList.add("hidden");
    el("update-notes-box")?.classList.add("hidden");
    el("update-progress-wrap")?.classList.add("hidden");
    const desc = el("update-status-desc");
    if (desc) {
      desc.style.color = "";
      desc.textContent =
        cfg && !cfg.pq_pubkey_configured
          ? "当前本地构建未注入 APUSDESK_UPDATE_PQ_PUBKEY（正式发版流水线将自动内嵌 ML-DSA-65 后量子公钥）"
          : "点击右侧「检查更新」拉取最新后量子签名版本清单";
    }
  }

  function renderUpdateSettingsUi(cfg) {
    if (!cfg) return;
    if (cfg.current_version) {
      currentAppVersion = cfg.current_version;
      renderVersionTagBadge();
    }
    lastSavedCustomMirror = cfg.custom_mirror_base_url || "";
    const mirrorInp = el("update-mirror-input");
    const autoCheck = el("update-autocheck-check");
    const pill = el("update-trust-pill");
    const headline = el("update-version-headline");
    const desc = el("update-status-desc");

    if (mirrorInp) mirrorInp.value = cfg.custom_mirror_base_url || "";
    if (autoCheck) autoCheck.checked = Boolean(cfg.auto_check_on_startup);
    if (headline && !latestUpdateReport) {
      headline.textContent = `当前版本 v${currentAppVersion} (${cfg.platform})`;
    }
    const primaryHost = hostFromBaseUrl(cfg.effective_primary_url);
    if (pill) {
      if (cfg.pq_pubkey_configured) {
        const fp = cfg.pq_pubkey_fingerprint_short ? ` · ${cfg.pq_pubkey_fingerprint_short.slice(0, 8)}` : "";
        pill.textContent = `ML-DSA-65${fp} · ${primaryHost}`;
        pill.style.color = "var(--ok)";
      } else {
        pill.textContent = `未注入更新公钥 · ${primaryHost}`;
        pill.style.color = "var(--muted)";
      }
    }
    if (!cfg.pq_pubkey_configured && desc && !latestUpdateReport) {
      desc.textContent = "当前本地构建未注入 APUSDESK_UPDATE_PQ_PUBKEY（正式发版流水线将自动内嵌 ML-DSA-65 后量子公钥）";
    }
  }

  function openUpdateSettingsPanel() {
    const settingsBtn = document.querySelector('.nav-item[data-nav="settings"]');
    if (settingsBtn) {
      settingsBtn.click();
    }
    const card = el("update-settings-card");
    if (card) {
      setTimeout(() => {
        card.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }, 40);
    }
  }

  function normalizeUpdateUiError(err, appVer) {
    let payload = err;
    if (typeof payload === "string" && payload.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(payload);
        if (parsed && typeof parsed === "object") {
          payload = parsed;
        }
      } catch (_) {}
    }

    if (
      payload &&
      typeof payload === "object" &&
      typeof payload.kind === "string" &&
      typeof payload.message === "string"
    ) {
      return {
        kind: payload.kind || "unknown",
        headline:
          typeof payload.headline === "string" && payload.headline ? payload.headline : null,
        message: payload.message,
        isSecurityAlert: Boolean(payload.is_security_alert),
        clearPending: Boolean(payload.clear_pending),
      };
    }

    const raw = String((payload && payload.message) || payload || "").trim();
    const isSecurity =
      /安全或完整性校验未通过|签名|SHA-256|回滚|防降级|公钥指纹|篡改|拦截不安全的重定向|体积过大|超出最大体积限制|超出签名清单上限|超出安全上限|字节大小不匹配|不支持的签名算法|schema_version|逃逸|非法路径/.test(
        raw
      );
    if (isSecurity) {
      return {
        kind: "security_verification_failed",
        headline: null,
        message:
          raw.startsWith("更新安全校验") || raw.startsWith("更新包安全")
            ? raw
            : `更新安全校验未通过：${raw}`,
        isSecurityAlert: true,
        clearPending: true,
      };
    }

    if (/HTTP\s*(404|204|410)\b/i.test(raw)) {
      const cleanVer = String(appVer || "")
        .replace(/^[vV]/, "")
        .trim();
      const verSuffix = cleanVer ? ` v${cleanVer}` : "";
      return {
        kind: "no_published_manifest",
        headline: cleanVer ? `当前已是最新版本 v${cleanVer}` : null,
        message: `暂无可用更新，当前已是最新版本${verSuffix}`,
        isSecurityAlert: false,
        clearPending: true,
      };
    }

    if (/HTTP\s*5\d\d\b|正在同步或下载源暂不可用|正在同步或暂不可用/i.test(raw)) {
      return {
        kind: "service_unavailable",
        headline: null,
        message:
          raw && !/HTTP\s*5\d\d\b/i.test(raw)
            ? raw
            : "暂无可用更新（更新源正在同步或暂不可用，请稍后再试）",
        isSecurityAlert: false,
        clearPending: false,
      };
    }

    if (/无法从任何更新源|连接失败|网络连接中断|握手与响应头超时|超时|dns|connect/i.test(raw)) {
      return {
        kind: "network_unreachable",
        headline: null,
        message:
          raw.startsWith("下载更新包时") || raw.startsWith("暂时无法连接")
            ? raw
            : "暂时无法连接更新服务器，请检查网络后重试",
        isSecurityAlert: false,
        clearPending: false,
      };
    }

    const isAlreadyLatest = /^当前已是最新版本|^暂无可用更新，当前已是最新版本/.test(raw);
    return {
      kind: isAlreadyLatest ? "no_published_manifest" : "unknown",
      headline: null,
      message: raw || "暂无可用更新，请稍后再试",
      isSecurityAlert: false,
      clearPending: isAlreadyLatest,
    };
  }

  async function runUpdateCheck(manual = true) {
    if (updateInstalling) return;
    const checkingMessage = "正在检查更新并核验版本清单签名…";
    if (updateChecking) {
      if (manual && !updateCheckManual) {
        updateCheckManual = true;
        const descInFlight = el("update-status-desc");
        if (descInFlight) {
          descInFlight.style.color = "";
          descInFlight.textContent = checkingMessage;
        }
      }
      if (updateCheckPromise) {
        await updateCheckPromise;
      }
      return;
    }

    updateChecking = true;
    updateCheckManual = Boolean(manual);
    const checkBtn = el("check-update-btn");
    const desc = el("update-status-desc");
    if (checkBtn) {
      checkBtn.disabled = true;
      checkBtn.textContent = "正在检查...";
    }
    if (updateCheckManual && desc) {
      desc.style.color = "";
      desc.textContent = checkingMessage;
    }

    updateCheckPromise = (async () => {
      try {
        const report = await invoke("check_app_update");
        const isManual = updateCheckManual;
        latestUpdateReport = report;
        renderVersionTagBadge();
        if (desc) {
          desc.style.color = "";
        }

        const headline = el("update-version-headline");
        const installBtn = el("install-update-btn");
        const notesBox = el("update-notes-box");
        const sizeStr =
          report.download_size && report.download_size > 0
            ? ` · 包大小 ${(report.download_size / 1048576).toFixed(1)} MB`
            : "";

        if (report.update_available) {
          if (headline) {
            headline.textContent = `发现新版本 v${report.latest_version}（当前 v${report.current_version}）`;
          }
          if (desc) {
            desc.textContent = `${report.message}${sizeStr}`;
          }
          if (installBtn) {
            installBtn.textContent = `立即热更新并重启 (v${report.latest_version})`;
            installBtn.classList.remove("hidden");
          }
          if (notesBox) {
            const cleanNotes = String(report.notes || "").trim();
            if (cleanNotes) {
              notesBox.textContent = `v${report.latest_version} 更新内容（发布于 ${report.published_at}）：\n${cleanNotes}`;
              notesBox.classList.remove("hidden");
            } else {
              notesBox.classList.add("hidden");
            }
          }
          pushAuditLine(`检测到新版本 v${report.latest_version}（后量子签名已核验 · ${report.source_label}）`);
          showNoticeToast(`发现新版本 v${report.latest_version}，可在「画面与安全」一键热更新`);
        } else {
          if (headline) {
            headline.textContent = `当前已是最新版本 v${report.current_version}`;
          }
          if (desc) {
            desc.textContent = report.message;
          }
          installBtn?.classList.add("hidden");
          notesBox?.classList.add("hidden");
          if (isManual) {
            showNoticeToast(`✓ ${report.message}`);
          }
        }
      } catch (e) {
        const isManual = updateCheckManual;
        const uiErr = normalizeUpdateUiError(e, currentAppVersion);
        if (uiErr.clearPending) {
          latestUpdateReport = null;
          renderVersionTagBadge();
          el("install-update-btn")?.classList.add("hidden");
          el("update-notes-box")?.classList.add("hidden");
        }
        if (uiErr.isSecurityAlert) {
          if (desc) {
            desc.style.color = "var(--danger)";
            desc.textContent = uiErr.message;
          }
          pushAuditLine(uiErr.message);
          if (isManual) {
            showSecurityToast(uiErr.message);
          }
        } else if (isManual) {
          const headline = el("update-version-headline");
          if (headline && uiErr.headline) {
            headline.textContent = uiErr.headline;
          }
          if (desc) {
            desc.style.color = "";
            desc.textContent = uiErr.message;
          }
          const toastText =
            uiErr.kind === "no_published_manifest" ? `✓ ${uiErr.message}` : uiErr.message;
          showNoticeToast(toastText);
        } else if (uiErr.kind === "no_published_manifest") {
          const headline = el("update-version-headline");
          if (headline && uiErr.headline) {
            headline.textContent = uiErr.headline;
          }
          if (desc) {
            desc.style.color = "";
            desc.textContent = uiErr.message;
          }
        }
      } finally {
        updateChecking = false;
        updateCheckManual = false;
        updateCheckPromise = null;
        if (checkBtn && !updateInstalling) {
          checkBtn.disabled = false;
          checkBtn.textContent = "检查更新";
        }
      }
    })();

    await updateCheckPromise;
  }

  async function runInstallUpdate() {
    if (updateInstalling) return;
    updateInstalling = true;
    const installBtn = el("install-update-btn");
    const checkBtn = el("check-update-btn");
    const saveBtn = el("save-update-settings-btn");
    const progWrap = el("update-progress-wrap");
    const progFill = el("update-progress-fill");
    const progText = el("update-progress-text");
    const desc = el("update-status-desc");

    if (installBtn) {
      installBtn.disabled = true;
      installBtn.textContent = "正在下载并校验...";
    }
    if (checkBtn) checkBtn.disabled = true;
    if (saveBtn) saveBtn.disabled = true;
    if (progWrap) progWrap.classList.remove("hidden");
    if (progFill) progFill.style.width = "2%";
    if (progText) progText.textContent = "正在连接更新源并准备下载...";

    try {
      await invoke("install_app_update");
    } catch (e) {
      updateInstalling = false;
      const uiErr = normalizeUpdateUiError(e, currentAppVersion);
      if (uiErr.clearPending) {
        latestUpdateReport = null;
        renderVersionTagBadge();
        installBtn?.classList.add("hidden");
        el("update-notes-box")?.classList.add("hidden");
      }
      if (installBtn) {
        installBtn.disabled = false;
        installBtn.textContent = latestUpdateReport?.latest_version
          ? `重试热更新并重启 (v${latestUpdateReport.latest_version})`
          : "立即热更新并重启";
      }
      if (checkBtn) checkBtn.disabled = false;
      if (saveBtn) saveBtn.disabled = false;

      if (uiErr.isSecurityAlert) {
        if (progText) {
          progText.textContent = `热更新安全拦截：${uiErr.message}`;
        }
        if (desc) {
          desc.style.color = "var(--danger)";
          desc.textContent = uiErr.message;
        }
        pushAuditLine(uiErr.message);
        showSecurityToast(uiErr.message);
      } else {
        if (uiErr.headline) {
          const headline = el("update-version-headline");
          if (headline) headline.textContent = uiErr.headline;
        }
        if (progText) {
          progText.textContent = uiErr.message;
        }
        if (desc && uiErr.clearPending) {
          desc.style.color = "";
          desc.textContent = uiErr.message;
        }
        const toastText =
          uiErr.kind === "no_published_manifest" ? `✓ ${uiErr.message}` : uiErr.message;
        showNoticeToast(toastText);
      }
    }
  }

  async function saveUpdateSettings(silentToggle = false) {
    const saveBtn = el("save-update-settings-btn");
    const customMirrorBaseUrl = (el("update-mirror-input")?.value || "").trim();
    const autoCheckOnStartup = Boolean(el("update-autocheck-check")?.checked);
    if (saveBtn && !silentToggle) {
      saveBtn.disabled = true;
      saveBtn.textContent = "保存中...";
    }
    try {
      const prevMirror = lastSavedCustomMirror;
      const updated = await invoke("set_update_settings", {
        customMirrorBaseUrl,
        autoCheckOnStartup,
      });
      if ((updated.custom_mirror_base_url || "") !== prevMirror) {
        resetPendingUpdateUi(updated);
      }
      renderUpdateSettingsUi(updated);
      const preferred = updated.effective_primary_url;
      const srcNote = updated.custom_mirror_base_url || hostFromBaseUrl(preferred) !== "github.com"
        ? `优先使用 ${preferred}，失败时直连 GitHub Releases`
        : "仅使用 GitHub Releases";
      setUpdateFeedback(`✓ 热更新配置已保存：${srcNote}`, "ok");
      if (!silentToggle) {
        showNoticeToast("✓ 热更新源配置已保存");
      }
    } catch (e) {
      if (silentToggle && el("update-autocheck-check")) {
        el("update-autocheck-check").checked = !autoCheckOnStartup;
      }
      setUpdateFeedback(String(e), "err");
      showSecurityToast(String(e));
    } finally {
      if (saveBtn && !silentToggle) {
        saveBtn.disabled = false;
        saveBtn.textContent = "保存热更新配置";
      }
    }
  }

  async function initHotUpdater() {
    try {
      const cfg = await invoke("get_update_settings");
      renderUpdateSettingsUi(cfg);
      if (cfg.auto_check_on_startup && cfg.pq_pubkey_configured) {
        setTimeout(() => {
          if (!state.connected && !updateChecking && !updateInstalling) {
            runUpdateCheck(false);
          }
        }, 3200);
      }
    } catch (e) {
      console.warn("get_update_settings:", e);
    }
  }

  listen("apusdesk://update-progress", ({ payload }) => {
    if (!payload) return;
    const progWrap = el("update-progress-wrap");
    const progFill = el("update-progress-fill");
    const progText = el("update-progress-text");
    if (progWrap) progWrap.classList.remove("hidden");
    if (progFill && typeof payload.percent === "number") {
      const pct = Math.max(0, Math.min(100, payload.percent));
      progFill.style.width = `${pct.toFixed(1)}%`;
    }
    if (progText && payload.message) {
      progText.textContent = String(payload.message);
    }
  });

  listen("apusdesk://open-update-panel", () => {
    if (!state.connected) {
      openUpdateSettingsPanel();
    }
    runUpdateCheck(true);
  });

  el("app-version-label")?.addEventListener("click", () => {
    openUpdateSettingsPanel();
    if (!latestUpdateReport && !updateChecking && !updateInstalling) {
      runUpdateCheck(true);
    }
  });
  el("check-update-btn")?.addEventListener("click", () => runUpdateCheck(true));
  el("install-update-btn")?.addEventListener("click", runInstallUpdate);
  el("save-update-settings-btn")?.addEventListener("click", () => saveUpdateSettings(false));
  el("update-autocheck-check")?.addEventListener("change", () => saveUpdateSettings(true));
  el("update-mirror-input")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      saveUpdateSettings(false);
    }
  });

  loadVirtualMeshSettings();
  initHotUpdater();
  refreshWindowsAccess();
  refreshConnectionHistory();
  refreshHostedAgentInfo().then(() => scanLanPeers());
  setInterval(() => {
    if (!document.hidden && !state.connected) {
      refreshHostedAgentInfo();
    }
  }, 2500);
  initProbe();
})();
