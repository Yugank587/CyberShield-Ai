/* ============================================================================
   CYBERSHIELD AI — HANNYA PARTICLE FIELD ENGINE
   2.5D procedural Noh Hannya mask point cloud + cursor disc-void solver
   and subtle ambient dust/bokeh field (zero external dependencies)
============================================================================ */

(function () {
    "use strict";

    const REDUCED_MOTION = window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    function isDarkTheme() {
        return document.documentElement.dataset.theme !== "light";
    }

    document.addEventListener("DOMContentLoaded", function () {
        initAmbientDust();
        document.querySelectorAll("[data-hannya-stage]").forEach(initHannyaStage);
    });

    /* ------------------------------------------------------------------------
       1. AMBIENT BACKGROUND DUST & BOKEH (WORKSPACE + GUEST BACKDROP)
    ------------------------------------------------------------------------ */
    function initAmbientDust() {
        const canvas = document.getElementById("hannyaAmbientCanvas");
        if (!canvas) return;

        const ctx = canvas.getContext("2d");
        if (!ctx) return;

        let width = 0;
        let height = 0;
        let dpr = 1;
        let rafId = null;

        const COUNT = 80;
        const particles = [];

        function seedParticles() {
            particles.length = 0;
            for (let i = 0; i < COUNT; i++) {
                const isBokeh = i < 9;
                const isBright = !isBokeh && i % 5 === 0;
                particles.push({
                    x: Math.random(),
                    y: Math.random(),
                    vx: (Math.random() - 0.5) * 0.00018,
                    vy: -0.00008 - Math.random() * 0.00022,
                    r: isBokeh ? (3.2 + Math.random() * 4.5) : (0.9 + Math.random() * 1.5),
                    alpha: isBokeh ? (0.045 + Math.random() * 0.055) : (isBright ? 0.34 : (0.12 + Math.random() * 0.16)),
                    bright: isBright,
                    bokeh: isBokeh,
                    phase: Math.random() * Math.PI * 2
                });
            }
        }

        function resize() {
            dpr = Math.min(window.devicePixelRatio || 1, 2);
            width = window.innerWidth;
            height = window.innerHeight;
            canvas.width = Math.max(1, Math.floor(width * dpr));
            canvas.height = Math.max(1, Math.floor(height * dpr));
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }

        function drawFrame(now) {
            ctx.clearRect(0, 0, width, height);
            const dark = isDarkTheme();

            for (let i = 0; i < particles.length; i++) {
                const p = particles[i];
                if (!REDUCED_MOTION) {
                    p.x += p.vx + Math.sin(now * 0.0004 + p.phase) * 0.00006;
                    p.y += p.vy;
                    if (p.y < -0.04) p.y = 1.04;
                    if (p.x < -0.04) p.x = 1.04;
                    if (p.x > 1.04) p.x = -0.04;
                }

                const px = p.x * width;
                const py = p.y * height;

                let color;
                if (dark) {
                    if (p.bokeh) color = "rgba(44, 230, 141, " + p.alpha + ")";
                    else if (p.bright) color = "rgba(52, 245, 154, " + p.alpha + ")";
                    else color = "rgba(75, 94, 85, " + (p.alpha * 1.35) + ")";
                } else {
                    if (p.bokeh) color = "rgba(5, 150, 105, " + (p.alpha * 0.7) + ")";
                    else if (p.bright) color = "rgba(4, 120, 87, " + (p.alpha * 0.65) + ")";
                    else color = "rgba(75, 94, 85, " + (p.alpha * 0.45) + ")";
                }

                ctx.beginPath();
                ctx.arc(px, py, p.r, 0, Math.PI * 2);
                ctx.fillStyle = color;
                ctx.fill();
            }
        }

        function tick(now) {
            drawFrame(now || 0);
            if (!REDUCED_MOTION) {
                rafId = window.requestAnimationFrame(tick);
            }
        }

        seedParticles();
        resize();
        window.addEventListener("resize", function () {
            resize();
            if (REDUCED_MOTION) drawFrame(0);
        });
        document.addEventListener("cybershield:themechange", function () {
            if (REDUCED_MOTION) drawFrame(0);
        });
        document.addEventListener("visibilitychange", function () {
            if (document.hidden && rafId) {
                window.cancelAnimationFrame(rafId);
                rafId = null;
            } else if (!document.hidden && !REDUCED_MOTION && !rafId) {
                rafId = window.requestAnimationFrame(tick);
            }
        });

        tick(0);
    }

    /* ------------------------------------------------------------------------
       2. PROCEDURAL HANNYA MASK POINT CLOUD + CURSOR DISC VOID
    ------------------------------------------------------------------------ */
    function buildHannyaMaskPoints(showHorns) {
        const size = 240;
        const maskCanvas = document.createElement("canvas");
        maskCanvas.width = size;
        maskCanvas.height = size;
        const mctx = maskCanvas.getContext("2d");

        const edgeCanvas = document.createElement("canvas");
        edgeCanvas.width = size;
        edgeCanvas.height = size;
        const ectx = edgeCanvas.getContext("2d");

        // Helper to map normalized coords [-1, 1] -> pixel coords
        const cx = size * 0.5;
        const cy = size * 0.55;
        const s = size * 0.41;
        function x(nx) { return cx + nx * s; }
        function y(ny) { return cy + ny * s; }

        function drawSilhouette(ctx, mode) {
            ctx.save();
            ctx.lineJoin = "round";
            ctx.lineCap = "round";

            // Base skull / jaw / cheekbones
            ctx.beginPath();
            ctx.moveTo(x(0), y(-0.62));
            ctx.bezierCurveTo(x(0.32), y(-0.62), x(0.56), y(-0.42), x(0.62), y(-0.12));
            ctx.bezierCurveTo(x(0.69), y(0.10), x(0.62), y(0.30), x(0.48), y(0.45));
            ctx.bezierCurveTo(x(0.38), y(0.66), x(0.20), y(0.84), x(0), y(0.88));
            ctx.bezierCurveTo(x(-0.20), y(0.84), x(-0.38), y(0.66), x(-0.48), y(0.45));
            ctx.bezierCurveTo(x(-0.62), y(0.30), x(-0.69), y(0.10), x(-0.62), y(-0.12));
            ctx.bezierCurveTo(x(-0.56), y(-0.42), x(-0.32), y(-0.62), x(0), y(-0.62));
            ctx.closePath();

            if (mode === "fill") {
                ctx.fillStyle = "#ffffff";
                ctx.fill();
            } else {
                ctx.strokeStyle = "#ffffff";
                ctx.lineWidth = 3.2;
                ctx.stroke();
            }

            // Two curved Noh Hannya horns
            if (showHorns) {
                [-1, 1].forEach(function (dir) {
                    ctx.beginPath();
                    ctx.moveTo(x(dir * 0.24), y(-0.52));
                    ctx.bezierCurveTo(x(dir * 0.34), y(-0.78), x(dir * 0.44), y(-1.02), x(dir * 0.25), y(-1.26));
                    ctx.bezierCurveTo(x(dir * 0.30), y(-1.02), x(dir * 0.20), y(-0.76), x(dir * 0.11), y(-0.57));
                    ctx.closePath();
                    if (mode === "fill") {
                        ctx.fillStyle = "#ffffff";
                        ctx.fill();
                    } else {
                        ctx.strokeStyle = "#ffffff";
                        ctx.lineWidth = 2.6;
                        ctx.stroke();
                    }
                });
            }

            // Cutouts (hollow almond eyes, nostrils, fanged grimace)
            if (mode === "fill") {
                ctx.globalCompositeOperation = "destination-out";
            }

            // Fierce angled eyes
            [-1, 1].forEach(function (dir) {
                ctx.beginPath();
                ctx.moveTo(x(dir * 0.12), y(-0.08));
                ctx.bezierCurveTo(x(dir * 0.24), y(-0.22), x(dir * 0.42), y(-0.20), x(dir * 0.49), y(-0.08));
                ctx.bezierCurveTo(x(dir * 0.40), y(0.03), x(dir * 0.22), y(0.04), x(dir * 0.12), y(-0.08));
                ctx.closePath();
                if (mode === "fill") {
                    ctx.fill();
                } else {
                    ctx.strokeStyle = "#ffffff";
                    ctx.lineWidth = 2.4;
                    ctx.stroke();
                }
            });

            // Nostrils
            [-1, 1].forEach(function (dir) {
                ctx.beginPath();
                ctx.ellipse(x(dir * 0.085), y(0.14), 5.5, 3.6, dir * 0.35, 0, Math.PI * 2);
                if (mode === "fill") ctx.fill();
                else {
                    ctx.lineWidth = 1.8;
                    ctx.stroke();
                }
            });

            // Wide sinister grimacing mouth
            ctx.beginPath();
            ctx.moveTo(x(-0.42), y(0.38));
            ctx.bezierCurveTo(x(-0.22), y(0.28), x(0.22), y(0.28), x(0.42), y(0.38));
            ctx.bezierCurveTo(x(0.38), y(0.62), x(0.18), y(0.66), x(0), y(0.65));
            ctx.bezierCurveTo(x(-0.18), y(0.66), x(-0.38), y(0.62), x(-0.42), y(0.38));
            ctx.closePath();
            if (mode === "fill") {
                ctx.fill();
            } else {
                ctx.lineWidth = 2.4;
                ctx.stroke();
            }

            // Brow & cheekbone contour lines (edge canvas only)
            if (mode === "edge") {
                ctx.globalCompositeOperation = "source-over";
                // Furrowed brow lines
                [-1, 1].forEach(function (dir) {
                    ctx.beginPath();
                    ctx.moveTo(x(dir * 0.04), y(-0.16));
                    ctx.bezierCurveTo(x(dir * 0.18), y(-0.32), x(dir * 0.38), y(-0.33), x(dir * 0.50), y(-0.20));
                    ctx.lineWidth = 2.0;
                    ctx.stroke();

                    // Cheekbone ridge
                    ctx.beginPath();
                    ctx.moveTo(x(dir * 0.52), y(0.06));
                    ctx.bezierCurveTo(x(dir * 0.44), y(0.20), x(dir * 0.30), y(0.25), x(dir * 0.16), y(0.22));
                    ctx.lineWidth = 1.7;
                    ctx.stroke();
                });

                // Upper fangs inside mouth rim
                [-1, 1].forEach(function (dir) {
                    ctx.beginPath();
                    ctx.moveTo(x(dir * 0.21), y(0.32));
                    ctx.lineTo(x(dir * 0.25), y(0.47));
                    ctx.lineTo(x(dir * 0.15), y(0.33));
                    ctx.lineWidth = 1.8;
                    ctx.stroke();
                });
            }

            ctx.restore();
        }

        drawSilhouette(mctx, "fill");
        drawSilhouette(ectx, "edge");

        const fillData = mctx.getImageData(0, 0, size, size).data;
        const edgeData = ectx.getImageData(0, 0, size, size).data;

        const edgePts = [];
        const bodyPts = [];

        for (let py = 0; py < size; py += 2) {
            for (let px = 0; px < size; px += 2) {
                const idx = (py * size + px) * 4 + 3;
                const nx = (px - cx) / s;
                const ny = (py - cy) / s;
                if (edgeData[idx] > 110) {
                    edgePts.push({ nx: nx, ny: ny });
                } else if (fillData[idx] > 120) {
                    bodyPts.push({ nx: nx, ny: ny });
                }
            }
        }

        const totalTarget = 1950;
        const outlineTarget = Math.floor(totalTarget * 0.28);
        const bokehTarget = Math.floor(totalTarget * 0.05);
        const bodyTarget = totalTarget - outlineTarget - bokehTarget;

        const particles = [];

        function pickRandom(arr) {
            return arr[Math.floor(Math.random() * arr.length)];
        }

        // Outline / contour particles (bright #34f59a)
        for (let i = 0; i < outlineTarget && edgePts.length; i++) {
            const pt = pickRandom(edgePts);
            const jx = (Math.random() - 0.5) * 0.015;
            const jy = (Math.random() - 0.5) * 0.015;
            const z = (Math.random() - 0.5) * 0.06;
            particles.push({
                bx: pt.nx + jx,
                by: pt.ny + jy,
                bz: z,
                x: pt.nx + jx,
                y: pt.ny + jy,
                z: z,
                kind: "outline",
                size: 1.35 + Math.random() * 0.9,
                tone: Math.random()
            });
        }

        // Interior slab particles (rich emerald #10b981 -> #134e36)
        for (let i = 0; i < bodyTarget && bodyPts.length; i++) {
            const pt = pickRandom(bodyPts);
            const jx = (Math.random() - 0.5) * 0.018;
            const jy = (Math.random() - 0.5) * 0.018;
            const z = (Math.random() - 0.5) * 0.06;
            particles.push({
                bx: pt.nx + jx,
                by: pt.ny + jy,
                bz: z,
                x: pt.nx + jx,
                y: pt.ny + jy,
                z: z,
                kind: "body",
                size: 1.0 + Math.random() * 0.9,
                tone: Math.random()
            });
        }

        // Ambient bokeh & dust particles around the mask
        for (let i = 0; i < bokehTarget; i++) {
            const angle = Math.random() * Math.PI * 2;
            const dist = 0.55 + Math.random() * 0.85;
            const bx = Math.cos(angle) * dist;
            const by = Math.sin(angle) * dist * 0.85 - 0.1;
            const bz = (Math.random() - 0.5) * 0.4;
            particles.push({
                bx: bx,
                by: by,
                bz: bz,
                x: bx,
                y: by,
                z: bz,
                kind: "bokeh",
                size: 2.2 + Math.random() * 3.4,
                tone: Math.random()
            });
        }

        return particles;
    }

    function initHannyaStage(stage) {
        const canvas = stage.querySelector("canvas");
        if (!canvas) return;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;

        const fpsEl = stage.querySelector("[data-hannya-fps]");
        const countEl = stage.querySelector("[data-hannya-count]");
        const displacedEl = stage.querySelector("[data-hannya-displaced]");
        const energyEl = stage.querySelector("[data-hannya-energy]");

        const guiDrawer = stage.querySelector("[data-hannya-gui]");
        const guiToggle = stage.querySelector("[data-hannya-gui-toggle]");
        const hornsInput = stage.querySelector('[data-hannya-ctrl="horns"]');
        const spinInput = stage.querySelector('[data-hannya-ctrl="spin"]');
        const cursorInput = stage.querySelector('[data-hannya-ctrl="cursor"]');
        const resetBtn = stage.querySelector('[data-hannya-ctrl="reset"]');

        const state = {
            horns: true,
            spinSpeed: 0.18,
            cursorRadius: 0.28,
            swayAmp: 0.15,
            dolly: 0.0,
            pointerActive: false,
            px: 0,
            py: 0,
            energy: 0
        };

        let particles = buildHannyaMaskPoints(state.horns);
        if (countEl) {
            countEl.textContent = particles.length.toLocaleString("en-US") + " particles";
        }

        let width = 1;
        let height = 1;
        let dpr = 1;
        let rafId = null;
        let lastFrameTime = performance.now();
        let fpsSmooth = 60;

        function resize() {
            const rect = stage.getBoundingClientRect();
            dpr = Math.min(window.devicePixelRatio || 1, 2);
            width = Math.max(240, Math.floor(rect.width));
            height = Math.max(240, Math.floor(rect.height));
            canvas.width = Math.floor(width * dpr);
            canvas.height = Math.floor(height * dpr);
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }

        function updateGuiNumbers() {
            const spinVal = stage.querySelector('[data-hannya-val="spin"]');
            const cursorVal = stage.querySelector('[data-hannya-val="cursor"]');
            if (spinVal) spinVal.textContent = state.spinSpeed.toFixed(2);
            if (cursorVal) cursorVal.textContent = state.cursorRadius.toFixed(2);
        }

        if (guiToggle && guiDrawer) {
            guiToggle.addEventListener("click", function () {
                const collapsed = guiDrawer.classList.toggle("is-collapsed");
                guiToggle.setAttribute("aria-expanded", String(!collapsed));
            });
        }

        if (hornsInput) {
            hornsInput.addEventListener("change", function () {
                state.horns = Boolean(hornsInput.checked);
                particles = buildHannyaMaskPoints(state.horns);
                if (countEl) {
                    countEl.textContent = particles.length.toLocaleString("en-US") + " particles";
                }
            });
        }

        if (spinInput) {
            spinInput.addEventListener("input", function () {
                state.spinSpeed = parseFloat(spinInput.value) || 0;
                updateGuiNumbers();
            });
        }

        if (cursorInput) {
            cursorInput.addEventListener("input", function () {
                state.cursorRadius = parseFloat(cursorInput.value) || 0.1;
                updateGuiNumbers();
            });
        }

        if (resetBtn) {
            resetBtn.addEventListener("click", function () {
                state.horns = true;
                state.spinSpeed = 0.18;
                state.cursorRadius = 0.28;
                state.dolly = 0.2;
                if (hornsInput) hornsInput.checked = true;
                if (spinInput) spinInput.value = "0.18";
                if (cursorInput) cursorInput.value = "0.28";
                particles = buildHannyaMaskPoints(true);
                if (countEl) {
                    countEl.textContent = particles.length.toLocaleString("en-US") + " particles";
                }
                updateGuiNumbers();
            });
        }

        stage.addEventListener("pointermove", function (e) {
            const rect = canvas.getBoundingClientRect();
            const scale = Math.min(width, height) * 0.37;
            state.px = (e.clientX - rect.left - width * 0.5) / scale;
            state.py = (e.clientY - rect.top - height * 0.53) / scale;
            state.pointerActive = true;
        });

        stage.addEventListener("pointerleave", function () {
            state.pointerActive = false;
        });

        function render(now) {
            const dt = Math.min(0.05, Math.max(0.001, (now - lastFrameTime) / 1000));
            lastFrameTime = now;
            if (dt > 0) {
                fpsSmooth = fpsSmooth * 0.9 + (1 / dt) * 0.1;
            }

            if (state.dolly < 1) {
                state.dolly = Math.min(1, state.dolly + (REDUCED_MOTION ? 1 : dt * 1.15));
            }
            const dollyEase = 1 - Math.pow(1 - state.dolly, 3);
            const t = REDUCED_MOTION ? 0 : now * 0.001;
            const yaw = Math.sin(t * 0.7) * state.swayAmp + Math.sin(t * state.spinSpeed) * 0.26;
            const cosY = Math.cos(yaw);
            const sinY = Math.sin(yaw);

            const dark = isDarkTheme();
            ctx.clearRect(0, 0, width, height);

            const scale = Math.min(width, height) * 0.37 * (0.28 + 0.72 * dollyEase);
            const centerX = width * 0.5;
            const centerY = height * 0.53;
            const radius = state.cursorRadius;

            let displacedCount = 0;
            let totalDisplacement = 0;

            for (let i = 0; i < particles.length; i++) {
                const p = particles[i];

                // Rotate shallow slab around Y axis
                const rx = p.bx * cosY - p.bz * sinY;
                const rz = p.bx * sinY + p.bz * cosY;
                const ry = p.by + Math.sin(t * 0.9 + p.bx * 3) * (p.kind === "bokeh" ? 0.015 : 0.003);

                let targetX = rx;
                let targetY = ry;
                let onRim = false;

                if (state.pointerActive) {
                    const dx = rx - state.px;
                    const dy = ry - state.py;
                    const dist = Math.hypot(dx, dy);
                    if (dist < radius) {
                        displacedCount++;
                        const angle = dist > 0.0001 ? Math.atan2(dy, dx) : (i * 2.39996);
                        const rimJitter = 1 + (p.tone - 0.5) * 0.05;
                        targetX = state.px + Math.cos(angle) * radius * rimJitter;
                        targetY = state.py + Math.sin(angle) * radius * rimJitter;
                        totalDisplacement += (radius - dist);
                        onRim = true;
                    }
                }

                // Snap in 4x faster than relaxing out
                const rate = onRim ? 0.36 : 0.09;
                p.x += (targetX - p.x) * (REDUCED_MOTION ? 1 : rate);
                p.y += (targetY - p.y) * (REDUCED_MOTION ? 1 : rate);
                p.z = rz;

                const perspective = 1 / (1 - p.z * 0.22);
                const sx = centerX + p.x * scale * perspective;
                const sy = centerY + p.y * scale * perspective;
                const pr = p.size * (0.45 + 0.55 * dollyEase) * perspective;

                if (dark) {
                    if (onRim || p.kind === "outline") {
                        ctx.fillStyle = p.tone > 0.35
                            ? "rgba(52, 245, 154, " + (onRim ? 0.96 : 0.88) + ")"
                            : "rgba(44, 230, 141, 0.78)";
                    } else if (p.kind === "bokeh") {
                        ctx.fillStyle = p.tone > 0.5
                            ? "rgba(75, 94, 85, 0.26)"
                            : "rgba(42, 92, 70, 0.30)";
                    } else {
                        ctx.fillStyle = p.tone > 0.55
                            ? "rgba(16, 185, 129, 0.74)"
                            : p.tone > 0.22
                                ? "rgba(22, 193, 114, 0.55)"
                                : "rgba(19, 78, 54, 0.72)";
                    }
                } else {
                    if (onRim || p.kind === "outline") {
                        ctx.fillStyle = "rgba(4, 120, 87, " + (onRim ? 0.92 : 0.82) + ")";
                    } else if (p.kind === "bokeh") {
                        ctx.fillStyle = "rgba(75, 94, 85, 0.22)";
                    } else {
                        ctx.fillStyle = p.tone > 0.45
                            ? "rgba(5, 150, 105, 0.65)"
                            : "rgba(19, 78, 54, 0.55)";
                    }
                }

                ctx.beginPath();
                ctx.arc(sx, sy, pr, 0, Math.PI * 2);
                ctx.fill();
            }

            state.energy = state.energy * 0.85 + Math.min(99.9, totalDisplacement * 0.45) * 0.15;

            if (fpsEl) fpsEl.textContent = Math.round(fpsSmooth) + " fps";
            if (displacedEl) displacedEl.textContent = displacedCount.toLocaleString("en-US") + " displaced";
            if (energyEl) {
                energyEl.textContent = state.energy.toFixed(2) + " energy" + (state.pointerActive && displacedCount > 0 ? "" : " (idle)");
            }
        }

        function tick(now) {
            render(now);
            if (!REDUCED_MOTION) {
                rafId = window.requestAnimationFrame(tick);
            }
        }

        updateGuiNumbers();
        resize();
        window.addEventListener("resize", function () {
            resize();
            if (REDUCED_MOTION) render(performance.now());
        });
        document.addEventListener("cybershield:themechange", function () {
            if (REDUCED_MOTION) render(performance.now());
        });

        tick(performance.now());
    }
})();
