/* The finger (ui/DESIGN.md): appears only while the pointer is close to a key or a hero button,
   unfolds out of a fist toward it, follows with spring physics (the hand leans against its own
   motion), presses the button it is over, glitches at random, and folds away when the pointer
   leaves. No finger on touch screens or for people who ask their system for reduced motion. */
(function () {
  "use strict";
  var mq = function (q) { return window.matchMedia && window.matchMedia(q).matches; };
  var row = document.getElementById("row"), finger = document.getElementById("finger");
  if (!row || !finger || mq("(prefers-reduced-motion: reduce)") || !mq("(hover: hover) and (pointer: fine)")) return;

  var keys = [].slice.call(row.querySelectorAll(".gl-key"));
  var buttons = [].slice.call(document.querySelectorAll(".gl-hero-actions .gl-btn"));
  var disp = document.getElementById("fg-disp"), noise = document.getElementById("fg-noise");
  var NEAR = 0.55, BASE_TILT = -12;
  var s = { x: 0, y: 0, vx: 0, vy: 0, tilt: BASE_TILT, vt: 0, tx: 0, ty: 0, gx: 0, on: false,
            target: null, press: null, raf: 0, t: 0, frame: 0, hideTimer: 0, glitchTimer: 0 };

  function K() { return (keys[0] && keys[0].offsetWidth) || 120; }
  function rnd(a, b) { return a + Math.random() * (b - a); }

  // Boxes in the key row's coordinates. Keys use layout offsets, so their own tilt does not jitter the aim.
  function box(el, rowRect) {
    if (el.classList.contains("gl-key")) {
      var x = 0, y = 0, n = el;
      while (n && n !== row) { x += n.offsetLeft; y += n.offsetTop; n = n.offsetParent; }
      return { l: x, t: y, r: x + el.offsetWidth, b: y + el.offsetHeight };
    }
    var r = el.getBoundingClientRect();
    return { l: r.left - rowRect.left, t: r.top - rowRect.top, r: r.right - rowRect.left, b: r.bottom - rowRect.top };
  }

  function onMove(e) {
    if (row.offsetParent === null) return hide();          // hero hidden (?report-only)
    var rr = row.getBoundingClientRect(), px = e.clientX - rr.left, py = e.clientY - rr.top;
    var best = null, bestBox = null, bd = Infinity;
    keys.concat(buttons).forEach(function (el) {
      var b = box(el, rr);
      var d = Math.hypot(Math.max(b.l - px, 0, px - b.r), Math.max(b.t - py, 0, py - b.b));
      if (d < bd) { bd = d; best = el; bestBox = b; }
    });
    if (best && bd < NEAR * K()) aim(best, bestBox, bd === 0); else hide();
  }

  function aim(el, b, inside) {
    var k = K(), h = b.b - b.t;
    s.tx = (b.l + b.r) / 2 + k * 0.1;
    s.ty = inside ? b.t + h * 0.62 : b.b + k * 0.2;          // hover just below; press onto the face
    setPress(inside ? el : null);
    if (!s.on) show(); else if (el !== s.target) burst(2);
    s.target = el;
    kick();
  }

  function show() {
    clearTimeout(s.hideTimer);
    var k = K();
    s.on = true;
    s.x = s.tx + k * 0.18; s.y = s.ty + k * 0.95; s.vx = 0; s.vy = -k * 2.2;   // rises from below
    s.tilt = BASE_TILT + 20; s.vt = 0;
    finger.style.setProperty("--fk", k + "px");
    finger.classList.remove("closing", "open");
    finger.classList.add("on");
    requestAnimationFrame(function () { requestAnimationFrame(function () { if (s.on) finger.classList.add("open"); }); });
    burst(3);
    scheduleGlitch();
  }

  function hide() {
    if (!s.on) return;
    s.on = false;
    s.target = null;
    setPress(null);
    clearTimeout(s.glitchTimer);
    finger.classList.remove("open");
    finger.classList.add("closing");
    burst(2);
    s.hideTimer = setTimeout(function () { if (!s.on) finger.classList.remove("on", "closing"); }, 440);
  }

  function setPress(el) {
    if (s.press && s.press !== el) s.press.classList.remove("is-pressed");
    if (el) el.classList.add("is-pressed");
    s.press = el;
    finger.classList.toggle("press", !!el);
  }

  // Springs: position overshoots a little; the hand leans against its motion, exaggerated.
  function kick() { if (!s.raf) { s.t = performance.now(); s.raf = requestAnimationFrame(step); } }
  function step(now) {
    var dt = Math.min(0.033, (now - s.t) / 1000), k = K();
    s.t = now;
    var ax = 190 * (s.tx - s.x) - 15 * s.vx, ay = 190 * (s.ty - s.y) - 15 * s.vy;
    s.vx += ax * dt; s.vy += ay * dt; s.x += s.vx * dt; s.y += s.vy * dt;
    var lean = BASE_TILT + Math.max(-35, Math.min(35, s.vx * 0.06));
    s.vt += (140 * (lean - s.tilt) - 11 * s.vt) * dt; s.tilt += s.vt * dt;
    finger.style.transform = "translate(" + (s.x - k * 1.8 + s.gx).toFixed(1) + "px," + (s.y - k * 0.4).toFixed(1) + "px)";
    finger.style.setProperty("--tilt", s.tilt.toFixed(2) + "deg");
    if (s.on && noise && ++s.frame % 5 === 0) noise.setAttribute("seed", String(Math.floor(rnd(1, 999))));  // lines never sit still
    var moving = Math.abs(s.vx) + Math.abs(s.vy) + Math.abs(s.vt) > 1 || Math.abs(s.tx - s.x) + Math.abs(s.ty - s.y) > 0.5;
    s.raf = (s.on || moving || finger.classList.contains("closing")) ? requestAnimationFrame(step) : 0;
  }

  // Glitches: a horizontal tear (displacement), a sideways jump and a two-blue split, in short bursts.
  function burst(n) {
    var i = 0;
    (function one() {
      if (disp) disp.setAttribute("scale", rnd(10, 28).toFixed(1));
      if (noise) noise.setAttribute("seed", String(Math.floor(rnd(1, 999))));
      s.gx = rnd(-8, 8);
      finger.classList.add("glitch");
      kick();
      setTimeout(function () {
        if (disp) disp.setAttribute("scale", "2.5");
        s.gx = 0;
        finger.classList.remove("glitch");
        if (++i < n) setTimeout(one, rnd(30, 90));
      }, rnd(40, 120));
    })();
  }
  function scheduleGlitch() {
    clearTimeout(s.glitchTimer);
    s.glitchTimer = setTimeout(function () {
      if (!s.on) return;
      burst(Math.random() < 0.3 ? 2 : 1);
      scheduleGlitch();
    }, rnd(260, 1400));
  }

  document.addEventListener("pointermove", onMove, { passive: true });
  document.addEventListener("pointerleave", hide);
  window.addEventListener("blur", hide);
  window.addEventListener("scroll", hide, { passive: true });
  document.addEventListener("pointerdown", function () { if (s.press) burst(1); });
})();
