/* Mudra report page. Renders window.BCIC_REPORT (schema/report.schema.json); computes nothing.
   Text goes in with textContent only. The key-row light and tilt are the theme's hero script. */
(function () {
  "use strict";

  var MODES = ["history", "plain", "verdict", "expert", "whatif"];
  var ORDER = { red: 0, amber: 1, green: 2, info: 3 };
  var WORD = { green: "Secure", amber: "Needs attention", red: "Problem", info: "Info" };
  var ICON = {   // the theme's status glyphs (theme/icons/status-*.svg)
    green: '<circle cx="12" cy="12" r="8.5"/><path d="m8.4 12.3 2.4 2.4 4.8-5.2"/>',
    amber: '<path d="M12 4 21 19.5H3L12 4Z"/><path d="M12 10v4.2M12 17h.01"/>',
    red: '<path d="M8.5 3.5h7l5 5v7l-5 5h-7l-5-5v-7l5-5Z"/><path d="m9.3 9.3 5.4 5.4M14.7 9.3l-5.4 5.4"/>',
    info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5M12 7.8h.01"/>'
  };

  // ---------- tiny DOM helpers ----------
  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") n.textContent = attrs[k];
      else if (k === "class") n.className = attrs[k];
      else n.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c) n.appendChild(c); });
    return n;
  }
  function icon(sev) {
    var s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = ICON[sev] || ICON.info;   // constant markup from this file, never report text
    return s;
  }
  function tag(sev, word, small) {
    return el("span", { "class": "tag" + (small ? " tag--sm" : ""), "data-sev": sev }, [icon(sev), el("span", { text: word || WORD[sev] })]);
  }
  function short(hex) { return hex && hex.length > 28 ? hex.slice(0, 16) + "…" + hex.slice(-8) : (hex || "—"); }
  function bySeverity(list) { return list.slice().sort(function (a, b) { return ORDER[a.severity] - ORDER[b.severity]; }); }
  function when(iso) {
    if (!iso) return "";
    var d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  function head(title, note) {
    return el("div", { "class": "section-head" }, [el("h2", { "class": "heading", text: title }), note ? el("p", { text: note }) : null]);
  }

  // ---------- views ----------
  function findingCard(f, expert) {
    var card = el("article", { "class": "gl-card", "data-sev": f.severity }, [
      el("div", { "class": "gl-card-head" }, [tag(f.severity, null, true), expert ? el("span", { "class": "gl-card-id", text: f.id }) : null]),
      el("h3", { text: f.title }),
      el("p", { text: expert ? "" : f.plain })
    ]);
    if (expert) {
      card.appendChild(el("p", { "class": "expert", text: f.expert }));
      if ((f.evidence || []).length) {
        var dl = el("dl", { "class": "gl-evidence" });
        f.evidence.forEach(function (e) {
          dl.appendChild(el("dt", { text: e.label + (e.source ? " · " + e.source : "") }));
          dl.appendChild(el("dd", { text: e.value }));
        });
        card.appendChild(dl);
      }
    } else if ((f.fix || []).length) {
      card.appendChild(el("ol", { "class": "gl-fix" }, f.fix.map(function (s) { return el("li", { text: s }); })));
    }
    return card;
  }

  function verdictView(r) {
    var v = r.verdict, c = v.counts;
    var counts = el("div", { "class": "gl-verdict-counts" }, ["red", "amber", "green", "info"].map(function (s) {
      return el("div", { "class": "gl-count", "data-sev": s }, [el("b", { text: String(c[s]) }), el("span", { text: WORD[s] })]);
    }));
    // The hero above already shows the verdict's title and words: here, only its tally.
    var out = [el("article", { "class": "gl-card verdict-card", "data-sev": v.severity }, [
      tag(v.severity), el("p", { text: r.findings.length + " checks on this boot" }), counts])];
    var attention = bySeverity(r.findings.filter(function (f) { return f.severity === "red" || f.severity === "amber"; }));
    var steps = [];
    attention.forEach(function (f) { (f.fix || []).forEach(function (s) { if (steps.indexOf(s) < 0) steps.push(s); }); });
    if (steps.length) {
      out.push(el("section", { "class": "section" }, [head("What to do"),
        el("article", { "class": "gl-card" }, [el("ol", { "class": "gl-fix" }, steps.map(function (s) { return el("li", { text: s }); }))])]));
    }
    if (attention.length) {
      out.push(el("section", { "class": "section" }, [head("Needs your attention", attention.length + " of " + r.findings.length + " checks"),
        el("div", { "class": "cards" }, attention.map(function (f) { return findingCard(f, false); }))]));
    }
    var at = r.attestation;
    if (at) {                                        // H3: this report was checked from a second machine
      var sev = at.verified ? "green" : "red";
      out.push(el("section", { "class": "section" }, [head("Checked from a second machine", "TPM quote over PCRs 0 to 7"),
        el("article", { "class": "gl-card attest-card", "data-sev": sev }, [
          tag(sev, at.verified ? "Proved by the security chip" : "Not proved", true),
          el("p", { text: at.verified
            ? "This computer's security chip signed its start-up record for a fresh challenge, and the record in this report is exactly what it signed."
            : "The signed statement from this computer's security chip does not match this report, or does not check out. Do not rely on it." }),
          el("dl", { "class": "meta" }, [["Signature", at.signature ? "verifies" : "does not verify"], ["Challenge", at.fresh ? "matches" : "does not match"],
            ["Record", at.replay === true ? "matches what the chip signed" : at.replay === false ? "differs from what the chip signed" : "not compared"],
            ["Quoted digest", short(at.quoted_digest)]].reduce(function (acc, row) {
            acc.push(el("dt", { text: row[0] })); acc.push(el("dd", { text: row[1] })); return acc; }, []))])]));
    }
    return out;
  }

  // Actions under every view: share a redacted summary; in the Mudra window, save or open files.
  function actions() {
    var api = window.pywebview && window.pywebview.api, note = el("p", { "class": "action-note", "aria-live": "polite" });
    var row = el("div", { "class": "actions" });
    function say(t) { note.textContent = t; }
    if (window.BCIC_SUMMARY) {
      var copy = el("button", { "class": "gl-btn gl-btn--secondary", type: "button", text: "Copy summary for a forum post" });
      copy.addEventListener("click", function () {
        var text = window.BCIC_SUMMARY;
        var done = function () { say("Copied: a redacted summary (no serial numbers, boot ID or disk IDs). Paste it into your post."); };
        var fallback = function () {
          if (api && api.save_summary) { api.save_summary().then(function (p) { say("Saved the summary to " + p); }); return; }
          var box = el("textarea", { "class": "summary-box", readonly: "readonly", rows: "10" }); box.value = text;
          row.parentNode.appendChild(box); box.focus(); box.select();
          say("Your browser blocked copying: the summary is selected below, press Ctrl+C.");
        };
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback);
        else fallback();
      });
      row.appendChild(copy);
    }
    if (api && api.export_html) {
      var save = el("button", { "class": "gl-btn gl-btn--secondary", type: "button", text: "Save report as HTML" });
      save.addEventListener("click", function () { api.export_html().then(function (p) { say("Saved to " + p); }); });
      row.appendChild(save);
    }
    if (api && api.open_bundle_folder) {
      var open = el("button", { "class": "gl-btn gl-btn--secondary", type: "button", text: "Open the evidence folder" });
      open.addEventListener("click", function () { api.open_bundle_folder().then(function (p) { say(p ? "Opened " + p : "The evidence folder is not on this computer."); }); });
      row.appendChild(open);
    }
    return row.children.length ? el("section", { "class": "section actions-wrap" }, [row, note]) : null;
  }

  function plainView(r) {
    var out = [];
    ["red", "amber", "green", "info"].forEach(function (s) {
      var list = r.findings.filter(function (f) { return f.severity === s; });
      if (list.length) out.push(el("section", { "class": "section" }, [head(WORD[s], list.length + (list.length === 1 ? " check" : " checks")),
        el("div", { "class": "cards" }, list.map(function (f) { return findingCard(f, false); }))]));
    });
    if ((r.readiness || []).length) {
      out.push(el("section", { "class": "section" }, [head("Ready for the 2026 certificate change"),
        el("ul", { "class": "checklist" }, r.readiness.map(function (x) {
          var sev = x.present ? "green" : (x.finding === "RO.KEK2023" || x.finding === "RO.DB.UEFICA2023" ? "amber" : "info");
          return el("li", { "data-sev": sev }, [icon(sev), el("span", { text: x.label }), tag(sev, x.present ? "Present" : "Missing", true)]);
        }))]));
    }
    if ((r.witnesses || []).length) {
      out.push(el("section", { "class": "section" }, [head("Cross-examined", "each fact asked of more than one source"),
        el("ul", { "class": "checklist" }, r.witnesses.map(function (w) {
          var sev = witnessSev(w, r);
          var word = w.agree === true ? w.sources.length + " sources agree" : w.agree === false ? "Sources disagree" : "Not enough sources";
          return el("li", { "data-sev": sev }, [icon(sev), el("span", { text: w.fact }), tag(sev, word, true)]);
        }))]));
    }
    return out;
  }

  // A disagreement is as serious as the finding it raised (W4 after a kernel update is amber, not red).
  function witnessSev(w, r) {
    if (w.agree === true) return "green";
    if (w.agree !== false) return "info";
    var f = (r.findings || []).filter(function (x) { return x.id === w.finding; })[0];
    return f && f.severity !== "green" && f.severity !== "info" ? f.severity : "red";
  }

  function witnessRow(w) {
    var sev = witnessSev(w, this);
    var srcs = el("div", { "class": "gl-sources" });
    var sources = w.sources || [];
    if (sources.some(function (s) { return /^fwupd /.test(s.name); })) {   // W8: show fwupd and bcic side by side per item
      sources = sources.filter(function (s) { return /^fwupd /.test(s.name); }).map(function (s) {
        var item = s.name.slice(6), ours = (w.sources.filter(function (o) { return o.name === "bcic " + item; })[0] || {}).value;
        return { name: item, value: "fwupd " + s.value + ", bcic " + (ours || "—") };
      });
    }
    sources.forEach(function (s, i) {
      if (i) srcs.appendChild(el("span", { "class": "gl-link", "aria-hidden": "true" }));
      srcs.appendChild(el("span", { "class": "gl-source", title: s.name + ": " + s.value }, [el("b", { text: s.name }), document.createTextNode(s.value + (s.when ? " · " + s.when : ""))]));
    });
    return el("div", { "class": "gl-witness", "data-sev": sev === "red" ? "danger" : sev }, [
      el("div", { "class": "gl-witness-fact", text: w.fact }, [el("small", { text: w.id })]), srcs, tag(sev, null, true)]);
  }

  function readout(rows) {
    var t = el("table", { "class": "readout" }, [el("thead", {}, [el("tr", {}, ["", "Bank", "Replayed from the log", "", "Read from the TPM", ""].map(function (h) { return el("th", { text: h }); }))])]);
    var body = el("tbody");
    rows.forEach(function (p) {
      var sev = p.status === "match" ? "green" : p.status === "mismatch" ? "red" : "info";
      body.appendChild(el("tr", { "data-sev": sev, title: p.note || p.status }, [
        el("td", { "class": "idx", text: String(p.index) }), el("td", { text: p.bank }),
        el("td", { "class": "hex", text: short(p.replayed), title: p.replayed || "" }),
        el("td", { "class": "link" }, [el("i")]),
        el("td", { "class": "hex", text: short(p.actual), title: p.actual || "" }),
        el("td", {}, [tag(sev, p.status === "match" ? "Match" : p.status === "mismatch" ? "Differs" : (p.note || "Not checked"), true)])
      ]));
    });
    t.appendChild(body);
    return t;
  }

  function expertView(r) {
    var left = el("div", { "class": "cards" }, bySeverity(r.findings).map(function (f) { return findingCard(f, true); }));
    var right = el("div");
    var m = r.machine || {}, src = r.source || {};
    var meta = el("dl", { "class": "meta" });
    [["Machine", [m.vendor, m.product].filter(Boolean).join(" ")], ["Firmware", [m.firmware_vendor, m.firmware_version, m.firmware_date].filter(Boolean).join(" ")],
     ["System", [m.os, m.kernel].filter(Boolean).join(", ")], ["TPM", m.tpm ? [m.tpm.manufacturer, (m.tpm.banks || []).join(", ")].filter(Boolean).join(", ") : ""],
     ["Captured", when(src.captured_utc)], ["Source", (src.kind || "") + (src.redacted ? ", redacted" : "")]].forEach(function (row) {
      if (row[1]) { meta.appendChild(el("dt", { text: row[0] })); meta.appendChild(el("dd", { text: row[1] })); }
    });
    right.appendChild(el("section", { "class": "panel" }, [head("This machine"), meta]));
    if ((r.witnesses || []).length) right.appendChild(el("section", { "class": "panel" }, [head("Witnesses"), el("div", {}, r.witnesses.map(witnessRow, r))]));
    var boot = (r.pcrs || []).filter(function (p) { return p.index < 16; });
    if (boot.length) right.appendChild(el("section", { "class": "panel" }, [head("Boot record replay", "PCRs 0 to 15"), readout(boot)]));
    var inv = r.inventory || {};
    var stores = el("ul", { "class": "checklist" });
    ["PK", "KEK", "db"].forEach(function (s) {
      (inv[s] || []).forEach(function (c) {
        var sev = c.test_key ? "red" : c.known_as ? "green" : "info";
        stores.appendChild(el("li", { "data-sev": sev, title: c.sha256 || "" }, [icon(sev), el("span", { text: s + " · " + c.subject }),
          el("small", { text: (c.key || "") + (c.not_after ? ", until " + c.not_after : "") })]));
      });
    });
    if (inv.dbx) stores.appendChild(el("li", { "data-sev": "info" }, [icon("info"), el("span", { text: "dbx · " + inv.dbx.hashes + " revoked programs, " + (inv.dbx.certs || []).length + " revoked certificates" }), el("small")]));
    if (stores.children.length) right.appendChild(el("section", { "class": "panel" }, [head("Key stores"), stores]));
    var out = [el("div", { "class": "expert-grid" }, [left, right])];
    if ((r.events || []).length) {                   // objective 1: every event in PCRs 0 to 7, as measured
      out.push(el("section", { "class": "panel events" }, [head("Event log", r.events.length + " events in PCRs 0 to 7, in the order the firmware measured them"),
        el("table", { "class": "readout" }, [
          el("thead", {}, [el("tr", {}, ["#", "PCR", "Type", "What it recorded", "Digest"].map(function (t) { return el("th", { text: t }); }))]),
          el("tbody", {}, r.events.map(function (e) {
            var banks = Object.keys(e.digests || {}).sort(), d = banks.length ? e.digests[banks[0]] : "";
            return el("tr", {}, [el("td", { text: String(e.index) }), el("td", { text: String(e.pcr) }), el("td", { "class": "type", text: e.type }),
              el("td", { text: e.description || "" }), el("td", { "class": "hex", text: short(d), title: banks[0] ? banks[0] + " " + d : "" })]);
          }))])]));
    }
    return out;
  }

  function historyView(r) {
    var h = r.history;
    if (!h) return [el("p", { "class": "empty", text: "No history in this report. The boot service records every start; analyse with --history to compare." })];
    var out = [];
    var sev = h.chain_ok ? "green" : "red";
    out.push(el("section", { "class": "section" }, [head("What changed since the last start", h.drift.length ? h.drift.length + " changes" : "nothing changed"),
      h.drift.length ? el("div", { "class": "cards" }, h.drift.map(function (d) {
        var s = d.explained ? "info" : "amber";
        return el("article", { "class": "gl-card", "data-sev": s }, [
          el("div", { "class": "gl-card-head" }, [tag(s, d.explained ? "PCR " + d.pcr : "PCR " + d.pcr + " · no rule yet", true)]),
          el("h3", { text: d.explanation }), el("p", { "class": "expert", text: d.change })]);
      })) : el("p", { "class": "empty", text: "Every measurement is the same as at the previous start." })]));
    out.push(el("section", { "class": "section" }, [head("Recorded starts", h.chain_ok ? "chain verifies" : "chain broken"),
      el("ul", { "class": "checklist" }, (h.records || []).slice().reverse().map(function (x) {
        return el("li", { "data-sev": x.severity, title: x.hash }, [icon(x.severity), el("span", { text: "#" + x.seq + " · " + when(x.captured_utc) }),
          el("small", { text: x.hash.slice(0, 16) + "…" })]);
      })), tag(sev, h.chain_ok ? "History intact" : "History altered", true)]));
    return out;
  }

  // Before any update: the preflight checklist (space, sealed disks, BitLocker, keys to have ready).
  function preflightSection(r) {
    var items = r.preflight || [];
    if (!items.length) return null;
    var word = { green: "Ready", amber: "Prepare", red: "Stop", info: "Note" };
    return el("section", { "class": "section" }, [head("Before you install an update", "what to check and have ready"),
      el("ul", { "class": "checklist preflight" }, items.map(function (i) {
        return el("li", { "data-sev": i.severity, title: i.detail }, [icon(i.severity),
          el("span", {}, [el("b", { text: i.title }), el("small", { text: i.detail })]), tag(i.severity, word[i.severity], true)]);
      }))]);
  }

  function whatifView(r) {
    var p = r.prediction, pre = preflightSection(r);
    if (!p) return [pre, el("p", { "class": "empty", text: "No prediction in this report. Make one before an update with: bcic predict BUNDLE --scenario add-2023" })];
    var h1 = r.findings.filter(function (f) { return /^H1\./.test(f.id); });
    var out = [pre, el("section", { "class": "section" }, [head("If you install " + p.update, p.model),
      el("div", { "class": "cards" }, bySeverity(h1).map(function (f) { return findingCard(f, false); }))])];
    out.push(el("section", { "class": "panel" }, [head("PCR 7, now and after"), el("table", { "class": "readout" }, [
      el("thead", {}, [el("tr", {}, ["Bank", "Now", "", "After the update", ""].map(function (t) { return el("th", { text: t }); }))]),
      el("tbody", {}, (p.pcr7 || []).map(function (x) {
        var same = x.current === x.predicted, sev = same ? "green" : "amber";
        return el("tr", { "data-sev": sev }, [el("td", { text: x.bank }), el("td", { "class": "hex", text: short(x.current), title: x.current }),
          el("td", { "class": "link" }, [el("i")]), el("td", { "class": "hex", text: short(x.predicted), title: x.predicted }),
          el("td", {}, [tag(sev, same ? "Same" : "Changes", true)])]);
      }))])]));
    var unchecked = p.unchecked || [];
    if ((p.boot || []).length || unchecked.length) {
      out.push(el("section", { "class": "section" }, [head("Boot programs after the update"),
        el("ul", { "class": "checklist" }, (p.boot || []).map(function (b) {
          var sev = b.boots ? "green" : "red";
          return el("li", { "data-sev": sev }, [icon(sev), el("span", { text: b.name + (b.note ? " · " + b.note : "") }),
            tag(sev, b.boots ? (b.approved_by_after ? "Approved by " + b.approved_by_after : "Always runs") : "Refused", true)]);
        }).concat(unchecked.map(function (u) {
          return el("li", { "data-sev": "info", title: u.reason }, [icon("info"), el("span", { text: u.name + " · " + u.reason }),
            tag("info", "Not checked", true)]);
        })))]));
    }
    return out;
  }

  // ---------- wiring ----------
  function show(r, mode) {
    var box = document.getElementById("report-inner");
    var report = document.getElementById("report");
    report.setAttribute("data-mode", mode);
    box.textContent = "";
    var views = { verdict: verdictView, plain: plainView, expert: expertView,
                  history: historyView, whatif: whatifView };
    views[mode](r).concat([actions()]).forEach(function (n) { if (n) box.appendChild(n); });
  }

  // r may be null (the page opened straight from disk, with no report): the keys still light,
  // and the page says how to get a report instead of rendering one.
  function start(r) {
    if (r) {
      document.getElementById("headline").textContent = r.verdict.title;
      document.getElementById("lead").textContent = r.verdict.plain;
      var k = r.knowledge || {};
      document.getElementById("credit").textContent = "Mudra · bcic " + r.tool.version + " · read-only · report made " + when(r.generated_utc)
        + (k.pack ? " · knowledge pack " + k.pack + (k.signature === "valid" ? ", signed" : ", NOT verified") : "");
    } else {
      document.getElementById("headline").textContent = "No report loaded";
      document.getElementById("lead").textContent = "Open a report made with bcic report, or the Mudra app.";
      document.getElementById("report").hidden = true;
    }
    var cap = r ? ((r.source || {}).captured_utc || r.generated_utc) : null;
    var eyebrow = document.getElementById("eyebrow");
    var names = { history: "History", plain: "Plain view", verdict: "This boot" + (cap ? " · " + when(cap) : ""), expert: "Expert view", whatif: "What-if" };

    // ---------- The key ring ----------
    // Five keys on a circle. The chosen key turns to the centre, under the light, and the ring always
    // takes the short way round: a key leaving one end fades out and comes back at the other.
    // Position comes from one number, the phase (which key sits at the centre); a spin animates the
    // phase with the Web Animations API, sampled so every key follows the ring exactly.
    var row = document.getElementById("row"), keys = [].slice.call(row.querySelectorAll(".gl-key")), bloom = row.querySelector(".gl-rowbloom");
    var slots = keys.map(function (k) { return k.parentNode; }), N = keys.length, MID = Math.floor(N / 2);
    var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var phase = MID, current = MID, spinning = null, anims = [], pitch = 0;
    var headline = document.getElementById("headline"), lead = document.getElementById("lead");
    var primary = document.getElementById("go-verdict"), secondary = document.getElementById("go-expert");
    var modeText = (r && r.modes) || {};

    function wrap(o) { return ((o + N / 2) % N + N) % N - N / 2; }            // into [-N/2, N/2)
    function ease(u) { return u < 0.5 ? 4 * u * u * u : 1 - Math.pow(-2 * u + 2, 3) / 2; }
    function measure() { pitch = slots[1].offsetLeft - slots[0].offsetLeft; }  // offsets ignore transforms
    function look(i, p) {                                                       // one key's place at phase p
      var o = wrap(i - p), a = Math.abs(o);
      return { o: o, translate: ((MID + o - i) * pitch).toFixed(2) + "px 0px",
               scale: String(1 - 0.05 * Math.min(a, 2)),
               opacity: String(Math.max(0, Math.min(1, (N / 2 - a) / 0.5))) };   // gone at the seam
    }
    function setInline(p) {
      slots.forEach(function (s, i) { var l = look(i, p); s.style.translate = l.translate; s.style.scale = l.scale; s.style.opacity = l.opacity; });
    }
    function nowPhase() {
      if (!spinning) return phase;
      var u = Math.min(1, Math.max(0, (anims[0] && anims[0].currentTime || 0) / spinning.dur));
      return spinning.from + (spinning.to - spinning.from) * ease(u);
    }
    function states(n) {
      keys.forEach(function (k, i) {
        var o = Math.round(wrap(i - n)), d = Math.abs(o);
        k.dataset.state = d === 0 ? "lit" : d === 1 ? "near" : "far";
        if (d === 0) delete k.dataset.light; else k.dataset.light = o < 0 ? "right" : "left";
        k.setAttribute("aria-pressed", d === 0 ? "true" : "false");
        k.tabIndex = d === 0 ? 0 : -1;
      });
    }
    function words(n, animate) {                       // the hero speaks for the mode at the centre
      var mode = MODES[n], t = modeText[mode] || (r ? { title: r.verdict.title, lead: r.verdict.plain, cta: "Show what to do" } : null);
      eyebrow.textContent = names[mode];
      if (t) {
        headline.textContent = t.title; lead.textContent = t.lead; primary.textContent = t.cta || "Show what to do";
        if (animate && !reduce) [eyebrow, headline, lead].forEach(function (el, j) {
          el.animate([{ opacity: 0, translate: "0 8px", filter: "blur(4px)" }, { opacity: 1, translate: "0 0", filter: "blur(0)" }],
                     { duration: 420, delay: j * 50, easing: "cubic-bezier(.2,.8,.2,1)", fill: "backwards" });
        });
      }
      secondary.hidden = mode === "expert";
    }
    function spin(n, animate) {                        // bring key n to the centre
      var from = nowPhase(), d = wrap(n - from), to = from + d;
      current = ((n % N) + N) % N;
      states(current);
      words(current, animate !== false);
      if (r) show(r, MODES[current]);
      anims.forEach(function (a) { a.cancel(); });
      anims = [];
      if (animate === false || reduce || Math.abs(d) < 1e-6) { phase = to; spinning = null; setInline(to); return; }
      setInline(from);
      var dur = 300 + 150 * Math.abs(d), S = 30;
      spinning = { from: from, to: to, dur: dur };
      anims = slots.map(function (s, i) {
        var frames = [], prev = null;
        for (var k = 0; k <= S; k++) {
          var u = k / S, l = look(i, from + d * ease(u));
          if (prev && Math.abs(l.o - prev.o) > N / 2) {   // crossing the seam: out at one end, in at the other
            var edge = prev.o > 0 ? N / 2 : -N / 2, x0 = (MID + edge - i) * pitch, x1 = (MID - edge - i) * pitch, s0 = String(1 - 0.05 * 2);
            frames.push({ offset: u - 0.5 / S, translate: x0 + "px 0px", scale: s0, opacity: "0" });
            frames.push({ offset: u - 0.5 / S + 1e-4, translate: x1 + "px 0px", scale: s0, opacity: "0" });
          }
          frames.push({ offset: u, translate: l.translate, scale: l.scale, opacity: l.opacity });
          prev = l;
        }
        return s.animate(frames, { duration: dur, fill: "forwards" });
      });
      var mine = anims;
      anims[0].onfinish = function () {
        if (anims !== mine) return;                    // a newer spin took over
        phase = to; spinning = null; setInline(to);
        anims.forEach(function (a) { a.cancel(); }); anims = [];
      };
    }
    function step(delta) { spin(current + delta); }

    measure();
    bloom.style.left = (slots[MID].offsetLeft + slots[MID].offsetWidth / 2) + "px";   // the light stays put
    keys.forEach(function (k, i) {
      k.addEventListener("click", function (e) { if (dragged) { e.preventDefault(); return; } spin(i); });
      if (!reduce) {
        k.addEventListener("pointermove", function (e) { var b = k.getBoundingClientRect(); var x = (e.clientX - b.left) / b.width - .5, y = (e.clientY - b.top) / b.height - .5; k.style.setProperty("--ry", (x * 16) + "deg"); k.style.setProperty("--rx", (-y * 16) + "deg"); });
        k.addEventListener("pointerleave", function () { k.style.setProperty("--ry", "0deg"); k.style.setProperty("--rx", "0deg"); });
      }
    });
    row.addEventListener("keydown", function (e) {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") { step(e.key === "ArrowRight" ? 1 : -1); keys[current].focus(); e.preventDefault(); }
    });
    // Sideways scrolling turns the ring (trackpad swipe, shift + wheel); vertical scrolling still scrolls the page.
    var acc = 0, lastTurn = 0;
    row.addEventListener("wheel", function (e) {
      var dx = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : (e.shiftKey ? e.deltaY : 0);
      if (!dx) return;
      e.preventDefault();
      acc += dx;
      if (Math.abs(acc) > 60 && Date.now() - lastTurn > 180) { step(acc > 0 ? 1 : -1); acc = 0; lastTurn = Date.now(); }
    }, { passive: false });
    // A swipe or drag across the row turns it too.
    var downX = null, dragged = false;
    row.addEventListener("pointerdown", function (e) { downX = e.clientX; dragged = false; });
    row.addEventListener("pointerup", function (e) {
      if (downX !== null && Math.abs(e.clientX - downX) > 40) { dragged = true; step(e.clientX < downX ? 1 : -1); setTimeout(function () { dragged = false; }, 0); }
      downX = null;
    });
    function go(n) { spin(n); document.getElementById("report").scrollIntoView({ behavior: reduce ? "auto" : "smooth" }); }
    primary.addEventListener("click", function () { go(current); });     // open this mode's report
    secondary.addEventListener("click", function () { go(MODES.indexOf("expert")); });
    var linked = MODES.indexOf((location.hash || "").slice(1));   // #plain, #expert ... open that view
    spin(linked >= 0 ? linked : MID, false);
    if (linked >= 0 && !document.getElementById("top").hidden) document.getElementById("report").scrollIntoView();
    window.addEventListener("hashchange", function () {
      var n = MODES.indexOf(location.hash.slice(1));
      if (n >= 0) go(n);
    });
    window.addEventListener("resize", function () {
      measure();
      bloom.style.left = (slots[MID].offsetLeft + slots[MID].offsetWidth / 2) + "px";
      if (!spinning) setInline(phase);
    });
    aimLaunch(keys[current]);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { aimLaunch(keys[current]); });
  }

  // Where the launch card lands: on the centre key, measured from layout (offsets ignore the rise
  // animation's transform). The card sits 14 px below the middle of the window, on the line of light.
  function aimLaunch(key) {
    var card = document.querySelector(".launch-card");
    if (!card || !key) return;
    var x = 0, y = 0, el = key;
    while (el) { x += el.offsetLeft; y += el.offsetTop; el = el.offsetParent; }
    var size = key.offsetWidth, cx = window.innerWidth / 2, cy = window.innerHeight / 2 + 14 + window.scrollY;
    card.style.setProperty("--land-x", (x + size / 2 - cx).toFixed(1) + "px");
    card.style.setProperty("--land-y", (y + size / 2 - cy).toFixed(1) + "px");
    card.style.setProperty("--land-s", (size / card.offsetWidth).toFixed(4));
  }

  // ---------- Launch: a click or key skips it; in the Mudra window, a tiny start-up chime ----------
  // The chime is made here: three soft sine tones (C6, then G6 with a quiet C7) and a short echo,
  // about a second long. No recording, nothing downloaded. A report file opened in a browser stays
  // silent; only the app window (window.BCIC_APP) plays it.
  function chimeGraph(ctx, dest, t) {
    var out = ctx.createGain(), lp = ctx.createBiquadFilter(), echo = ctx.createDelay(1), fb = ctx.createGain();
    out.gain.value = 0.07;
    lp.type = "lowpass"; lp.frequency.value = 6000;
    echo.delayTime.value = 0.12; fb.gain.value = 0.22;
    lp.connect(out); out.connect(dest); out.connect(echo); echo.connect(fb); fb.connect(echo); fb.connect(dest);
    [[1046.5, 0, 0.55], [1568, 0.085, 0.75], [2093, 0.085, 0.18]].forEach(function (n) {
      var o = ctx.createOscillator(), g = ctx.createGain(), s = t + n[1];
      o.type = "sine"; o.frequency.value = n[0];
      g.gain.setValueAtTime(0.0001, s);
      g.gain.exponentialRampToValueAtTime(n[2], s + 0.012);
      g.gain.exponentialRampToValueAtTime(0.0001, s + 0.9);
      o.connect(g); g.connect(lp); o.start(s); o.stop(s + 1);
    });
  }
  window.MudraChime = chimeGraph;          // lets a preview be rendered offline; plays nothing by itself
  function chime() {
    var AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    try {
      var ctx = new AC();
      if (ctx.resume) ctx.resume().catch(function () {});
      setTimeout(function () {             // still not allowed to play: stay silent rather than chime late
        if (ctx.state !== "running") { ctx.close(); return; }
        chimeGraph(ctx, ctx.destination, ctx.currentTime + 0.02);
        setTimeout(function () { ctx.close(); }, 2500);
      }, 60);
    } catch (e) { /* no sound is fine */ }
  }
  var launchEl = document.getElementById("launch");
  if (launchEl && !document.documentElement.classList.contains("no-launch")) {
    launchEl.addEventListener("animationend", function (e) { if (e.animationName === "launch-gone") launchEl.remove(); });
    var skip = function () {
      if (document.contains(launchEl)) { document.documentElement.classList.add("launched"); launchEl.remove(); }
      window.removeEventListener("pointerdown", skip); window.removeEventListener("keydown", skip);
    };
    window.addEventListener("pointerdown", skip);
    window.addEventListener("keydown", skip);
  }
  if (window.BCIC_APP) setTimeout(chime, 300);   // as the M lights up

  // ---------- Live background under the report ----------
  // In the spirit of the old Galaxy live wallpapers: soft, grainy orbs ride three slow waves across the
  // bottom of the window, with fine dust rising, over a blue glow (CSS). Every motion completes a whole
  // number of cycles in 20 s, so the scene keeps changing (the waves swell and settle, violet comes and
  // goes, a brightness pulse travels along each wave) and then loops without a seam. It fades in as the
  // report comes into view, does no work while invisible, and is a still picture under "reduce motion".
  // Time comes from a Web Animation, so anything that seeks the page's animations also seeks this.
  (function ambient() {
    var cv = document.getElementById("ambient");
    if (!cv || !cv.getContext || !cv.animate) return;
    var ctx = cv.getContext("2d"), LOOP = 20000, TAU = Math.PI * 2, W = 0, H = 0, dpr = 1, alpha = 0;
    var still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var clock = cv.animate([{ transform: "none" }, { transform: "none" }], { duration: LOOP, iterations: Infinity });
    var report = document.getElementById("report");

    // One grainy orb image per colour: a soft core and halo, with per-pixel noise in the alpha.
    function rnd(seed) { return function () { seed = (seed * 16807) % 2147483647; return (seed - 1) / 2147483646; }; }
    var rand = rnd(20261201);
    var sprites = [[207, 234, 255], [127, 198, 242], [54, 160, 218], [29, 140, 212], [155, 140, 255], [143, 240, 255]].map(function (c) {
      var s = document.createElement("canvas"), n = 96, g;
      s.width = s.height = n;
      g = s.getContext("2d");
      var grad = g.createRadialGradient(n / 2, n / 2, 0, n / 2, n / 2, n / 2);
      grad.addColorStop(0, "rgba(" + c + ",1)");
      grad.addColorStop(0.22, "rgba(" + c + ",0.75)");
      grad.addColorStop(0.55, "rgba(" + c + ",0.18)");
      grad.addColorStop(1, "rgba(" + c + ",0)");
      g.fillStyle = grad; g.fillRect(0, 0, n, n);
      var img = g.getImageData(0, 0, n, n), d = img.data;
      for (var i = 3; i < d.length; i += 4) d[i] = Math.min(255, d[i] * (0.62 + 0.76 * rand()));
      g.putImageData(img, 0, 0);
      return s;
    });
    // Three waves: height, swing, wavelength, speed of the wave and of its orbs (whole cycles per loop),
    // orb count and size, the two colours it moves between, and a phase.
    var waves = [
      { y: 0.80, amp: 0.07, len: 1.15, flow: 1, ride: 1, n: 26, r: 15, a: 1, b: 5, ph: 0.0 },
      { y: 0.87, amp: 0.05, len: 0.80, flow: -2, ride: -1, n: 20, r: 11, a: 2, b: 4, ph: 1.9 },
      { y: 0.70, amp: 0.09, len: 1.70, flow: 1, ride: 1, n: 14, r: 24, a: 3, b: 0, ph: 3.7 }
    ].map(function (w) {
      w.orbs = [];
      for (var i = 0; i < w.n; i++) w.orbs.push({ u: (i + rand() * 0.6) / w.n, k: 1 + Math.floor(rand() * 3), p: rand() * TAU, dy: (rand() - 0.5) * 0.035 });
      return w;
    });
    var dust = [];
    for (var i = 0; i < 46; i++) dust.push({ x: rand(), u: rand(), n: 1 + Math.floor(rand() * 2), m: 1 + Math.floor(rand() * 3), p: rand() * TAU, r: 0.6 + rand() * 1.4 });

    function size() {
      dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      W = cv.width = Math.round(innerWidth * dpr); H = cv.height = Math.round(innerHeight * dpr);
    }
    function draw(ms) {
      var th = (ms % LOOP) / LOOP * TAU;                       // 0..2π over the 20 s loop
      ctx.clearRect(0, 0, W, H);
      ctx.globalCompositeOperation = "lighter";
      waves.forEach(function (w, wi) {
        var swell = 0.55 + 0.45 * Math.sin(th + w.ph);         // the wave grows and settles
        var lift = 0.025 * Math.sin(2 * th + w.ph);            // and drifts up and down
        var mix = 0.5 + 0.5 * Math.sin(th + w.ph * 1.3);       // between its two colours
        w.orbs.forEach(function (o) {
          var u = ((o.u + w.ride * th / TAU) % 1 + 1) % 1;     // position along the wave, 0..1
          var x = (u * 1.2 - 0.1) * W;
          var y = (w.y + lift + o.dy + w.amp * swell * Math.sin(TAU * (u * 1.2 - 0.1) / w.len + w.flow * th + w.ph)) * H;
          var pulse = 0.55 + 0.45 * Math.sin(TAU * u * 1.5 - 3 * th + wi);        // a bright pulse travelling along
          var r = w.r * dpr * (0.55 + 0.45 * Math.sin(o.k * th + o.p)) * (0.8 + 0.4 * swell);
          var edge = Math.min(1, u / 0.08, (1 - u) / 0.08);    // fade in and out at the window's edges
          var a = (0.16 + 0.5 * pulse) * edge * (wi === 2 ? 0.6 : 1);
          ctx.globalAlpha = a * (1 - mix); ctx.drawImage(sprites[w.a], x - r * 2, y - r * 2, r * 4, r * 4);
          ctx.globalAlpha = a * mix; ctx.drawImage(sprites[w.b], x - r * 2, y - r * 2, r * 4, r * 4);
        });
      });
      ctx.globalCompositeOperation = "source-over";
      dust.forEach(function (d) {                              // fine dust rising through the glow
        var v = ((d.u + d.n * th / TAU) % 1 + 1) % 1;
        var y = H * (1.02 - v * 0.75), x = (d.x + 0.006 * Math.sin(d.m * th + d.p)) * W;
        ctx.globalAlpha = (0.25 + 0.35 * Math.sin(d.m * th + d.p)) * Math.min(1, v / 0.15, (1 - v) / 0.25);
        ctx.fillStyle = "#cfeaff";
        ctx.beginPath(); ctx.arc(x, y, d.r * dpr, 0, TAU); ctx.fill();
      });
      ctx.globalAlpha = 1;
    }
    function visibility() {                                    // fade in as the report comes up the window
      var top = report && !report.hidden ? report.getBoundingClientRect().top : innerHeight;
      alpha = Math.max(0, Math.min(1, (innerHeight * 0.95 - top) / (innerHeight * 0.6)));
      cv.style.opacity = alpha.toFixed(3);
    }
    function frame() {
      visibility();                                            // one layout read a frame: follows scrolling and views
      if (alpha > 0.01 && !document.hidden) draw(clock.currentTime || 0);
      requestAnimationFrame(frame);
    }
    size();
    window.addEventListener("resize", function () { size(); if (still) { visibility(); draw(6000); } });
    if (still) {                                               // reduce motion: one still picture
      clock.pause();
      window.addEventListener("scroll", visibility, { passive: true });
      window.addEventListener("load", function () { visibility(); draw(6000); });
      visibility(); draw(6000);
    } else requestAnimationFrame(frame);
  })();

  // ?report-only hides the hero: for printing and for screenshots of a view.
  if (/[?&]report-only\b/.test(location.search)) {
    document.getElementById("top").hidden = true;
    document.querySelector(".brand").hidden = true;
  }
  if (window.BCIC_REPORT) start(window.BCIC_REPORT);
  else if (location.protocol === "file:") start(null);   // browsers refuse to load files next to a file:// page
  else fetch("../schema/sample-report.json").then(function (x) { return x.json(); }).then(start).catch(function () { start(null); });
})();
