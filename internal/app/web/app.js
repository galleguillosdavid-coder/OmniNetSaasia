(function () {
  "use strict";

  var lastStatus = null;
  var lastAudit = null;
  var aiHistory = [];
  var pendingAiMutations = [];
  var matrixPulseColor = null;
  var matrixPulseUntil = 0;
  var domCache = Object.create(null);
  var textMemo = Object.create(null);
  var htmlMemo = Object.create(null);

  function byId(id) {
    var cached = domCache[id];
    if (cached) return cached;
    var el = document.getElementById(id);
    if (el) domCache[id] = el;
    return el;
  }

  function setText(id, val) {
    var next = String(val);
    if (textMemo[id] === next) return;
    textMemo[id] = next;
    var el = byId(id);
    if (el) el.textContent = next;
  }

  function setHTML(id, html) {
    var next = String(html);
    if (htmlMemo[id] === next) return;
    htmlMemo[id] = next;
    var el = byId(id);
    if (el) el.innerHTML = next;
  }

  function escapeHtml(s) {
    return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function formatInlineMarkdown(rawLine) {
    var parts = String(rawLine || "").split(/(`[^`\n]+`)/g);
    return parts.map(function (part) {
      if (part.length >= 2 && part.charAt(0) === "`" && part.charAt(part.length - 1) === "`") {
        return "<code>" + escapeHtml(part.slice(1, -1)) + "</code>";
      }
      var safe = escapeHtml(part);
      safe = safe.replace(/\*\*([^*\n]+?)\*\*/g, "<strong>$1</strong>");
      safe = safe.replace(/__([^_\n]+?)__/g, "<strong>$1</strong>");
      safe = safe.replace(/(^|[^*\w])\*([^*\n]+?)\*(?!\*)/g, "$1<em>$2</em>");
      return safe;
    }).join("");
  }

  function splitTableCells(line) {
    return String(line || "").trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(function (c) {
      return c.trim();
    });
  }

  function renderQuoteBlock(qLines) {
    var joined = qLines.join("\n").trim();
    var cls = "";
    if (/\[!CAUTION\]|🚨|🔴/.test(joined)) cls = "ai-quote-bad";
    else if (/\[!WARNING\]|⚠️|🟡/.test(joined)) cls = "ai-quote-warn";
    else if (/\[!(?:TIP|NOTE|IMPORTANT)\]|✅|🟢|💡|🛡️/.test(joined)) cls = "ai-quote-ok";
    var normalized = qLines.map(function (l) {
      var t = l.replace(/^\[!TIP\]\s*/i, "💡 **Consejo:** ")
        .replace(/^\[!NOTE\]\s*/i, "ℹ️ **Nota:** ")
        .replace(/^\[!IMPORTANT\]\s*/i, "📌 **Importante:** ")
        .replace(/^\[!WARNING\]\s*/i, "⚠️ **Atención:** ")
        .replace(/^\[!CAUTION\]\s*/i, "🚨 **Precaución:** ");
      return formatInlineMarkdown(t);
    }).join("<br>");
    return "<blockquote" + (cls ? ' class="' + cls + '"' : "") + ">" + normalized + "</blockquote>";
  }

  function isMarkdownBlockStart(lines, idx, sepRe) {
    var line = lines[idx] || "";
    if (/^\s*(?:```|#{1,4}\s|>|[-*•]\s|\d+[.)]\s)/.test(line)) return true;
    if (/^\s*([-*_])(?:\s*\1){2,}\s*$/.test(line)) return true;
    return line.indexOf("|") !== -1 && idx + 1 < lines.length && sepRe.test(lines[idx + 1]);
  }

  function renderMarkdownSafe(md) {
    var src = String(md || "").replace(/\r\n?/g, "\n").trim();
    if (!src) return "<p>Listo.</p>";
    var lines = src.split("\n"), out = [], i = 0;
    var sepRe = /^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$/;
    while (i < lines.length) {
      var line = lines[i];
      if (!line.trim()) { i++; continue; }
      if (/^\s*```/.test(line)) {
        var code = []; i++;
        while (i < lines.length && !/^\s*```/.test(lines[i])) { code.push(lines[i]); i++; }
        if (i < lines.length) i++;
        out.push('<pre class="ai-codeblock"><code>' + escapeHtml(code.join("\n")) + "</code></pre>");
        continue;
      }
      var hMatch = line.match(/^\s*(#{1,4})\s+(.+)$/);
      if (hMatch) {
        var tag = hMatch[1].length <= 2 ? "h3" : (hMatch[1].length === 3 ? "h4" : "h5");
        out.push("<" + tag + ">" + formatInlineMarkdown(hMatch[2].trim()) + "</" + tag + ">");
        i++; continue;
      }
      if (/^\s*([-*_])(?:\s*\1){2,}\s*$/.test(line)) {
        out.push("<hr>"); i++; continue;
      }
      if (line.indexOf("|") !== -1 && i + 1 < lines.length && sepRe.test(lines[i + 1])) {
        var hdrs = splitTableCells(line); i += 2;
        var rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].indexOf("|") !== -1) {
          rows.push(splitTableCells(lines[i])); i++;
        }
        var tbl = "<table><thead><tr>" + hdrs.map(function (c) { return "<th>" + formatInlineMarkdown(c) + "</th>"; }).join("") + "</tr></thead><tbody>";
        tbl += rows.map(function (r) {
          return "<tr>" + hdrs.map(function (_, idx) { return "<td>" + formatInlineMarkdown(r[idx] || "") + "</td>"; }).join("") + "</tr>";
        }).join("") + "</tbody></table>";
        out.push(tbl);
        continue;
      }
      if (/^\s*>/.test(line)) {
        var qLines = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) {
          qLines.push(lines[i].replace(/^\s*>\s?/, "")); i++;
        }
        out.push(renderQuoteBlock(qLines));
        continue;
      }
      if (/^\s*[-*•]\s+/.test(line)) {
        var ul = [];
        while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
          ul.push("<li>" + formatInlineMarkdown(lines[i].replace(/^\s*[-*•]\s+/, "")) + "</li>"); i++;
        }
        out.push("<ul>" + ul.join("") + "</ul>");
        continue;
      }
      if (/^\s*\d+[.)]\s+/.test(line)) {
        var ol = [];
        while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
          ol.push("<li>" + formatInlineMarkdown(lines[i].replace(/^\s*\d+[.)]\s+/, "")) + "</li>"); i++;
        }
        out.push("<ol>" + ol.join("") + "</ol>");
        continue;
      }
      var para = [];
      while (i < lines.length && lines[i].trim() && !isMarkdownBlockStart(lines, i, sepRe)) {
        para.push(formatInlineMarkdown(lines[i].trim())); i++;
      }
      out.push("<p>" + para.join("<br>") + "</p>");
    }
    return out.join("") || "<p>Listo.</p>";
  }

  function buildAIExecChips(executed, pending) {
    var chips = [];
    (executed || []).forEach(function (it) {
      if (!it || !it.cmd) return;
      var cls = it.ok ? "ai-chip" : "ai-chip bad";
      var icon = it.ok ? "✅" : "⚠️";
      if (it.result && it.result.protected) { cls = "ai-chip warn"; icon = "🛡️"; }
      chips.push('<span class="' + cls + '">' + icon + " " + escapeHtml(it.cmd) + "</span>");
    });
    if (Array.isArray(pending) && pending.length > 0) {
      chips.push('<span class="ai-chip warn">🔧 ' + pending.length + " cambio(s) por confirmar</span>");
    }
    return chips.length ? ('<div class="ai-exec-bar">' + chips.join("") + "</div>") : "";
  }

  function setAIReplyHTML(html) {
    var el = byId("aiReplyBox");
    if (el) el.innerHTML = html;
  }

  function pulseMatrix(kind) {
    var colors = { ok: "#22ff66", pqc: "#38e8ff", warn: "#ffbe3d", bad: "#ff4d6d" };
    matrixPulseColor = colors[kind] || "#22ff66";
    matrixPulseUntil = Date.now() + 900;
  }

  async function api(path, opts) {
    var r = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" } }, opts || {}));
    var data = await r.json().catch(function () { return {}; });
    if (!r.ok) {
      throw new Error(data.error || ("HTTP " + r.status));
    }
    return data;
  }

  function renderStatus(st) {
    if (!st) return;
    lastStatus = st;
    setText("nodeMeta", "Nodo " + (st.node_id || "-") + " · " + (st.ipv6_addr || "") + " · PQC " + (st.pqc_algorithm || "ML-KEM-768"));
    var d = st.dns || {}, sx = st.socks5 || {}, fd = st.feeds || {};
    var dnsEl = byId("kpiDnsGuard");
    var beaconCnt = Array.isArray(d.beacon_alerts) ? d.beacon_alerts.length : 0;
    var dnsTxt = d.running ? (":" + d.port + ((d.stale_hits || 0) > 0 ? (" · STALE:" + d.stale_hits) : (" · " + (d.cache_entries || 0) + "c")) + (beaconCnt > 0 ? (" · ⚠" + beaconCnt) : "")) : "OFF";
    setText("kpiDnsGuard", dnsTxt);
    if (dnsEl) dnsEl.title = "Hits: " + (d.cache_hits || 0) + " · Prefetch: " + (d.prefetch_hits || 0) + " · Tunnels: " + (d.tunnel_blocks || 0) + " · NXBursts: " + (d.nxdomain_bursts || 0) + " · Stale: " + (d.stale_hits || 0) + " · Errs: " + (d.upstream_errors || 0);
    var sxEl = byId("kpiSocks5");
    setText("kpiSocks5", sx.running ? (":" + sx.port + ((sx.dial_wins_v4 || sx.dial_wins_v6) ? (" · " + (sx.dial_wins_v6 || 0) + "v6/" + (sx.dial_wins_v4 || 0) + "v4") : " · HEv2")) : "OFF");
    if (sxEl) sxEl.title = "RFC 8305 Happy Eyeballs · OK: " + (sx.allowed_total || 0) + " · Blk: " + (sx.blocked_total || 0) + " · Timeouts: " + (sx.timed_out_total || 0);
    setText("kpiPAC", st.pac_enabled ? "ON" : "OFF");
    setText("kpiBlocks", (d.blocked_total || 0) + (sx.blocked_total || 0) + " (" + (fd.total_domains || 0) + " reglas)");
    var wd = st.watchdog || {};
    var wdEl = byId("kpiWatchdog");
    if (wdEl) {
      var snapCnt = wd.snapshots_count || 0;
      var trigCnt = wd.triggers_total || 0;
      var activeCnt = (wd.active_alerts_count !== undefined) ? wd.active_alerts_count : trigCnt;
      var cn = st.canary || {}, cnHits = (cn.hits_total || 0) + (d.canary_hits || 0);
      var cnTxt = cn.running ? (" · 🍯" + cnHits) : (cnHits > 0 ? (" · ⚠" + cnHits) : "");
      setText("kpiWatchdog", (wd.chain_verified ? "SEAL:" : "WARN:") + snapCnt + " · " + (activeCnt > 0 ? ("!" + activeCnt + " ACT") : ("OK (" + trigCnt + "h)")) + cnTxt);
      wdEl.style.color = (wd.chain_verified === false || activeCnt > 0 || cnHits > 0) ? "#ffbe3d" : "";
      wdEl.title = "Checkpoints: " + snapCnt + " · Activas: " + activeCnt + " · Canary Hits: " + cnHits + " (" + (cn.running ? "ON" : "OFF") + ") · Cadena Ed25519: " + (wd.chain_verified ? "OK" : wd.chain_reason) + " · CrashRecovery: " + !!wd.crash_recovery_detected;
    }
    var cy = st.cyber_score || {};
    var cyEl = byId("cyberScorePill");
    if (cyEl && cy.score !== undefined) {
      setText("cyberScorePill", "CYBER " + cy.score + "/100 " + (cy.grade || ""));
      cyEl.className = "pill" + (cy.score >= 85 ? "" : (cy.score >= 70 ? " warn" : " bad"));
      cyEl.title = "Cibersegurito Score Unificado: " + (cy.label || "");
    }
    if (st.last_probe) renderProbe(st.last_probe);
    if (lastAudit) renderLanAndEvents(lastAudit);
  }

  function renderProbe(data) {
    var rep = data.report || data, diag = data.diagnosis || {};
    var pill = byId("causalPill");
    if (pill) {
      pill.textContent = diag.primary_cause || "OK";
      pill.className = "pill" + (diag.health_score >= 85 ? "" : (diag.health_score >= 60 ? " warn" : " bad"));
    }
    setText("causalSummary", diag.summary || "");
    setText("kpiScore", (diag.health_score !== undefined ? diag.health_score : "--") + "/100");
    var bb = rep.bufferbloat || {};
    var bloatEl = byId("kpiBloat");
    var bloatTxt = (bb.grade || "--") + " (+" + (bb.delta_ms || 0) + "ms" + (bb.responsiveness_rpm ? (" · " + bb.responsiveness_rpm + " RPM)") : ")");
    setText("kpiBloat", bloatTxt);
    if (bloatEl) bloatEl.title = "IETF Responsiveness: " + (bb.responsiveness_rpm || 0) + " RPM · Descarga: " + (bb.download_mbps || 0) + " Mbps";
    setText("kpiPing", (bb.idle_avg_ms || 0) + " / " + (bb.loaded_avg_ms || 0) + " ms");
    var lf = rep.latency_forecast || {};
    var pingEl = byId("kpiPing");
    if (pingEl && lf.trend) pingEl.title = (lf.explanation || "") + " · EMA:" + (lf.ema_ms || 0) + "ms · σ:" + (lf.stddev_ms || 0) + "ms · Riesgo:" + (lf.risk_level || "LOW");
    setText("kpiDNS", rep.fastest_dns ? (rep.fastest_dns + " (" + rep.fastest_dns_ms + "ms)") : "--");
    var q3 = rep.http3_quic || {}, dq = rep.doq || {};
    var qVer = function (q) { return Array.isArray(q.version_names) && q.version_names.length ? ("(" + q.version_names.map(function (v) { return v.split(" ")[0]; }).join("+") + ")") : ""; };
    setText("kpiQUIC", (q3.reachable ? ("H3/DoH3 OK " + qVer(q3)).trim() : "H3/DoH3 NO") + " / " + (dq.reachable ? ("DoQ OK " + qVer(dq)).trim() : "DoQ NO"));
    var qEl = byId("kpiQUIC");
    if (qEl) qEl.title = "DoH3/HTTP3 Anycast (" + (q3.target || "-") + ", " + (q3.rtt_ms || 0) + "ms): " + ((q3.version_names || []).join(", ") || q3.error || "-") + " | DoQ RFC 9250 (" + (dq.target || "-") + "): " + ((dq.version_names || []).join(", ") || dq.error || "-");
    setText("kpiMTU", (rep.path_mtu || "--") + "B");
    var actList = (diag.actions || []).slice();
    if (lf.explanation) actList.push("Previsión EMA: " + lf.explanation);
    setText("causalActions", actList.join(" · "));

    var dbody = byId("dnsBenchBody");
    if (dbody && Array.isArray(rep.dns_benchmarks)) {
      dbody.innerHTML = rep.dns_benchmarks.map(function (b) {
        var curve = b.tls_curve ? (escapeHtml(b.tls_curve) + (b.pqc_negotiated ? " <span style='color:#38e8ff'>[PQC]</span>" : "")) : "UDP";
        var proto = escapeHtml(b.proto_detail || b.protocol);
        var lat = b.success ? (b.avg_ms + " ms" + (b.cold_ms ? (" <span class='sub'>(cold " + b.cold_ms + "ms)</span>") : "")) : "--";
        return "<tr><td>" + escapeHtml(b.provider) + "</td><td>" + proto + "</td><td>" +
          escapeHtml(b.doh_url || b.address) + "</td><td>" + curve + "</td><td>" + lat +
          "</td><td>" + (b.success ? "<span style='color:#22ff66'>OK</span>" : "<span style='color:#ff4d6d'>FAIL</span>") + "</td></tr>";
      }).join("") || "<tr><td colspan='6' class='sub'>Sin resultados DNS.</td></tr>";
    }
  }

  function renderSocketsTable() {
    var a = lastAudit;
    if (!a) return;
    var q = (byId("socketFilter") ? byId("socketFilter").value : "").trim().toLowerCase();
    var all = (a.active_sockets_sample || []).concat(a.wildcard_listeners_sample || []);
    var list = all.filter(function (sk) {
      if (!q) return true;
      var ep = sk.state === "LISTEN" ? (sk.local_ip + ":" + sk.local_port) : (sk.remote_ip + ":" + sk.remote_port);
      var hay = [sk.process, sk.pid, ep, sk.state].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    var rows = list.slice(0, 22).map(function (sk) {
      var ep = sk.state === "LISTEN" ? (sk.local_ip + ":" + sk.local_port) : (sk.remote_ip + ":" + sk.remote_port);
      var sig = sk.signed_status ? (sk.signed_status === "SIGNED" ? " <span style='color:#22ff66'>[SIG]</span>" : (sk.signed_status === "UNSIGNED" || sk.signed_status === "UNTRUSTED" ? " <span style='color:#ff4d6d'>[" + escapeHtml(sk.signed_status) + "]</span>" : "")) : "";
      var warn = (sk.is_temp_exe || sk.signed_status === "UNTRUSTED") ? " style='color:#ff4d6d'" : (sk.state === "LISTEN" ? " style='color:#ffbe3d'" : "");
      var tip = sk.exe_path ? " title='" + escapeHtml(sk.exe_path + (sk.signed_status ? (" · " + sk.signed_status) : "")) + "'" : "";
      return "<tr" + warn + "><td" + tip + ">" + escapeHtml(sk.process || "?") + sig + "</td><td>" + sk.pid + "</td><td>" +
        escapeHtml(ep) + "</td><td>" + escapeHtml(sk.state) + "</td></tr>";
    }).join("");
    var html = rows || "<tr><td colspan='4' class='sub'>Sin conexiones o listeners que coincidan.</td></tr>";
    setHTML("socketsBody", html);
  }

  function renderLanAndEvents(a) {
    var gwRow = [];
    if (a.arp && a.arp.gateway_ip) {
      var stGw = a.arp.gateway_pin_status || "UNOBSERVED";
      var colGw = stGw === "MISMATCH" ? " style='color:#ff4d6d'" : " style='color:#38e8ff'";
      gwRow.push("<tr" + colGw + "><td>GW " + escapeHtml(a.arp.gateway_ip) + "</td><td>" +
        escapeHtml((a.arp.gateway_mac || "-") + " · " + stGw) + "</td></tr>");
    }
    var lanRows = ((a.arp && a.arp.neighbors) || []).slice(0, 10).map(function (n) {
      return "<tr><td>ARP " + escapeHtml(n.ip) + "</td><td>" + escapeHtml(n.mac) + "</td></tr>";
    });
    var beaconRows = ((lastStatus && lastStatus.dns && lastStatus.dns.beacon_alerts) || []).slice(0, 6).map(function (al) {
      return "<tr style='color:#ff4d6d'><td>BEACON " + escapeHtml(al.domain) + "</td><td>" + escapeHtml(al.explanation || al.kind) + "</td></tr>";
    });
    var dnsBlks = ((lastStatus && lastStatus.dns && lastStatus.dns.recent_blocks) || []).slice(0, 6).map(function (b) {
      return "<tr style='color:#ffbe3d'><td>DNS " + escapeHtml(b.domain) + "</td><td>" + escapeHtml(b.explanation || b.reason) + "</td></tr>";
    });
    var sxBlks = ((lastStatus && lastStatus.socks5_recent_blocks) || []).slice(0, 6).map(function (b) {
      return "<tr style='color:#ff4d6d'><td>SOCKS5 " + escapeHtml(b.target + ":" + b.port) + "</td><td>" + escapeHtml(b.reason) + "</td></tr>";
    });
    var wdTrigs = ((lastStatus && lastStatus.watchdog && lastStatus.watchdog.recent_triggers) || []).slice(0, 6).map(function (tr) {
      return "<tr style='color:#ffbe3d'><td>TRIGGER " + escapeHtml(tr.code) + "</td><td>" + escapeHtml(tr.detail) + "</td></tr>";
    });
    var html = gwRow.concat(wdTrigs, lanRows, beaconRows, dnsBlks, sxBlks).join("") || "<tr><td colspan='2' class='sub'>Sin eventos recientes.</td></tr>";
    setHTML("lanEventsBody", html);
  }

  function renderAudit(a) {
    if (!a) return;
    lastAudit = a;
    setText("kpiThreat", (a.threat_level || "LOW") + " (" + (a.risk_score || 0) + ")");
    var sockEl = byId("kpiSockets");
    setText("kpiSockets", (a.established_connections || 0) + " · " + (a.wildcard_listeners_count || 0) + "L");
    if (sockEl) {
      var wcList = (a.wildcard_listeners_sample || []).slice(0, 6).map(function (w) { return (w.process || "?") + ":" + w.local_port; }).join(", ");
      sockEl.title = "ESTABLISHED: " + (a.established_connections || 0) + " · Wildcard LISTEN: " + (a.wildcard_listeners_count || 0) + (wcList ? (" (" + wcList + ")") : "");
    }
    var arpEl = byId("kpiARP");
    var gwSt = (a.arp && a.arp.gateway_pin_status) ? (" · " + a.arp.gateway_pin_status) : "";
    setText("kpiARP", (a.arp ? a.arp.neighbors_count : 0) + gwSt);
    if (arpEl && a.arp) {
      arpEl.style.color = a.arp.gateway_pin_status === "MISMATCH" ? "#ff4d6d" : "";
      arpEl.title = "Gateway: " + (a.arp.gateway_ip || "-") + " · Obs: " + (a.arp.gateway_mac || "-") + " · Pin: " + (a.arp.pinned_gateway_mac || "-");
    }
    setText("kpiFW", (a.firewall && a.firewall.all_enabled ? "ON" : "PARTIAL") + " / " + (a.active_firewall_blocks || 0));
    var wp = a.wifi && a.wifi.primary;
    var wd = a.wifi && a.wifi.driver_caps;
    var wifiEl = byId("kpiWiFi");
    setText("kpiWiFi", (a.wifi && a.wifi.connected && wp) ? (wp.wifi_generation + " · " + wp.band + " · " + wp.signal_pct + "%") : "Cable/N/A");
    if (wifiEl && wd) wifiEl.title = "NIC Max: " + (wd.max_wifi_gen || "-") + " · Bandas: " + ((wd.bands || []).join("/") || "-") + " · 802.11w PMF: " + (wd.pmf_80211w_enabled ? "ON" : "OFF") + " · Wi-Fi 7 MLO: " + (wd.supports_wifi7_mlo ? "READY" : "NO");
    var ts = a.tcp_stack || {};
    var tcpi = byId("kpiTCP");
    var l4sTag = ts.l4s_readiness ? (" · " + ts.l4s_readiness) : "";
    setText("kpiTCP", ts.available ? ((ts.congestion_provider || "cubic") + " · ECN:" + (ts.ecn || "-") + (ts.initial_rto_ms ? (" · RTO:" + ts.initial_rto_ms + "ms") : l4sTag)) : "--");
    if (tcpi && (ts.l4s_note || ts.offload_advisory || ts.pacing_profile)) tcpi.title = [ts.l4s_readiness, ts.pacing_profile ? ("Pacing:" + ts.pacing_profile) : "", ts.prr ? ("PRR:" + ts.prr) : "", ts.l4s_note, ts.udp_rsc ? ("UDP-RSC:" + ts.udp_rsc) : "", ts.offload_advisory].filter(Boolean).join(" | ");
    renderSocketsTable();
    renderLanAndEvents(a);
  }

  async function runBusy(btnId, targetOutId, fn) {
    var b = byId(btnId);
    var isProbe = btnId === "btnProbe";
    var origLabel = isProbe && b ? b.textContent : "";
    if (b) {
      b.disabled = true;
      b.setAttribute("aria-busy", "true");
      if (isProbe) b.textContent = "Midiendo…";
    }
    var errEl = isProbe ? byId("causalError") : null;
    if (errEl) { errEl.style.display = "none"; errEl.textContent = ""; }
    try {
      var res = await fn();
      if (targetOutId) setText(targetOutId, JSON.stringify(res, null, 2));
      return res;
    } catch (e) {
      pulseMatrix("bad");
      var msg = String(e.message || e);
      if (targetOutId) setText(targetOutId, "Error: " + msg);
      else if (errEl) {
        errEl.textContent = "No se pudo completar el diagnóstico: " + msg;
        errEl.style.display = "block";
      }
    } finally {
      if (b) {
        b.disabled = false;
        b.removeAttribute("aria-busy");
        if (origLabel) b.textContent = origLabel;
      }
    }
  }

  async function runAntiSSRFProbe() {
    var vectors = [
      { target: "169.254.169.254", port: 80 },
      { target: "2130706433", port: 80 },
      { target: "[64:ff9b::169.254.169.254]", port: 80 },
      { target: "self.ipv7", port: 80 }
    ];
    var results = await Promise.all(vectors.map(function (v) {
      return api("/api/socks5/evaluate", { method: "POST", body: JSON.stringify(v) }).then(function (r) {
        return { target: v.target, allowed: r.allowed, reason: r.reason };
      });
    }));
    pulseMatrix("pqc");
    return { ssrf_probe: results };
  }

  function wireActions() {
    var map = [
      ["btnProbe", null, async function () {
        var d = await api("/api/probe/run", { method: "POST" });
        renderProbe(d);
        var anchor = byId("causalPill");
        if (anchor && anchor.scrollIntoView) {
          var behavior = (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) ? "auto" : "smooth";
          anchor.scrollIntoView({ block: "center", behavior: behavior });
        }
        pulseMatrix(d.diagnosis && d.diagnosis.health_score >= 85 ? "ok" : "warn");
      }],
      ["btnAudit", null, async function () { renderAudit(await api("/api/shield/audit")); pulseMatrix("ok"); }],
      ["btnResetGwPin", "actionOutput", async function () {
        var r = await api("/api/shield/gateway-pin", { method: "POST", body: JSON.stringify({ execute: true }) });
        renderAudit(await api("/api/shield/audit"));
        pulseMatrix("pqc");
        return r;
      }],
      ["btnPersistence", "actionOutput", async function () {
        var r = await api("/api/shield/persistence");
        pulseMatrix(r.suspicious_count > 0 ? "warn" : "ok");
        return r;
      }],
      ["btnDefenseAudit", "actionOutput", async function () {
        var r = await api("/api/shield/defense");
        var warn = (r.av && r.av.issues && r.av.issues.length > 0) ||
          (r.hosts && r.hosts.suspicious_count > 0) ||
          (r.root_ca && r.root_ca.suspicious_count > 0) ||
          (r.self_integrity && r.self_integrity.tampered);
        pulseMatrix(warn ? "warn" : "ok");
        return r;
      }],
      ["btnLanIoT", "actionOutput", async function () {
        var r = await api("/api/shield/lan-iot");
        pulseMatrix(r.iot_count > 0 ? "warn" : "ok");
        return r;
      }],
      ["btnSnapshotCheck", "actionOutput", async function () {
        var r = await api("/api/snapshot", { method: "POST", body: JSON.stringify({ action: "check", reason: "ui_manual" }) });
        renderStatus(await api("/api/status"));
        pulseMatrix((r.events_fired && r.events_fired.length > 0) ? "warn" : "ok");
        return r;
      }],
      ["btnSnapshotCapture", "actionOutput", async function () {
        var r = await api("/api/snapshot", { method: "POST", body: JSON.stringify({ action: "capture", reason: "ui_checkpoint" }) });
        renderStatus(await api("/api/status"));
        pulseMatrix(r.chain_verified ? "pqc" : "bad");
        return r;
      }],
      ["btnCanaryToggle", "actionOutput", async function () {
        var cur = await api("/api/shield/canary");
        var act = cur.running ? "stop" : "start";
        var r = await api("/api/shield/canary", { method: "POST", body: JSON.stringify({ action: act, execute: true }) });
        renderStatus(await api("/api/status"));
        pulseMatrix(r.running ? "pqc" : "warn");
        return r;
      }],
      ["btnMicroseg", "actionOutput", async function () {
        var r = await api("/api/shield/microseg");
        var conv = (r && r.convergence) || {};
        pulseMatrix(conv.should_isolate ? "warn" : "ok");
        return r;
      }],
      ["btnAttackGraph", "actionOutput", async function () {
        var r = await api("/api/shield/attack-graph");
        var ag = (r && r.attack_graph) || {};
        pulseMatrix(ag.verdict === "CRITICAL" ? "bad" : (ag.verdict === "ELEVATED" ? "warn" : "pqc"));
        return r;
      }],
      ["btnKernelOOB", "actionOutput", async function () {
        var r = await api("/api/shield/kernel-oob");
        var ks = (r && r.keystore) || {};
        pulseMatrix(ks.dpapi_hardware_bound || ks.tpm_device_present ? "pqc" : "ok");
        return r;
      }],
      ["btnSelfBaseline", "actionOutput", async function () {
        var r = await api("/api/shield/self-baseline", { method: "POST", body: JSON.stringify({ execute: true }) });
        renderStatus(await api("/api/status"));
        pulseMatrix(r.resealed ? "pqc" : "warn");
        return r;
      }],
      ["btnFeeds", "actionOutput", async function () { var r = await api("/api/dns/refresh", { method: "POST" }); pulseMatrix(r.success ? "ok" : "warn"); return r; }],
      ["btnOptSim", "actionOutput", function () { return api("/api/shield/optimize", { method: "POST", body: JSON.stringify({ action: "apply", execute: false }) }); }],
      ["btnOptApply", "actionOutput", async function () { var r = await api("/api/shield/optimize", { method: "POST", body: JSON.stringify({ action: "apply", execute: true }) }); pulseMatrix(r.success ? "ok" : "bad"); return r; }],
      ["btnOptRollback", "actionOutput", function () { return api("/api/shield/optimize", { method: "POST", body: JSON.stringify({ action: "rollback", execute: true }) }); }],
      ["btnPacToggle", "actionOutput", async function () {
        var st = await api("/api/status");
        var res = await api("/api/shield/pac", { method: "POST", body: JSON.stringify({ enabled: !st.pac_enabled, execute: true }) });
        renderStatus(await api("/api/status"));
        pulseMatrix("pqc");
        return res;
      }],
      ["btnDnsHealth", "actionOutput", async function () {
        var r = await api("/api/dns/health");
        renderDnsHealth(r);
        pulseMatrix("pqc");
        return r;
      }],
      ["btnSsrfTest", "actionOutput", runAntiSSRFProbe],
      ["btnClearDnsCache", "actionOutput", async function () { var r = await api("/api/dns/cache/clear", { method: "POST", body: "{}" }); pulseMatrix("ok"); return r; }],
      ["btnCheckDomain", "actionOutput", async function () {
        var r = await api("/api/dns/check", { method: "POST", body: JSON.stringify({ target: byId("domainInput").value }) });
        pulseMatrix(r.blocked ? "bad" : "ok");
        return r;
      }],
      ["btnAllowDomain", "actionOutput", function () { return api("/api/dns/rules", { method: "POST", body: JSON.stringify({ action: "allow", domain: byId("domainInput").value }) }); }],
      ["btnBlockDomain", "actionOutput", function () { return api("/api/dns/rules", { method: "POST", body: JSON.stringify({ action: "block", domain: byId("domainInput").value }) }); }],
      ["btnPQC", "meshOutput", async function () { var r = await api("/api/mesh/info?pqc=1"); pulseMatrix("pqc"); return r; }],
      ["btnMesh", "meshOutput", function () { return api("/api/mesh/info"); }],
      ["btnMobileProfile", "meshOutput", async function () { var r = await api("/api/mobile/profile"); pulseMatrix("pqc"); return r; }],
      ["btnJa4Inspect", "actionOutput", async function () { var r = await api("/api/proxy/ja4"); pulseMatrix("pqc"); return r; }],
      ["btnRouterWizard", "actionOutput", async function () {
        var sel = byId("routerNeedSelect");
        var need = sel ? sel.value : "gaming";
        var r = await api("/api/router/wizard?need=" + encodeURIComponent(need));
        pulseMatrix("ok");
        return r;
      }]
    ];
    map.forEach(function (item) {
      var el = byId(item[0]);
      if (el) el.addEventListener("click", function () { runBusy(item[0], item[1], item[2]); });
    });
    var domIn = byId("domainInput");
    if (domIn) domIn.addEventListener("keydown", function (ev) { if (ev.key === "Enter" && byId("btnCheckDomain")) byId("btnCheckDomain").click(); });
    var sockF = byId("socketFilter");
    if (sockF) sockF.addEventListener("input", renderSocketsTable);
    wireAIActions();
  }

  function renderAIConfig(cfg) {
    if (!cfg) return;
    var badge = byId("aiKeyBadge");
    if (badge) {
      var modeTxt = cfg.deepseek_ready ? ("DeepSeek: ACTIVO (" + (cfg.masked_key || cfg.source) + ")") : (cfg.ollama_enabled ? ("Ollama: " + (cfg.ollama_model || "local")) : "API KEY: NO CONFIG");
      badge.textContent = modeTxt;
      badge.className = "pill" + (cfg.configured ? "" : " warn");
    }
    var mEl = byId("aiModelInput");
    if (mEl && cfg.model) mEl.value = cfg.model;
    var oChk = byId("aiOllamaCheck"), oEp = byId("aiOllamaEndpoint"), oMod = byId("aiOllamaModel");
    if (oChk) oChk.checked = !!cfg.ollama_enabled;
    if (oEp && cfg.ollama_endpoint) oEp.value = cfg.ollama_endpoint;
    if (oMod && cfg.ollama_model) oMod.value = cfg.ollama_model;
    var cmds = cfg.commands || [];
    setText("aiCmdCount", cmds.length);
    if (cfg.configured) setAIConfigOpen(false);
    var info = byId("aiSkillInfo");
    if (info) info.textContent = "Skill NetPulse activo (" + cmds.length + " comandos seguros): " + cmds.slice(0, 8).map(function (c) { return c.cmd; }).join(", ") + "...";
  }

  function setAIConfigOpen(open) {
    var box = byId("aiConfigBox"), tog = byId("btnAiToggleCfg");
    if (!box) return;
    box.style.display = open ? "block" : "none";
    if (tog) tog.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function syncUIFromAIResults(items) {
    (items || []).forEach(function (it) {
      if (!it || !it.ok || !it.result) return;
      if (it.cmd === "probe.run") renderProbe(it.result);
      if (it.cmd === "shield.audit") renderAudit(it.result);
      if (it.cmd === "dns.health") renderDnsHealth(it.result);
      if ((it.cmd === "shield.persistence" || it.cmd === "shield.defense" || it.cmd === "shield.av.optimize" ||
        it.cmd === "shield.darknode" || it.cmd === "av.audit" || it.cmd === "av.optimize" ||
        it.cmd === "router.wizard" || it.cmd === "router.verify" || it.cmd === "proxy.ja4" ||
        it.cmd === "shield.canary.status" || it.cmd === "shield.canary.control" ||
        it.cmd === "shield.microseg.status" || it.cmd === "shield.microseg.contain" ||
        it.cmd === "shield.attack_graph" || it.cmd === "shield.kernel_oob" ||
        it.cmd === "snapshot.status" || it.cmd === "snapshot.capture" || it.cmd === "snapshot.rollback") && byId("actionOutput")) {
        setText("actionOutput", JSON.stringify(it.result, null, 2));
      }
    });
    api("/api/shield/audit").then(renderAudit).catch(function () {});
  }

  function renderAIResponse(res) {
    if (!res || res.ok === false) {
      var errTxt = (res && res.error ? res.error : "consulta fallida");
      if (errTxt === "deepseek_api_key_not_configured") {
        pulseMatrix("warn");
        setAIConfigOpen(true);
        var keyIn = byId("aiApiKeyInput");
        if (keyIn && keyIn.focus) keyIn.focus();
        setAIReplyHTML(renderMarkdownSafe(
          "## ⚠️ Falta configurar la API Key\n\n" +
          "> 🟡 **Asistente IA sin clave:** escribe tu API Key de DeepSeek en el panel de configuración que se abrió arriba y pulsa **Guardar Config Cifrada**; o activa **Fallback local Ollama**.\n\n" +
          "También puedes usar **Diagnóstico Real 3s** arriba para revisar tu red sin IA.\n\n" +
          "- Detalle técnico: `deepseek_api_key_not_configured`"
        ));
        return;
      }
      pulseMatrix("bad");
      setAIReplyHTML(renderMarkdownSafe("## ⚠️ No se pudo completar la consulta\n\n> 🔴 **Error IA:** `" + errTxt + "`"));
      return;
    }
    setAIReplyHTML(buildAIExecChips(res.executed, res.pending_mutations) + renderMarkdownSafe(res.explanation || "Listo."));
    if (res.status) renderStatus(res.status);
    syncUIFromAIResults(res.executed);
    setText("aiTraceOutput", JSON.stringify({
      executed: res.executed || [],
      pending_mutations: res.pending_mutations || [],
      rejected: res.rejected || [],
      agent_guard: res.agent_guard || null
    }, null, 2));
    pendingAiMutations = Array.isArray(res.pending_mutations) ? res.pending_mutations : [];
    pendingConfirmNonce = (res && typeof res.confirm_nonce === "string") ? res.confirm_nonce : "";
    var mBox = byId("aiMutationsBox"), mList = byId("aiMutationsList");
    if (mBox && mList) {
      mBox.style.display = pendingAiMutations.length > 0 ? "block" : "none";
      mList.innerHTML = pendingAiMutations.map(function (m) {
        return "<li><code>" + escapeHtml(m.cmd) + "</code> " + escapeHtml(JSON.stringify(m.args || {})) + " — " + escapeHtml(m.reason || "") + "</li>";
      }).join("");
    }
    pulseMatrix("pqc");
  }

  async function sendAIPrompt(customPrompt) {
    var pEl = byId("aiPromptInput");
    var txt = (customPrompt !== undefined ? customPrompt : (pEl ? pEl.value : "")).trim();
    if (!txt) {
      pulseMatrix("warn");
      setAIReplyHTML(renderMarkdownSafe("### ✍️ Escribe una consulta\n\nEscribe tu pregunta arriba o pulsa un acceso rápido como **¿Por qué va lenta mi red?**."));
      if (pEl && pEl.focus) pEl.focus();
      return;
    }
    if (pEl && customPrompt !== undefined) pEl.value = txt;
    var chk = byId("aiAutoReadCheck");
    var autoRead = chk ? !!chk.checked : true;
    setAIReplyHTML('<div class="ai-loading">⏳ Consultando DeepSeek con el estado vivo de NetPulse...</div>');
    try {
      var res = await api("/api/ai/chat", { method: "POST", body: JSON.stringify({ prompt: txt, history: aiHistory.slice(-6), auto_read: autoRead }) });
      if (res && res.ok) {
        aiHistory.push({ role: "user", content: txt }, { role: "assistant", content: res.explanation || "" });
        if (aiHistory.length > 8) aiHistory = aiHistory.slice(-8);
      }
      renderAIResponse(res);
    } catch (e) {
      renderAIResponse({ ok: false, error: String((e && e.message) || e) });
    }
  }

  function wireAIActions() {
    var tog = byId("btnAiToggleCfg"), box = byId("aiConfigBox");
    if (tog && box) tog.addEventListener("click", function () {
      var open = !box.style.display || box.style.display === "none";
      setAIConfigOpen(open);
    });
    var saveBtn = byId("btnAiSaveCfg");
    if (saveBtn) saveBtn.addEventListener("click", function () {
      runBusy("btnAiSaveCfg", "aiTraceOutput", async function () {
        var r = await api("/api/ai/config", { method: "POST", body: JSON.stringify({
          api_key: (byId("aiApiKeyInput") || {}).value || "",
          model: (byId("aiModelInput") || {}).value || "",
          ollama_enabled: !!(byId("aiOllamaCheck") || {}).checked,
          ollama_endpoint: (byId("aiOllamaEndpoint") || {}).value || "",
          ollama_model: (byId("aiOllamaModel") || {}).value || ""
        }) });
        if (byId("aiApiKeyInput")) byId("aiApiKeyInput").value = "";
        renderAIConfig(r);
        pulseMatrix("ok");
        return r;
      });
    });
    var clrBtn = byId("btnAiClearCfg");
    if (clrBtn) clrBtn.addEventListener("click", function () {
      runBusy("btnAiClearCfg", "aiTraceOutput", async function () {
        var r = await api("/api/ai/config", { method: "POST", body: JSON.stringify({ clear_key: true }) });
        renderAIConfig(r);
        return r;
      });
    });
    var sendBtn = byId("btnAiSend");
    if (sendBtn) sendBtn.addEventListener("click", function () { runBusy("btnAiSend", null, function () { return sendAIPrompt(); }); });
    var quickMap = [
      ["btnAiQuickDiag", "¿Por qué va lenta mi red ahora? Haz un diagnóstico completo y explícame en palabras simples."],
      ["btnAiQuickSec", "Audita mi seguridad actual (sockets, ARP gateway, Wi-Fi y DNS cifrado) y dime si hay algún riesgo."],
      ["btnAiQuickOpt", "Revisa mi pila TCP y DNS del sistema y propón qué optimizaciones seguras Zero NetLoss convienen."]
    ];
    quickMap.forEach(function (q) {
      var qb = byId(q[0]);
      if (qb) qb.addEventListener("click", function () { runBusy(q[0], null, function () { return sendAIPrompt(q[1]); }); });
    });
    var pIn = byId("aiPromptInput");
    if (pIn) pIn.addEventListener("keydown", function (ev) { if (ev.ctrlKey && ev.key === "Enter" && sendBtn) sendBtn.click(); });
    var confBtn = byId("btnAiConfirmMutations");
    if (confBtn) confBtn.addEventListener("click", function () {
      runBusy("btnAiConfirmMutations", "aiTraceOutput", async function () {
        var r = await api("/api/ai/execute", { method: "POST", body: JSON.stringify({ actions: pendingAiMutations, execute_mutations: true }) });
        if (r.status) renderStatus(r.status);
        syncUIFromAIResults(r.results);
        pendingAiMutations = [];
        if (byId("aiMutationsBox")) byId("aiMutationsBox").style.display = "none";
        var mutSummary = (r.results || []).map(function (it) {
          var icon = it.ok ? "✅" : "⚠️";
          var note = it.ok ? "Aplicado con verificación Zero NetLoss" : (it.error || "Bloqueado");
          if (it.result && it.result.protected) { icon = "🛡️"; note = "Protegido por Zero NetLoss"; }
          return "- " + icon + " `" + (it.cmd || "cmd") + "` — **" + note + "**";
        }).join("\n");
        setAIReplyHTML(buildAIExecChips(r.results, []) + renderMarkdownSafe("### ✅ Acciones confirmadas (Zero NetLoss)\n\n" + (mutSummary || "- Sin acciones ejecutadas.")));
        pulseMatrix(r.success ? "ok" : "warn");
        return r;
      });
    });
  }

  function initMatrixCanvas() {
    var canvas = byId("matrixCanvas"), btn = byId("btnMatrix");
    if (!canvas || typeof canvas.getContext !== "function") return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var enabled = localStorage.getItem("netpulse_matrix") !== "off" && !reduced;
    var cols = 0, drops = [], lastFrame = 0;

    function resize() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
      cols = Math.max(12, Math.floor(canvas.width / 18));
      drops = Array.from({ length: cols }, function () { return Math.floor(Math.random() * 24); });
    }
    function syncBtn() {
      canvas.style.opacity = enabled ? ".22" : "0";
      if (btn) btn.textContent = "Matrix: " + (enabled ? "ON" : "OFF");
    }
    function tick(ts) {
      if (enabled && !document.hidden && ts - lastFrame >= 55) {
        lastFrame = ts;
        ctx.fillStyle = "rgba(6,12,8,0.12)";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = Date.now() < matrixPulseUntil ? matrixPulseColor : "#22ff66";
        ctx.font = "13px monospace";
        for (var i = 0; i < drops.length; i++) {
          var ch = String.fromCharCode(0x30 + ((i + drops[i]) % 42));
          ctx.fillText(ch, i * 18, drops[i] * 18);
          if (drops[i] * 18 > canvas.height && Math.random() > 0.96) drops[i] = 0;
          drops[i]++;
        }
      }
      window.requestAnimationFrame(tick);
    }
    if (btn) {
      btn.addEventListener("click", function () {
        enabled = !enabled;
        localStorage.setItem("netpulse_matrix", enabled ? "on" : "off");
        syncBtn();
      });
    }
    window.addEventListener("resize", resize);
    resize();
    syncBtn();
    window.requestAnimationFrame(tick);
  }

  function renderDnsHealth(r) {
    if (!r || !r.upstreams) return;
    var ech = r.upstreams.ech_probe || {};
    var ddr = r.upstreams.ddr_probe || {};
    var txt = ech.ech_accepted ? ("ON (" + (ech.tls_curve || "PQC") + ")") : (ech.https_rr_ech ? "HTTPS-RR (No ECH)" : (ech.offline ? "LISTO" : "OFF"));
    if (ddr.verified_ip_san) txt += " · DDR ✓";
    else if (ddr.spoof_rejected) txt += " · DDR ⚠";
    setText("kpiECH", txt);
    var echEl = byId("kpiECH");
    if (echEl) {
      var osDnr = (r.os_readiness && r.os_readiness.dnr_status) ? (" | OS DNR: " + r.os_readiness.dnr_status) : "";
      var echMeta = ech.ech_public_name ? (" [SNI portada: " + ech.ech_public_name + (ech.ech_kem ? (", " + ech.ech_kem) : "") + "]") : "";
      var ddrDesc = ddr.rfc ? (" | DDR RFC 9462 (" + (ddr.resolver_ip || "-") + "): " + (ddr.verified_ip_san ? ("IP-SAN ✓ -> " + ddr.designated_target) : (ddr.error || (ddr.offline ? "listo" : "no verificada")))) : "";
      echEl.title = "ECH RFC 9849: " + (ech.ech_accepted ? "ACTIVO" : (ech.error || "no")) + echMeta + ddrDesc + osDnr;
    }
  }

  function startStream() {
    if (!window.EventSource) return;
    var es = new EventSource("/api/events");
    es.onmessage = function (ev) {
      setText("sseBadge", "LIVE");
      try { renderStatus(JSON.parse(ev.data)); } catch (_) {}
    };
    es.onerror = function () { setText("sseBadge", "POLL"); };
  }

  if (typeof globalThis !== "undefined") {
    globalThis.__netpulseAI = {
      renderMarkdownSafe: renderMarkdownSafe,
      buildAIExecChips: buildAIExecChips,
      renderAIResponse: renderAIResponse,
      sendAIPrompt: sendAIPrompt
    };
  }
  initMatrixCanvas();
  wireActions();
  api("/api/status").then(renderStatus).catch(function () {});
  api("/api/shield/audit").then(renderAudit).catch(function () {});
  api("/api/dns/health").then(renderDnsHealth).catch(function () {});
  api("/api/ai/config").then(renderAIConfig).catch(function () {});
  startStream();
})();
