// Holds the most recent scan result so the export function can access it.
let lastScanData = null;
let lastScanDomain = null;

// Keep the header clock updated while the dashboard is open.
function updateClock() {
    // Create a Date object for the current local time.
    const now = new Date();
    // Display only HH:MM:SS in the header.
    document.getElementById("clock").textContent = now
        .toTimeString()
        .slice(0, 8);
}
setInterval(updateClock, 1000);
updateClock();

// Scan steps used by the progress UI while the backend request is running.
const STEPS = ["whois", "dns", "subdomains", "ip", "ssl", "risk"];

// Update the visible progress bar and status text.
function setProgress(pct, text) {
    // Change the progress bar width.
    document.getElementById("progressFill").style.width = pct + "%";
    // Show the numeric percentage.
    document.getElementById("progressPct").textContent = pct + "%";
    // Show the current scan step message.
    document.getElementById("progressText").textContent = text;
}

// Simulate step-by-step progress so the scan feels responsive to the user.
async function animateProgress() {
    // Each item contains a progress percentage and user-facing message.
    const msgs = [
        [5, "Checking DNS records..."],
        [18, "Reading WHOIS data..."],
        [32, "Finding subdomains..."],
        [48, "Resolving IP details..."],
        [62, "Checking SSL certificate..."],
        [78, "Checking open services..."],
        [90, "Calculating risk score..."],
    ];

    for (let i = 0; i < STEPS.length; i++) {
        // Mark the current step as active.
        document.getElementById("step-" + STEPS[i]).classList.add("active");
        if (i > 0)
            // Remove active state from the previous step.
            document
                .getElementById("step-" + STEPS[i - 1])
                .classList.remove("active");
        if (i > 0)
            // Mark the previous step as completed.
            document
                .getElementById("step-" + STEPS[i - 1])
                .classList.add("done");
        // Update progress text and percentage for this step.
        if (msgs[i]) setProgress(msgs[i][0], msgs[i][1]);
        await delay(400);
    }
}

// Small helper for progress animation timing.
function delay(ms) {
    return new Promise((r) => setTimeout(r, ms));
}

// Clear all active/done states before a new scan begins.
function resetSteps() {
    STEPS.forEach((s) => {
        const el = document.getElementById("step-" + s);
        el.classList.remove("active", "done");
    });
}

// Main scan handler called by the Scan button and Enter key.
async function startScan() {
    // Read the user-entered domain from the input box.
    const domain = document.getElementById("domainInput").value.trim();
    if (!domain) {
        showError("Please enter a domain name to scan.");
        return;
    }

    // Remove protocol and URL path before sending the domain to the backend.
    const cleanDomain = domain
        .replace(/^https?:\/\//, "")
        .replace(/\/.*$/, "");

    // Reset the interface into a loading state before calling the backend.
    document.getElementById("errorMsg").classList.remove("active");
    document.getElementById("emptyState").style.display = "none";
    document.getElementById("results").classList.remove("visible");
    document.getElementById("scanBtn").disabled = true;
    document.getElementById("loadingOverlay").classList.add("active");
    document.getElementById("progressWrap").classList.add("active");
    resetSteps();
    setProgress(0, "Starting scan...");

    // Run the progress animation while the real backend scan is in flight.
    const progressPromise = animateProgress();

    try {
        // Wait for Flask to finish the real OSINT scan.
        const data = await fetchScanData(cleanDomain);
        // Make sure the visual progress animation finishes cleanly.
        await progressPromise;
        setProgress(100, "Scan complete");
        STEPS.forEach((s) => {
            // Mark all scan steps as completed after the backend returns.
            document.getElementById("step-" + s).classList.remove("active");
            document.getElementById("step-" + s).classList.add("done");
        });
        await delay(400);

        // Draw all scan results into the page.
        lastScanData = data;
        lastScanDomain = cleanDomain;
        renderResults(cleanDomain, data);
    } catch (err) {
        // Show backend/network errors to the user.
        showError("Scan failed: " + err.message);
    } finally {
        // Always hide loading and re-enable the button.
        document.getElementById("loadingOverlay").classList.remove("active");
        document.getElementById("scanBtn").disabled = false;
    }
}

document
    .getElementById("domainInput")
    .addEventListener("keydown", (e) => {
        if (e.key === "Enter") startScan();
    });

// Show validation or backend errors and return the UI to the empty state.
function showError(msg) {
    // Put the error text into the hidden error box.
    const el = document.getElementById("errorMsg");
    el.textContent = "⚠ " + msg;
    el.classList.add("active");
    document.getElementById("loadingOverlay").classList.remove("active");
    document.getElementById("progressWrap").classList.remove("active");
    document.getElementById("emptyState").style.display = "block";
    document.getElementById("scanBtn").disabled = false;
}

// Call the Flask /scan endpoint and convert the JSON response into data.
async function fetchScanData(domain) {
    // Encode the domain safely for use in a query string.
    const response = await fetch(
        `/scan?domain=${encodeURIComponent(domain)}`,
    );
    if (!response.ok) {
        // Include backend error text to make debugging easier.
        const text = await response.text();
        throw new Error(`Scan request failed (${response.status}): ${text}`);
    }
    return response.json();
}

// Render all backend scan data into the dashboard panels.
function renderResults(domain, d) {
    // Compute the displayed risk percentage from all risk factor scores.
    const rf = d.risk_factors;
    // Add all individual factor scores.
    const total = Object.values(rf).reduce(
        (sum, f) => sum + (f.score || 0),
        0,
    );
    // Add all maximum scores, then normalize the result to a /100 display score.
    const maxTotal = Object.values(rf).reduce(
        (sum, f) => sum + (f.max || 0),
        0,
    );
    // Convert the score into a percentage for the gauge.
    const riskPct = maxTotal ? Math.round((total / maxTotal) * 100) : 0;

    // Translate the percentage into a label and severity color.
    let riskLevel, riskColor;
    if (riskPct >= 70) {
        // 70+ is shown as high risk.
        riskLevel = "High risk";
        riskColor = "var(--danger)";
    } else if (riskPct >= 40) {
        // 40-69 is shown as moderate risk.
        riskLevel = "Moderate risk";
        riskColor = "var(--warn)";
    } else {
        // Below 40 is shown as low risk.
        riskLevel = "Low risk";
        riskColor = "var(--accent2)";
    }

    // Update the large risk gauge, score, label, and scanned domain.
    document
        .querySelector(":root")
        .style.setProperty("--risk-color", riskColor);
    const arc = document.getElementById("riskArc");
    // Set SVG stroke through style so CSS variables work reliably.
    arc.style.stroke = riskColor;
    setTimeout(() => {
        // Reduce dash offset to reveal the circular gauge arc.
        arc.style.strokeDashoffset = 264 - (264 * riskPct) / 100;
    }, 100);

    document.getElementById("riskNum").textContent = riskPct;
    document.getElementById("riskNum").style.color = riskColor;
    document.getElementById("riskLabel").textContent = riskLevel;
    document.getElementById("riskLabel").style.color = riskColor;
    document.getElementById("riskDomain").textContent = domain;

    // Show each finding as its own labeled tag so the user can see what was found.
    const tagsEl = document.getElementById("riskTags");
    tagsEl.innerHTML = "";
    if (d.findings) {
        d.findings.forEach((f) => {
            const cls = f.severity === "high" ? "high" : f.severity === "medium" ? "med" : "low";
            tagsEl.innerHTML += `<span class="risk-tag ${cls}" title="${f.detail}">${f.title}</span>`;
        });
    }

    // Show quick scan metadata beside or below the risk score.
    document.getElementById("riskMeta").innerHTML =
        `Scan time: ${new Date().toISOString().slice(11, 19)} UTC<br>
   DNS records: ${d.dns?.length || 0}<br>
   Subdomains: ${d.subdomains?.length || 0}<br>
   Open ports: ${d.exposed_ports?.filter((p) => p.state === "open").length || 0}`;

    // Render WHOIS registration and ownership-related fields.
    const w = d.whois || {};
    // Badge shows whether WHOIS returned a registrar value.
    document.getElementById("whoisBadge").textContent = w.registrar
        ? "Found"
        : "N/A";
    // Calculate days until domain expiration for warning styling.
    const expDate = w.expires ? new Date(w.expires) : null;
    const daysLeft = expDate
        ? Math.round((expDate - new Date()) / 86400000)
        : null;
    const privacyText = typeof w.privacy_protected === "boolean"
        ? (w.privacy_protected ? "Protected" : "Exposed")
        : "--";
    const privacyFlag = typeof w.privacy_protected === "boolean"
        ? (w.privacy_protected ? "ok" : "bad")
        : "";
    document.getElementById("whoisTable").innerHTML = `
    ${kv("Registrar", w.registrar || "--")}
    ${kv("Registered", w.registered || "--")}
    ${kv("Expires", w.expires || "--", daysLeft !== null && daysLeft < 30 ? "bad" : daysLeft !== null && daysLeft < 90 ? "warn" : "")}
    ${kv("Updated", w.updated || "--")}
    ${kv("Country", w.registrant_country || "--")}
    ${kv("Domain age", w.domain_age_years ? w.domain_age_years + " years" : "--")}
    ${kv("Privacy", privacyText, privacyFlag)}
    ${kv("Nameservers", (w.nameservers || []).join(", ") || "--")}
    ${kv("Status", w.status || "--")}
    ${kv("Source", w.source || "--")}
    ${w.raw_summary && w.raw_summary.length ? commandLines("WHOIS raw data", w.raw_summary) : ""}
  `;

    // Render resolved IP address and simplified hosting details.
    const ip = d.ip_info || {};
    // Show the primary resolved IP in the panel badge.
    document.getElementById("ipBadge").textContent = ip.primary_ip || "--";
    document.getElementById("ipPanel").innerHTML = `
    <div class="ip-card">
      <div class="ip-addr">${ip.primary_ip || "--"}</div>
      <div class="ip-details">
        <div class="ip-detail-item">All IPs <span>${(ip.all_ips || []).join(", ") || "--"}</span></div>
        <div class="ip-detail-item">Reverse DNS <span>${ip.reverse_dns || "--"}</span></div>
        <div class="ip-detail-item">ASN <span>${ip.asn || "--"}</span></div>
        <div class="ip-detail-item">ISP <span>${ip.isp || "--"}</span></div>
        <div class="ip-detail-item">Hosting <span>${ip.hosting_provider || "--"}</span></div>
        <div class="ip-detail-item">Location <span>${[ip.city, ip.region, ip.country].filter(Boolean).join(", ") || "--"}</span></div>
        <div class="ip-detail-item">CDN <span style="color:${ip.is_cdn ? "var(--warn)" : "var(--accent2)"}">${ip.is_cdn ? "Yes" : "No"}</span></div>
        <div class="ip-detail-item">Shared <span style="color:${ip.is_shared_hosting ? "var(--warn)" : "var(--accent2)"}">${ip.is_shared_hosting ? "Yes" : "No"}</span></div>
        <div class="ip-detail-item">Ping <span style="color:${ip.ping_reachable ? "var(--accent2)" : "var(--warn)"}">${ip.ping_reachable ? "Reachable" : "No reply"}</span></div>
        <div class="ip-detail-item">Latency <span>${Number.isFinite(ip.ping_latency_ms) ? ip.ping_latency_ms + " ms" : "--"}</span></div>
      </div>
    </div>
    <div class="kv-row">
      <span class="kv-key">Abuse contact</span>
      <span class="kv-val" style="font-size:9px">${ip.abuse_contact || "--"}</span>
    </div>
    ${commandLines("nslookup", ip.nslookup || [])}
    ${commandLines("traceroute", ip.traceroute || [])}
    ${commandLines("IP WHOIS", ip.ip_whois_summary || [])}
  `;

    // Render discovered subdomains.
    const subs = d.subdomains || [];
    document.getElementById("sdBadge").textContent = subs.length + " found";
    document.getElementById("subdomainList").innerHTML = subs.length
        ? subs
        .map(
            (s) => {
                const tlsLabel = s.has_certificate ? "TLS Secured" : "No TLS";
                const tlsClass = s.has_certificate ? "live" : "no-cert";
                return `
    <div class="subdomain-item">
      <span class="sd-name">${s.name}</span>
      <div class="sd-meta">
        <span class="kv-val" style="font-size:9px;color:var(--text-dim)">${s.ip || "--"}</span>
        <span class="sd-tag ${tlsClass}">${tlsLabel}</span>
        ${s.risky ? '<span class="sd-tag risky">Risky</span>' : ""}
      </div>
    </div>
  `;
            })
        .join("")
        : '<div class="empty-panel-note">No subdomains found.</div>';

    // Render DNS records as compact type/value rows.
    const dns = d.dns || [];
    // Show how many DNS records were collected.
    document.getElementById("dnsBadge").textContent =
        dns.length + " records";
    document.getElementById("dnsPanel").innerHTML = dns
        .map(
            (r) => `
    <div class="dns-record">
      <span class="dns-type">${r.type}</span>
      <span class="dns-val">${r.value}</span>
    </div>
  `,
        )
        .join("");

    // Render externally reachable service ports in a table.
    const ports = d.exposed_ports || [];
    const openCount = ports.filter((p) => p.state === "open").length;
    const ofCount = ports.filter((p) => p.state === "open|filtered").length;
    const fwCount = ports.filter((p) => p.state === "filtered").length;
    const portSources = [...new Set(ports.flatMap((p) => (p.source || "").split("+")).filter(Boolean))].join("+");
    const portBadgeParts = [];
    if (openCount) portBadgeParts.push(openCount + " open");
    if (ofCount) portBadgeParts.push(ofCount + " open|filtered");
    if (fwCount) portBadgeParts.push(fwCount + " firewalled");
    if (portSources) portBadgeParts.push("via " + portSources);
    document.getElementById("portBadge").textContent = portBadgeParts.join(" · ") || "0 open";
    document.getElementById("portPanel").innerHTML = `
    <table class="port-table">
      <tr><th>Port</th><th>Service</th><th>State</th><th>Risk</th></tr>
      ${ports.length ? ports
            .map(
                (p) => `
        <tr>
          <td class="port-num">${p.port}</td>
          <td>${p.service}</td>
          <td class="${p.state === "open" ? "port-open" : p.state === "open|filtered" ? "port-filtered" : "port-fw"}">${p.state}</td>
          <td><span class="risk-tag ${p.risk === "high" ? "high" : p.risk === "medium" ? "med" : "low"}">${p.risk}</span></td>
        </tr>
      `,
            )
            .join("") : `<tr><td colspan="4" class="empty-panel-note">No open ports found by the available scanner.</td></tr>`}
    </table>
  `;

    // Render SSL/TLS certificate and HTTPS hardening information.
    const ssl = d.ssl || {};
    // Only use days_remaining if it is a real number.
    const sslDays = Number.isFinite(ssl.days_remaining)
        ? ssl.days_remaining
        : null;
    // Choose warning colors based on certificate expiry time.
    const sslColor =
        sslDays === null
            ? ""
            : sslDays < 30
            ? "bad"
            : sslDays < 90
                ? "warn"
                : "ok";
    document.getElementById("sslBadge").textContent = ssl.issuer
        ? (sslDays === null ? "Cert found" : sslDays + "d left")
        : "N/A";
    const nmapSsl = d.nmap_ssl || {};
    const cipherGrade = nmapSsl.cipher_grade || null;
    const cipherGradeFlag = cipherGrade === "A" || cipherGrade === "A+" ? "ok" : cipherGrade ? "warn" : "";
    // Build a clear reason row when port 443 is not available.
    let port443Row = "";
    if (nmapSsl.port_443_closed) {
        port443Row = kv("Port 443 (HTTPS)", "Closed — no HTTPS service on this server", "bad");
    } else if (nmapSsl.port_443_filtered) {
        port443Row = kv("Port 443 (HTTPS)", "Filtered — blocked by firewall", "warn");
    }
    document.getElementById("sslTable").innerHTML = `
    ${kv("Status", ssl.status || (ssl.issuer ? "Certificate found" : "No HTTPS certificate detected"), ssl.issuer ? "ok" : "bad")}
    ${port443Row}
    ${kv("Issuer", ssl.issuer || "--")}
    ${kv("Subject", ssl.subject || "--")}
    ${kv("Valid from", ssl.valid_from || "--")}
    ${kv("Valid to", ssl.valid_to || "--", sslColor)}
    ${kv("Days left", sslDays === null ? "--" : sslDays + " days", sslColor)}
    ${kv("Protocol", ssl.protocol || "--", ssl.protocol === "TLSv1.3" ? "ok" : "warn")}
    ${kv("Wildcard", ssl.wildcard ? "Yes" : "No", ssl.wildcard ? "warn" : "ok")}
    ${kv("HSTS", ssl.hsts ? "Enabled" : "Disabled", ssl.hsts ? "ok" : "bad")}
    ${kv("OCSP staple", ssl.ocsp_stapling ? "Yes" : "No", ssl.ocsp_stapling ? "ok" : "")}
    ${cipherGrade ? kv("Cipher grade (nmap)", cipherGrade, cipherGradeFlag) : ""}
    ${nmapSsl.available && nmapSsl.output ? commandLines("nmap ssl scan", nmapSsl.output.split("\n")) : ""}
  `;

    // Render the numeric risk factors and colored score bars.
    document.getElementById("rfBadge").textContent = riskPct + "/100";
    // Build one risk-factor block per scoring category.
    const rfHtml = Object.entries(rf)
        .map(([key, val]) => {
            // Convert each factor score into its own bar percentage.
            const pct = Math.round((val.score / val.max) * 100);
            // Pick bar color based on severity.
            const color =
                pct >= 70
                    ? "var(--danger)"
                    : pct >= 40
                        ? "var(--warn)"
                        : "var(--accent2)";
            // Convert snake_case names into readable labels.
            const label = key.replace(/_/g, " ");
            return `
      <div class="rf-item">
        <div class="rf-header">
          <span class="rf-name">${label}</span>
          <span class="rf-score" style="color:${color}">${val.score}/${val.max}</span>
        </div>
        <div class="rf-bar">
          <div class="rf-fill" style="width:${pct}%;background:${color}"></div>
        </div>
        <div class="rf-desc">${val.note || ""}</div>
      </div>
    `;
        })
        .join("");
    document.getElementById("riskFactors").innerHTML = rfHtml;

    // Render the key findings as a readable timeline/list.
    const findings = d.findings || [];
    // Badge shows how many findings are displayed.
    document.getElementById("findingsBadge").textContent =
        findings.length + " items";
    document.getElementById("findingsTimeline").innerHTML = findings
        .map(
            (f) => `
    <div class="tl-item">
      <div class="tl-dot ${f.severity === "high" ? "high" : f.severity === "medium" ? "med" : "info"}">${f.icon || "●"}</div>
      <div class="tl-content">
        <div class="tl-title">${f.title}</div>
        <div class="tl-desc">${f.detail}</div>
      </div>
    </div>
  `,
        )
        .join("");

    // Reveal the finished report and hide the progress section.
    document.getElementById("results").classList.add("visible");
    document.getElementById("results").classList.add("fade-in");
    document.getElementById("progressWrap").classList.remove("active");

    // Enable the export button now that there is a report to download.
    const exportBtn = document.getElementById("exportBtn");
    exportBtn.disabled = false;
    exportBtn.onclick = () => exportMarkdown(domain);
}

function exportMarkdown(domain) {
    const d = lastScanData;
    if (!d) return;

    const date = new Date().toISOString().slice(0, 10);
    const lines = [];

    const h1 = (t) => lines.push(`# ${t}`, "");
    const h2 = (t) => lines.push(`## ${t}`, "");
    const h3 = (t) => lines.push(`### ${t}`, "");
    const row = (k, v) => lines.push(`- **${k}:** ${v ?? "—"}`);
    const blank = () => lines.push("");
    const divider = () => lines.push("---", "");

    h1(`ONISTify OSINT Report — ${domain}`);
    lines.push(`**Generated:** ${date}`, "");
    divider();

    // ── Risk Score ──────────────────────────────────────────────────────────
    h2("Risk Score");
    const rf = d.risk_factors || {};
    const rfValues = Object.values(rf);
    const scoreTotal = rfValues.reduce((s, f) => s + (f.score || 0), 0);
    const scoreMax = rfValues.reduce((s, f) => s + (f.max || 0), 0);
    const scorePct = scoreMax ? Math.round((scoreTotal / scoreMax) * 100) : 0;
    row("Overall score", `${scorePct}/100`);
    blank();

    if (d.findings && d.findings.length) {
        h3("Findings");
        d.findings.forEach((f) => {
            lines.push(`- [${f.severity.toUpperCase()}] **${f.title}**`);
            lines.push(`  ${f.detail}`);
        });
        blank();
    }
    divider();

    // ── WHOIS ────────────────────────────────────────────────────────────────
    h2("WHOIS Registration");
    const w = d.whois || {};
    row("Registrar", w.registrar);
    row("Registered", w.registered);
    row("Expires", w.expires);
    row("Updated", w.updated);
    row("Status", Array.isArray(w.status) ? w.status.join(", ") : w.status);
    row("Nameservers", Array.isArray(w.nameservers) ? w.nameservers.join(", ") : w.nameservers);
    row("Privacy protected", w.privacy ? "Yes" : "No");
    row("Source", w.source);
    if (w.raw_summary && w.raw_summary.length) {
        blank();
        h3("Raw WHOIS");
        lines.push("```");
        w.raw_summary.forEach((l) => lines.push(l));
        lines.push("```");
    }
    blank();
    divider();

    // ── IP & Hosting ─────────────────────────────────────────────────────────
    h2("IP & Hosting");
    const ip = d.ip_info || {};
    row("IP Address", ip.ip);
    row("Location", [ip.city, ip.region, ip.country].filter(Boolean).join(", "));
    row("ASN", ip.asn);
    row("ISP / Org", ip.org);
    if (ip.nslookup && ip.nslookup.length) {
        blank();
        h3("nslookup");
        lines.push("```");
        ip.nslookup.forEach((l) => lines.push(l));
        lines.push("```");
    }
    if (ip.traceroute && ip.traceroute.length) {
        blank();
        h3("Traceroute");
        lines.push("```");
        ip.traceroute.forEach((l) => lines.push(l));
        lines.push("```");
    }
    blank();
    divider();

    // ── DNS Records ───────────────────────────────────────────────────────────
    h2("DNS Records");
    const dns = d.dns || [];
    if (dns.length) {
        lines.push("| Type | Value |");
        lines.push("|------|-------|");
        dns.forEach((r) => lines.push(`| ${r.type} | ${r.value} |`));
    } else {
        lines.push("No DNS records found.");
    }
    blank();
    divider();

    // ── Subdomains ────────────────────────────────────────────────────────────
    h2("Subdomains");
    const subs = d.subdomains || [];
    if (subs.length) {
        lines.push("| Subdomain | IP | TLS Certificate | Risky |");
        lines.push("|-----------|-----|-----------------|-------|");
        subs.forEach((s) => {
            const tls = s.has_certificate ? "Yes" : "No";
            const risky = s.risky ? "Yes" : "No";
            lines.push(`| ${s.name} | ${s.ip || "—"} | ${tls} | ${risky} |`);
        });
    } else {
        lines.push("No subdomains found.");
    }
    blank();
    divider();

    // ── SSL / TLS ─────────────────────────────────────────────────────────────
    h2("SSL / TLS Certificate");
    const ssl = d.ssl || {};
    row("Status", ssl.status);
    row("Issuer", ssl.issuer);
    row("Subject", ssl.subject);
    row("Valid from", ssl.valid_from);
    row("Valid to", ssl.valid_to);
    row("Days remaining", ssl.days_remaining !== null ? ssl.days_remaining : "—");
    row("Protocol", ssl.protocol);
    row("Wildcard", ssl.wildcard ? "Yes" : "No");
    row("HSTS", ssl.hsts ? "Enabled" : "Disabled");
    row("OCSP stapling", ssl.ocsp_stapling ? "Yes" : "No");
    const nssl = d.nmap_ssl || {};
    if (nssl.cipher_grade) row("Cipher grade (nmap)", nssl.cipher_grade);
    if (nssl.available && nssl.output) {
        blank();
        h3("nmap SSL scan output");
        lines.push("```");
        nssl.output.split("\n").forEach((l) => lines.push(l));
        lines.push("```");
    }
    blank();
    divider();

    // ── Open Ports ────────────────────────────────────────────────────────────
    h2("Open Services / Ports");
    const ports = d.exposed_ports || [];
    if (ports.length) {
        lines.push("| Port | Service | State | Risk |");
        lines.push("|------|---------|-------|------|");
        ports.forEach((p) => lines.push(`| ${p.port} | ${p.service} | ${p.state} | ${p.risk} |`));
    } else {
        lines.push("No ports found.");
    }
    blank();
    divider();

    lines.push(`*Report generated by ONISTify — ${new Date().toUTCString()}*`);

    // Download the file.
    const content = lines.join("\n");
    const blob = new Blob([content], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `ONISTify_${domain}_${date}.md`;
    a.click();
    URL.revokeObjectURL(a.href);
}

// Build one reusable key-value row used by WHOIS and SSL tables.
function kv(key, val, flag) {
    // Optional flag adds ok/warn/bad styling to the value.
    const cls = flag ? ` class="kv-val flag ${flag}"` : ` class="kv-val"`;
    return `<div class="kv-row"><span class="kv-key">${key}</span><span${cls}>${val}</span></div>`;
}

function escapeHtml(value) {
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

function commandLines(title, lines) {
    const cleanLines = (lines || []).filter(Boolean);
    if (!cleanLines.length) return "";
    return `
    <div class="command-block">
      <div class="command-title">${escapeHtml(title)}</div>
      <pre>${cleanLines.map(escapeHtml).join("\n")}</pre>
    </div>
  `;
}
