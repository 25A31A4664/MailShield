(() => {
  const BANNER_CLASS = "mailshield-banner";
  const MODAL_ID = "mailshield-clickguard-modal";

  const OFFICIAL_BRANDS = {
    paypal: ["paypal.com"],
    google: ["google.com", "accounts.google.com", "youtube.com"],
    microsoft: ["microsoft.com", "live.com", "office.com", "outlook.com"],
    apple: ["apple.com", "icloud.com"],
    amazon: ["amazon.com", "amazon.in", "amazon.co.uk"],
    netflix: ["netflix.com"],
    sbi: ["sbi.co.in", "onlinesbi.sbi"],
    hdfc: ["hdfcbank.com", "hdfcbank.net"],
    icici: ["icicibank.com"],
    axis: ["axisbank.com"],
    linkedin: ["linkedin.com"],
    github: ["github.com"],
    instagram: ["instagram.com", "mail.instagram.com"],
    facebook: ["facebookmail.com", "meta.com"]
  };

  const ALL_OFFICIAL_DOMAINS = Object.values(OFFICIAL_BRANDS).flat();

  const PUBLIC_EMAIL_DOMAINS = new Set([
    "gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com",
    "hotmail.com", "icloud.com", "proton.me", "protonmail.com", "rediffmail.com"
  ]);

  const HIGH_RISK_TLDS = [
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".click", ".zip", ".mov", ".work", ".rest", ".cam", ".buzz", ".ru"
  ];

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd",
    "cutt.ly", "shorturl.at", "ow.ly", "tiny.cc"
  ]);

  const DANGEROUS_EXTENSIONS = /\.(exe|scr|bat|cmd|js|vbs|ps1|iso|img|hta|docm|xlsm|html|htm|apk)(\.|$)/i;

  const INTENT_RULES = [
    {
      id: "sensitive_info_request",
      label: "Direct request for bank, card, OTP, or password details",
      weight: 40,
      patterns: [
        /\b(give|send|share|provide|enter|confirm|verify)\b.{0,30}\b(bank details|bank account|account number|ifsc|routing number|cvv|otp|pin|password|credit card|debit card|upi pin|seed phrase)\b/i,
        /\b(bank details|cvv|otp|atm pin|share your password)\b/i
      ]
    },
    {
      id: "scam_lure",
      label: "Lottery, prize, or advance-fee scam lure",
      weight: 30,
      patterns: [
        /\b(lottery|jackpot|lucky draw|inheritance|million dollars|claim your prize|won a prize|selected as a winner)\b/i,
        /\b(wire transfer|western union|gift card payment|send bitcoin|crypto wallet)\b/i
      ]
    },
    {
      id: "credential_bait",
      label: "Account verification or credential harvesting bait",
      weight: 20,
      patterns: [
        /\b(account (has been )?(suspended|locked|restricted|compromised)|verify your (account|identity|kyc)|update your (billing|payment) (info|details|method))\b/i,
        /\b(unusual sign-?in|unauthorized login attempt|confirm your identity immediately)\b/i
      ]
    },
    {
      id: "urgency",
      label: "High-pressure urgency tactics",
      weight: 15,
      patterns: [
        /\b(act now|immediate action required|within 24 hours|final warning|expires today|last chance|avoid suspension)\b/i
      ]
    }
  ];

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, (m) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[m]));
  }

  // Anti-Obfuscation: strip zero-width invisible characters & normalize common leetspeak/homoglyphs
  function normalizeObfuscation(rawText) {
    const zeroWidthRegex = /[\u200B-\u200D\uFEFF\u00AD]/g;
    const hadZeroWidth = zeroWidthRegex.test(rawText);

    const cleaned = rawText
      .replace(zeroWidthRegex, "")
      .replace(/[аА]/g, "a") // Cyrillic homoglyphs
      .replace(/[еЕ]/g, "e")
      .replace(/[оО]/g, "o")
      .replace(/[рР]/g, "p")
      .replace(/[сС]/g, "c")
      .replace(/\b([a-z]*)[034157@]([a-z]*)\b/gi, (word) =>
        word
          .replace(/0/g, "o")
          .replace(/3/g, "e")
          .replace(/4|@/g, "a")
          .replace(/1/g, "i")
          .replace(/5/g, "s")
          .replace(/7/g, "t")
      );

    return { cleaned, hadZeroWidth };
  }

  function levenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0));
    for (let i = 0; i <= a.length; i++) dp[i][0] = i;
    for (let j = 0; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[a.length][b.length];
  }

  function extractHost(url) {
    try {
      return new URL(url).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      return "";
    }
  }

  function isOfficialDomain(domain) {
    if (!domain) return false;
    return ALL_OFFICIAL_DOMAINS.some((d) => domain === d || domain.endsWith(`.${d}`));
  }

  function checkTyposquatting(domain) {
    if (!domain || isOfficialDomain(domain)) return null;
    const base = domain.replace(/^www\./, "");
    for (const official of ALL_OFFICIAL_DOMAINS) {
      const dist = levenshtein(base, official);
      if (dist > 0 && dist <= 2) {
        return `Lookalike domain "${base}" closely resembles "${official}"`;
      }
    }
    return null;
  }

  // Active Click-Guard: Full-screen confirmation modal for flagged links
  function showClickGuardModal(href, host, reasons) {
    document.getElementById(MODAL_ID)?.remove();

    const overlay = document.createElement("div");
    overlay.id = MODAL_ID;
    overlay.className = "mailshield-modal-overlay";
    overlay.innerHTML = `
      <div class="mailshield-modal">
        <h3>MailShield Click-Guard Blocked This Link</h3>
        <p>This link was flagged as potentially malicious before opening:</p>
        <div class="mailshield-modal-url"><strong>Destination:</strong> ${escapeHtml(host || href)}</div>
        <ul class="mailshield-list">
          ${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}
        </ul>
        <div class="mailshield-modal-actions">
          <button class="mailshield-modal-safe" id="ms-go-back">Go Back (Recommended)</button>
          <button class="mailshield-modal-proceed" id="ms-proceed">Proceed Anyway</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);
    overlay.querySelector("#ms-go-back").addEventListener("click", () => overlay.remove());
    overlay.querySelector("#ms-proceed").addEventListener("click", () => {
      overlay.remove();
      window.open(href, "_blank", "noopener,noreferrer");
    });
  }

  function attachClickGuard(link, href, host, reasons) {
    if (link.dataset.mailshieldGuarded === "true") return;
    link.dataset.mailshieldGuarded = "true";
    link.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      showClickGuardModal(href, host, reasons);
    });
  }

  function analyzeEmail({ senderName, senderEmail, subject, body, links, attachments, highlightLinks }) {
    let score = 0;
    const findings = [];
    const addFinding = (pts, text) => {
      score += pts;
      findings.push(text);
    };

    const emailDomain = (senderEmail.split("@")[1] || "").toLowerCase();
    const lowerSenderName = senderName.toLowerCase();
    const { cleaned: normalizedText, hadZeroWidth } = normalizeObfuscation(`${subject}\n${body}`);
    const senderIsOfficial = isOfficialDomain(emailDomain);

    if (hadZeroWidth) {
      addFinding(25, "Hidden zero-width characters detected (anti-filter evasion attempt)");
    }

    // 1. Sender & Domain Forensics
    if (emailDomain.includes("xn--")) {
      addFinding(45, `Punycode / Homograph sender domain (@${emailDomain})`);
    }

    const senderTypo = checkTyposquatting(emailDomain);
    if (senderTypo) {
      addFinding(45, senderTypo);
    }

    for (const [brand, validDomains] of Object.entries(OFFICIAL_BRANDS)) {
      const mentionsBrand = new RegExp(`\\b${brand}\\b`, "i").test(lowerSenderName);
      const matchesValid = validDomains.some((d) => emailDomain === d || emailDomain.endsWith(`.${d}`));
      if (mentionsBrand && emailDomain && !matchesValid) {
        addFinding(45, `Brand impersonation: "${senderName}" sent from unverified @${emailDomain}`);
        break;
      }
    }

    if (HIGH_RISK_TLDS.some((tld) => emailDomain.endsWith(tld))) {
      addFinding(20, `Sender uses high-risk TLD (@${emailDomain})`);
    }

    // 2. Content & Intent Analysis
    let intentHits = 0;
    for (const rule of INTENT_RULES) {
      if (senderIsOfficial && (rule.id === "credential_bait" || rule.id === "urgency")) {
        continue;
      }
      if (rule.patterns.some((rx) => rx.test(normalizedText))) {
        addFinding(rule.weight, rule.label);
        intentHits++;
      }
    }

    // 3. Link Forensics + Active Click-Guard
    let riskyLinksCount = 0;
    let maxLinkSeverity = 0;

    for (const link of links) {
      const href = link.href || "";
      if (!href.startsWith("http")) continue;

      const host = extractHost(href);
      if (!host || isOfficialDomain(host)) continue;

      const text = (link.textContent || "").trim();
      const reasons = [];
      let linkPts = 0;

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        reasons.push("Raw IP address URL");
        linkPts = Math.max(linkPts, 40);
      }
      if (host.includes("xn--")) {
        reasons.push("Punycode lookalike URL");
        linkPts = Math.max(linkPts, 40);
      }
      const linkTypo = checkTyposquatting(host);
      if (linkTypo) {
        reasons.push(linkTypo);
        linkPts = Math.max(linkPts, 40);
      }
      for (const official of ALL_OFFICIAL_DOMAINS) {
        if (host.includes(official) && !host.endsWith(official)) {
          reasons.push(`Subdomain spoof targeting ${official}`);
          linkPts = Math.max(linkPts, 40);
          break;
        }
      }
      if (/^https?:\/\//i.test(text)) {
        const displayedHost = extractHost(text);
        if (displayedHost && displayedHost !== host) {
          reasons.push(`Displays "${displayedHost}" but links to "${host}"`);
          linkPts = Math.max(linkPts, 35);
        }
      }
      if (URL_SHORTENERS.has(host)) {
        reasons.push("URL shortener hides real destination");
        linkPts = Math.max(linkPts, 15);
      }
      if (HIGH_RISK_TLDS.some((tld) => host.endsWith(tld))) {
        reasons.push("High-risk TLD link");
        linkPts = Math.max(linkPts, 20);
      }

      if (reasons.length > 0) {
        riskyLinksCount++;
        maxLinkSeverity = Math.max(maxLinkSeverity, linkPts);
        attachClickGuard(link, href, host, reasons);
        if (highlightLinks) {
          link.classList.add("mailshield-risky-link");
          link.title = `MailShield Click-Guard (${host}): ${reasons.join(" | ")}`;
        }
      }
    }

    if (riskyLinksCount > 0) {
      addFinding(
        maxLinkSeverity,
        `${riskyLinksCount} suspicious link(s) protected by Click-Guard`
      );
    }

    // 4. Attachment Forensics
    const riskyAttachments = attachments.filter((name) => DANGEROUS_EXTENSIONS.test(name));
    if (riskyAttachments.length > 0) {
      addFinding(40, `High-risk attachment(s): ${riskyAttachments.join(", ")}`);
    }

    // 5. Multi-Signal Correlation
    if (intentHits >= 1 && (riskyLinksCount > 0 || riskyAttachments.length > 0)) {
      addFinding(15, "Combined social engineering language + risky link/attachment");
    }

    score = Math.min(score, 100);

    let level = "safe";
    if (score >= 55) level = "danger";
    else if (score >= 25) level = "warning";

    return { score, level, findings, emailDomain };
  }

  function injectBanner(emailBody, result, meta) {
    const container = emailBody.parentElement || emailBody;
    const existing = container.querySelector(`.${BANNER_CLASS}`);
    if (existing) existing.remove();

    const banner = document.createElement("div");
    banner.className = `${BANNER_CLASS} mailshield-${result.level}`;

    const titles = {
      trusted: "MailShield v4.0: Trusted Sender",
      safe: "MailShield v4.0: Low Risk",
      warning: "MailShield v4.0: Suspicious Email",
      danger: "MailShield v4.0: High Phishing Risk"
    };

    const listHtml =
      result.findings.length > 0
        ? `<ul class="mailshield-list">${result.findings.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>`
        : `<p class="mailshield-sub">${
            result.level === "trusted"
              ? `Sender domain @${escapeHtml(result.emailDomain)} is in your local whitelist.`
              : "No phishing indicators detected. Analyzed locally in browser RAM."
          }</p>`;

    const trustBtnHtml =
      result.emailDomain &&
      result.level !== "trusted" &&
      !PUBLIC_EMAIL_DOMAINS.has(result.emailDomain)
        ? `<button class="mailshield-btn" data-action="trust">Trust @${escapeHtml(result.emailDomain)}</button>`
        : "";

    banner.innerHTML = `
      <div class="mailshield-header">
        <strong>${titles[result.level]}</strong>
        <div class="mailshield-actions">
          <span class="mailshield-score">Risk Score: ${result.score}/100</span>
          <button class="mailshield-btn" data-action="ai-scan">Deep Scan (Local AI)</button>
          ${trustBtnHtml}
          <button class="mailshield-btn" data-action="copy">Copy Report</button>
        </div>
      </div>
      ${listHtml}
      <div class="mailshield-ai-box" style="display:none;"></div>
    `;

    // Local Ollama Deep-Scan Button
    const aiBtn = banner.querySelector('[data-action="ai-scan"]');
    const aiBox = banner.querySelector(".mailshield-ai-box");
    aiBtn?.addEventListener("click", () => {
      aiBtn.disabled = true;
      aiBtn.textContent = "Scanning...";
      aiBox.style.display = "block";
      aiBox.textContent = "Running local Llama 3 semantic analysis...";

      chrome.runtime.sendMessage(
        {
          action: "ollamaDeepScan",
          payload: {
            senderEmail: meta.senderEmail,
            subject: meta.subject,
            body: meta.body
          }
        },
        (res) => {
          aiBtn.disabled = false;
          aiBtn.textContent = "Deep Scan (Local AI)";
          if (res?.ok) {
            const { verdict, confidence, reason } = res.data;
            aiBox.innerHTML = `<strong>Local AI Verdict:</strong> ${escapeHtml(verdict)} (${escapeHtml(confidence)}% confidence) — ${escapeHtml(reason)}`;
          } else {
            aiBox.textContent = res?.error || "Could not connect to local Ollama.";
          }
        }
      );
    });

    // Whitelist Button
    banner.querySelector('[data-action="trust"]')?.addEventListener("click", () => {
      chrome.storage.local.get({ trustedDomains: [] }, (data) => {
        const updated = Array.from(new Set([...data.trustedDomains, result.emailDomain]));
        chrome.storage.local.set({ trustedDomains: updated }, () => {
          emailBody.dataset.mailshieldScanned = "";
          scanAllVisibleEmails();
        });
      });
    });

    // Forensic Report Export
    banner.querySelector('[data-action="copy"]')?.addEventListener("click", (e) => {
      const report = {
        tool: "MailShield v4.0",
        timestamp: new Date().toISOString(),
        sender: meta.senderEmail,
        subject: meta.subject,
        riskLevel: result.level.toUpperCase(),
        riskScore: result.score,
        findings: result.findings
      };
      navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      e.target.textContent = "Copied!";
      setTimeout(() => (e.target.textContent = "Copy Report"), 1500);
    });

    container.prepend(banner);
  }

  function updateStats(level) {
    chrome.storage.local.get({ stats: { scanned: 0, flagged: 0 } }, (data) => {
      const stats = data.stats;
      stats.scanned += 1;
      if (level === "warning" || level === "danger") stats.flagged += 1;
      chrome.storage.local.set({ stats });
    });
  }

  function scanAllVisibleEmails() {
    chrome.storage.local.get(
      { enabled: true, highlightLinks: true, trustedDomains: [] },
      (settings) => {
        if (!settings.enabled) return;

        const bodies = document.querySelectorAll("div.a3s");
        const subject = document.querySelector("h2.hP")?.textContent?.trim() || "";

        bodies.forEach((emailBody) => {
          const bodyText = (emailBody.innerText || "").trim();
          if (!bodyText) return;
          if (emailBody.dataset.mailshieldScanned === "true") return;

          const messageRoot = emailBody.closest("div.adn") || document;
          const senderEl = messageRoot.querySelector("span.gD");
          const senderName = senderEl?.getAttribute("name") || senderEl?.textContent || "";
          const senderEmail = senderEl?.getAttribute("email") || "";
          const emailDomain = (senderEmail.split("@")[1] || "").toLowerCase();

          if (
            emailDomain &&
            !PUBLIC_EMAIL_DOMAINS.has(emailDomain) &&
            settings.trustedDomains.includes(emailDomain)
          ) {
            injectBanner(
              emailBody,
              { score: 0, level: "trusted", findings: [], emailDomain },
              { senderEmail, subject, body: bodyText }
            );
            emailBody.dataset.mailshieldScanned = "true";
            return;
          }

          const links = Array.from(emailBody.querySelectorAll("a[href]"));
          const attachments = Array.from(messageRoot.querySelectorAll("span.aV3, div.aQA span")).map(
            (el) => el.textContent?.trim() || ""
          );

          const result = analyzeEmail({
            senderName,
            senderEmail,
            subject,
            body: bodyText,
            links,
            attachments,
            highlightLinks: settings.highlightLinks
          });

          injectBanner(emailBody, result, { senderEmail, subject, body: bodyText });
          updateStats(result.level);
          emailBody.dataset.mailshieldScanned = "true";
        });
      }
    );
  }

  let scanTimer = null;
  const observer = new MutationObserver(() => {
    clearTimeout(scanTimer);
    scanTimer = setTimeout(scanAllVisibleEmails, 300);
  });

  observer.observe(document.body, { childList: true, subtree: true });
  setTimeout(scanAllVisibleEmails, 1000);
})();
