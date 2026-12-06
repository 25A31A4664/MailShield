function render() {
  chrome.storage.local.get(
    { enabled: true, highlightLinks: true, stats: { scanned: 0, flagged: 0 }, trustedDomains: [] },
    (data) => {
      document.getElementById("scanned-count").textContent = data.stats.scanned;
      document.getElementById("flagged-count").textContent = data.stats.flagged;
      document.getElementById("toggle-enabled").checked = data.enabled;
      document.getElementById("toggle-links").checked = data.highlightLinks;

      const list = document.getElementById("trusted-list");
      list.innerHTML = "";

      if (data.trustedDomains.length === 0) {
        list.innerHTML = "<li style='color:#5f6368;'>No whitelisted domains yet.</li>";
        return;
      }

      data.trustedDomains.forEach((domain) => {
        const li = document.createElement("li");
        const span = document.createElement("span");
        span.textContent = `@${domain}`;

        const btn = document.createElement("button");
        btn.className = "remove-btn";
        btn.textContent = "Remove";
        btn.addEventListener("click", () => {
          const updated = data.trustedDomains.filter((d) => d !== domain);
          chrome.storage.local.set({ trustedDomains: updated }, render);
        });

        li.appendChild(span);
        li.appendChild(btn);
        list.appendChild(li);
      });
    }
  );
}

document.getElementById("toggle-enabled").addEventListener("change", (e) => {
  chrome.storage.local.set({ enabled: e.target.checked });
});

document.getElementById("toggle-links").addEventListener("change", (e) => {
  chrome.storage.local.set({ highlightLinks: e.target.checked });
});

render();
