chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action !== "ollamaDeepScan") return;

  const { senderEmail, subject, body } = request.payload;
  const prompt = `You are a cybersecurity phishing analyst. Analyze this email and respond ONLY in valid JSON with keys: "verdict" ("SAFE", "SUSPICIOUS", or "PHISHING"), "confidence" (0-100), and "reason" (one concise sentence).

Sender: ${senderEmail}
Subject: ${subject}
Body: ${body.slice(0, 1200)}`;

  fetch("http://127.0.0.1:11434/api/generate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "llama3",
      prompt,
      stream: false,
      format: "json"
    })
  })
    .then((res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.json();
    })
    .then((data) => {
      const parsed = JSON.parse(data.response);
      sendResponse({ ok: true, data: parsed });
    })
    .catch((err) => {
      sendResponse({
        ok: false,
        error: `Local Ollama unreachable (${err.message}). Make sure Ollama is running with OLLAMA_ORIGINS="*"`
      });
    });

  return true; // Keeps the message channel open for async response
});
