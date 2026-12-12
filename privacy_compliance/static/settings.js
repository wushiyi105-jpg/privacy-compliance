const statusEl = document.getElementById("settings-status");
function show(text, kind = "") { statusEl.textContent = text; statusEl.className = `status ${kind}`; }
document.getElementById("settings-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = { base_url: document.getElementById("base_url").value.trim(), model: document.getElementById("model").value.trim(), api_key: document.getElementById("api_key").value.trim() || null };
  try {
    const response = await fetch("/settings/ai", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);
    show(`已保存 · ${data.key_masked || "未配置 Key"}`);
  } catch (error) { show(error.message, "bad"); }
});
document.getElementById("probe")?.addEventListener("click", async () => {
  try {
    const response = await fetch("/settings/ai/probe", { method: "POST" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);
    show(`探测成功 · ${data.model} · ${data.elapsed_ms}ms`, "ok");
  } catch (error) { show(error.message, "bad"); }
});
document.getElementById("clear")?.addEventListener("click", async () => {
  const response = await fetch("/settings/ai/key", { method: "DELETE" });
  const data = await response.json();
  show(`Key 已清除 · 当前 ${data.key_masked || "未配置"}`, "ok");
});
