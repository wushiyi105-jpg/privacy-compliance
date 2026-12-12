let sample = null;
let bundle = null;
const statusEl = document.getElementById("status");

function setStatus(text, kind = "") {
  if (!statusEl) return;
  statusEl.textContent = text;
  statusEl.className = `status ${kind}`;
}

async function post(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);
  return data;
}

function kpi(label, value) {
  return `<div class="kpi"><span>${label}</span><strong>${value ?? "-"}</strong></div>`;
}

function renderDraft(draft) {
  const facts = draft.hard_facts;
  const kpis = document.getElementById("kpis");
  if (kpis) {
    kpis.innerHTML = [
      kpi("风险分", facts.risk.score),
      kpi("风险档", facts.risk.band),
      kpi("覆盖率", `${Math.round(facts.coverage.ratio * 100)}%`),
      kpi("高风险", facts.counts.high),
      kpi("阻断", facts.counts.blocking),
    ].join("");
  }
  const conclusion = document.getElementById("conclusion");
  if (conclusion) conclusion.textContent = facts.conclusion;
  const findings = document.getElementById("findings");
  if (findings) {
    findings.innerHTML = facts.findings
      .map((row) => `<tr><td data-label="编号">${row.finding_id}</td><td data-label="等级">${row.severity}</td><td data-label="标题">${row.title}</td><td data-label="阻断">${row.blocking ? "是" : "否"}</td></tr>`)
      .join("");
  }
  const checklist = document.getElementById("checklist");
  if (checklist) {
    checklist.innerHTML = facts.checks
      .filter((row) => row.status !== "已具备")
      .map((row) => `<tr><td data-label="编号">${row.check_id}</td><td data-label="分组">${row.group}</td><td data-label="名称">${row.title}</td><td data-label="状态">${row.status}</td></tr>`)
      .join("");
  }
}

function renderBundle(data) {
  const plan = data.plan || {};
  const box = document.getElementById("plan-box");
  if (box) {
    const steps = (plan.trace || []).map((step) => `第 ${step.step} 步 · ${step.action}${step.tool ? ` / ${step.tool}` : ""} · ${step.ok ? "成功" : "失败"} · ${step.reason || ""}`);
    box.innerHTML = `<ol>${steps.map((line) => `<li>${line}</li>`).join("")}</ol><p class="muted">${data.explanation || ""}</p>`;
  }
  const raw = document.getElementById("bundle-json");
  if (raw) raw.textContent = JSON.stringify({ review: data.review, plan, capabilities: data.capabilities }, null, 2);
}

document.getElementById("load")?.addEventListener("click", async () => {
  try {
    sample = await (await fetch("/api/sample")).json();
    const draft = await post("/api/intake", sample);
    bundle = null;
    renderDraft(draft);
    setStatus(`已载入 ${draft.case_id}，风险条目 ${draft.hard_fact_summary.findings_total} 条。`, "ok");
  } catch (error) {
    setStatus(error.message, "bad");
  }
});

document.getElementById("agent")?.addEventListener("click", async () => {
  if (!sample) {
    setStatus("请先载入样例。", "bad");
    return;
    }
  try {
    setStatus("模型先查后写中…");
    bundle = await post("/api/agent", sample);
    renderBundle(bundle);
    setStatus(`完成 ${bundle.plan.summary.step_count} 步、${bundle.plan.summary.tool_calls} 次工具。`, "ok");
  } catch (error) {
    setStatus(error.message, "bad");
  }
});

document.getElementById("confirm")?.addEventListener("click", async () => {
  if (!sample || !bundle) {
    setStatus("请先生成整改清单。", "bad");
    return;
  }
  try {
    const record = await post("/api/confirm", { case: sample, bundle });
    setStatus(`已保存 ${record.assessment_id}。`, "ok");
    window.location.href = `/records/${record.assessment_id}`;
  } catch (error) {
    setStatus(error.message, "bad");
  }
});

if (document.getElementById("records-table")) {
  fetch("/api/assessments")
    .then((response) => response.json())
    .then((rows) => {
      const table = document.getElementById("records-table");
      table.innerHTML = rows
        .map((row) => `<tr><td data-label="编号"><a href="/records/${row.assessment_id}">${row.assessment_id.slice(0, 8)}</a></td><td data-label="标题">${row.title}</td><td data-label="风险分">${row.risk_score ?? "-"}</td><td data-label="条目">${row.findings_total || "-"}</td><td data-label="时间">${row.created_at || ""}</td></tr>`)
        .join("");
    });
}
