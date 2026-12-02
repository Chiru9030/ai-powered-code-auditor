(() => {
  let jwt = sessionStorage.getItem("auditor_jwt") || "";
  const authStatus = document.getElementById("authStatus");

  function showToast(msg, isError) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.className = isError ? "toast error" : "toast";
    setTimeout(() => { t.className = "toast hidden"; }, 3500);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function appendRow(parent, leftText, rightText, sevClass, subText) {
    const row = document.createElement("div");
    row.className = "row-item";
    const top = document.createElement("div");
    top.className = "row-top";
    const left = document.createElement("span");
    left.textContent = leftText;
    const right = document.createElement("span");
    right.textContent = rightText;
    if (sevClass) right.className = sevClass;
    top.appendChild(left);
    top.appendChild(right);
    row.appendChild(top);
    if (subText) {
      const sub = document.createElement("div");
      sub.className = "row-sub";
      sub.textContent = subText;
      row.appendChild(sub);
    }
    parent.appendChild(row);
  }

  function updateAuthUI() {
    if (jwt) {
      authStatus.textContent = "OPERATOR VERIFIED";
      authStatus.className = "pill pill-ready";
    } else {
      authStatus.textContent = "OPERATOR LOCKED";
      authStatus.className = "pill pill-locked";
    }
  }

  async function apiReq(url, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (jwt) headers.Authorization = "Bearer " + jwt;
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || data.error || "Request error " + res.status);
    return data;
  }

  function renderRun(run) {
    const gateBadge = document.getElementById("gateBadge");
    gateBadge.textContent = `${run.merge_gate} • Score ${run.security_score}/100`;
    gateBadge.className = run.merge_gate === "PASS" ? "pill pill-ready" : "pill pill-locked";

    const fBox = document.getElementById("findingsBox");
    clearEl(fBox);
    if (!run.findings || run.findings.length === 0) {
      appendRow(fBox, "Zero security defects found", "PASS", "sev-PASS", "Clean AST parse & merge check");
    } else {
      run.findings.forEach((f) => {
        appendRow(
          fBox,
          `L${f.line_number}: ${f.title}`,
          `${f.severity} (${f.cwe})`,
          "sev-" + f.severity,
          `${f.snippet} | Fix: ${f.remediation}`
        );
      });
    }
    document.getElementById("aiSummaryBox").textContent = run.ai_summary || "No summary emitted.";
    if (run.sarif) {
      document.getElementById("sarifOutput").textContent = JSON.stringify(run.sarif, null, 2);
    }
  }

  async function loadHistory() {
    if (!jwt) return;
    try {
      const data = await apiReq("/api/audits");
      const runs = data.runs || [];
      document.getElementById("kpiRuns").textContent = String(runs.length);
      document.getElementById("kpiBlocked").textContent = String(runs.filter((r) => r.merge_gate === "BLOCKED").length);
      document.getElementById("kpiScore").textContent = runs.length ? `${runs[0].security_score}` : "—";

      const rBox = document.getElementById("runsList");
      clearEl(rBox);
      if (runs.length === 0) {
        appendRow(rBox, "No persisted audit runs yet", "READY", "sev-INFO", "");
      } else {
        runs.forEach((r) => {
          appendRow(
            rBox,
            `${r.repository} • ${r.file_path}`,
            `${r.merge_gate} (${r.security_score}/100)`,
            r.merge_gate === "PASS" ? "sev-PASS" : "sev-CRITICAL",
            `Findings=${r.findings_count} | ${r.created_at}`
          );
        });
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });

  document.getElementById("authBtn").addEventListener("click", async () => {
    const key = document.getElementById("apiKeyInput").value.trim();
    if (!key) return showToast("Enter Auditor API Key", true);
    try {
      const res = await apiReq("/api/auth/session", {
        method: "POST",
        body: JSON.stringify({ api_key: key }),
      });
      jwt = res.token;
      sessionStorage.setItem("auditor_jwt", jwt);
      document.getElementById("apiKeyInput").value = "";
      updateAuthUI();
      showToast("Authenticated as " + res.actor, false);
      await loadHistory();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("auditForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const run = await apiReq("/api/audits", {
        method: "POST",
        body: JSON.stringify({
          repository: document.getElementById("repoName").value.trim(),
          file_path: document.getElementById("filePath").value.trim(),
          language: document.getElementById("langSelect").value,
          code: document.getElementById("codeInput").value,
        }),
      });
      renderRun(run);
      showToast(`Gate=${run.merge_gate} (${run.findings_count} findings)`, run.merge_gate === "BLOCKED");
      await loadHistory();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("refreshRunsBtn").addEventListener("click", loadHistory);
  updateAuthUI();
  if (jwt) loadHistory();
})();
