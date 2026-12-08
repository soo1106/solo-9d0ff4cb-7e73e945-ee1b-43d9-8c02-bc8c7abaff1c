(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  const annForm = el("ann-form");
  const candidateForm = el("candidate-form");
  const candidateText = el("candidate-text");
  const preflightBtn = el("preflight-btn");
  const publishBtn = el("publish-btn");
  const clearBtn = el("clear-candidate-btn");
  const resultBox = el("result");
  const summary = el("candidate-summary");
  const statusChip = el("status-chip");

  let state = null;
  let notice = null;  // transient feedback from the last action
  let noticeTimer = null;

  function flash(text, kind) {
    notice = { text, kind };
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => {
      notice = null;
      if (state) render();
    }, 4000);
  }

  function setStatus(text, kind) {
    statusChip.textContent = text;
    statusChip.className = "status" + (kind ? " " + kind : "");
  }

  async function api(path, options = {}) {
    const response = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    let body = {};
    try {
      body = await response.json();
    } catch (_) {
      body = { error: `HTTP ${response.status}` };
    }
    if (!body.error && body.message) body.error = body.message;
    return { ok: response.ok, status: response.status, body };
  }

  function badge(accepted) {
    return accepted
      ? '<span class="badge ok">放行</span>'
      : '<span class="badge bad">拒收</span>';
  }

  function renderActiveTable(data) {
    el("active-table").querySelector("tbody").innerHTML = data.table.map((row) => `
      <tr>
        <td>${row.prefix}</td>
        <td>/${row.max_len}</td>
        <td>${row.origin}</td>
      </tr>`).join("");
    el("active-count").textContent = data.table.length;
    el("published-meta").textContent = data.published_at
      ? `生效表发布于 ${data.published_at}`
      : "当前为初始内置表";
  }

  function renderAnnouncements(data) {
    el("ann-table").querySelector("tbody").innerHTML = data.announcements.map((row) => `
      <tr class="${row.accepted ? "" : "row-bad"}">
        <td>${row.prefix}</td>
        <td>${row.origin}</td>
        <td>${badge(row.accepted)}</td>
        <td>${row.authorization
          ? `${row.authorization.prefix} ≤ /${row.authorization.max_len} · ${row.authorization.origin}`
          : "—"}</td>
        <td><button class="link" data-withdraw="${row.prefix}|${row.origin}">撤回</button></td>
      </tr>`).join("");
    el("ann-count").textContent = data.announcements.length;
    el("ann-empty").hidden = data.announcements.length > 0;
  }

  function indexLine(index) {
    if (!index) return "";
    const parts = [];
    if (index.candidate_nodes != null) {
      parts.push(
        `候选索引 ${index.candidate_nodes} 个节点，其中 ${index.shared_nodes} 个与生效表共用` +
        `（新建 ${index.candidate_nodes - index.shared_nodes} 个）`
      );
    }
    parts.push(`当前存活索引节点 ${index.live_nodes} 个`);
    return "索引：" + parts.join("；") + "。";
  }

  function renderCandidate(data) {
    const candidate = data.candidate;
    const active = candidate && candidate.active;
    preflightBtn.disabled = !active;
    publishBtn.disabled = !active;
    clearBtn.disabled = !active;
    if (active) {
      if (document.activeElement !== candidateText) candidateText.value = candidate.text;
      summary.textContent = `候选表已暂存：${candidate.rows.length} 条授权，尚未生效。`
        + indexLine(data.index);
    } else {
      summary.textContent = "未暂存候选表。" + indexLine(data.index);
    }
  }

  function renderCheck(data) {
    const check = data.last_preflight;
    if (!check) { resultBox.hidden = true; resultBox.innerHTML = ""; return; }
    const stale = check.working_set_revision !== data.working_set_revision;
    const items = check.affected || [];
    let title;
    if (check.kind === "publish") {
      title = check.ok ? "发布通过：整表已切换" : "发布被拦：旧表继续生效";
    } else {
      title = check.ok ? "预查通过：无放行转拒收" : `预查发现 ${items.length} 条将转拒收`;
    }
    const lines = items.map((item) =>
      `<li><strong>${item.prefix}</strong> · ${item.origin}</li>`).join("");
    const note = stale
      ? "通告工作集在此次核对后有增删，发布时会重新核算。"
      : (check.kind === "publish" ? "发布时已按当时工作集重新核算。" : "预查不改变任何状态。");
    const reused = check.index_shared_with_previous;
    const reuseNote = (check.kind === "publish" && check.ok && typeof reused === "number")
      ? ` 新表沿用暂存索引（与上一版共用 ${reused} 个节点），未整表重建。`
      : "";
    resultBox.className = "result " + (check.ok ? "ok" : "bad");
    resultBox.innerHTML = `<h3>${title}</h3>
      <div>核对范围：${check.announcement_count} 条未撤回通告；
      生效表 ${check.active_rows} 条 → 候选表 ${check.candidate_rows} 条
      （${check.checked_at}）。${note}${reuseNote}</div>
      ${items.length ? `<ul>${lines}</ul>` : ""}`;
    resultBox.hidden = false;
  }

  function render() {
    renderActiveTable(state);
    renderAnnouncements(state);
    renderCandidate(state);
    renderCheck(state);
    const check = state.last_preflight;
    if (notice) {
      setStatus(notice.text, notice.kind);
    } else if (check && check.working_set_revision !== state.working_set_revision) {
      setStatus("工作集已变更，需重新预查", "warn");
    } else if (check && !check.ok) {
      setStatus("发布门禁：有通告将转拒收", "bad");
    } else if (check && check.ok) {
      setStatus(check.kind === "publish" ? "新表已生效" : "预查通过", "ok");
    } else if (state.candidate.active) {
      setStatus("候选表待预查", "warn");
    } else {
      setStatus("生效表运行中", "ok");
    }
  }

  async function refresh() {
    const response = await api("/api/state", { method: "GET" });
    if (!response.ok) { setStatus("无法读取状态", "bad"); return; }
    state = response.body;
    render();
  }

  annForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const prefix = el("ann-prefix").value.trim();
    const origin = el("ann-origin").value.trim();
    const response = await api("/api/announcements", {
      method: "POST",
      body: JSON.stringify({ prefix, origin }),
    });
    if (!response.ok) {
      flash(response.body.error || "录入失败", "bad");
    } else {
      el("ann-prefix").value = "";
      el("ann-origin").value = "";
      const verdict = response.body.announcement;
      flash(
        verdict.accepted
          ? `已录入 ${verdict.prefix} ${verdict.origin}：放行`
          : `已录入 ${verdict.prefix} ${verdict.origin}：当前表判定拒收`,
        verdict.accepted ? "ok" : "warn"
      );
    }
    await refresh();
  });

  el("ann-table").addEventListener("click", async (event) => {
    const button = event.target.closest("[data-withdraw]");
    if (!button) return;
    const [prefix, origin] = button.dataset.withdraw.split("|");
    const response = await api("/api/announcements", {
      method: "DELETE",
      body: JSON.stringify({ prefix, origin }),
    });
    response.ok
      ? flash(`已撤回 ${prefix} ${origin}`, "warn")
      : flash(response.body.error || "撤回失败", "bad");
    await refresh();
  });

  candidateForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const response = await api("/api/candidate", {
      method: "POST",
      body: JSON.stringify({ authorizations: candidateText.value }),
    });
    response.ok
      ? flash("候选表已暂存，未改变生效表", "warn")
      : flash(response.body.error || "候选表提交失败", "bad");
    await refresh();
  });

  preflightBtn.addEventListener("click", async () => {
    const response = await api("/api/preflight", { method: "POST" });
    if (!response.ok) flash(response.body.error || "预查失败", "bad");
    await refresh();
  });

  publishBtn.addEventListener("click", async () => {
    const response = await api("/api/publish", { method: "POST" });
    response.ok
      ? flash("发布成功，整表已切换", "ok")
      : flash(response.body.error || "发布被拒绝", "bad");
    await refresh();
  });

  clearBtn.addEventListener("click", async () => {
    const response = await api("/api/candidate", { method: "DELETE" });
    response.ok
      ? flash("候选表已清除", "warn")
      : flash(response.body.error || "清除失败", "bad");
    await refresh();
  });

  refresh();
})();
