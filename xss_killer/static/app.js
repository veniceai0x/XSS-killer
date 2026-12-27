const form = document.querySelector("#scan-form");
const status = document.querySelector("#status");
const start = document.querySelector("#start");

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

async function responseJSON(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Request failed: ${response.status}`);
  return data;
}

function renderSummary(report) {
  const section = document.querySelector("#summary");
  section.hidden = false;
  section.replaceChildren(node("h2", "", "Scan summary"));
  const list = node("dl", "summary-grid");
  const values = {
    Status: report.status,
    Pages: report.summary.pages_crawled,
    "JavaScript files": report.summary.js_files_analyzed,
    Endpoints: report.summary.endpoints,
    Parameters: report.summary.parameters,
    Findings: report.summary.findings,
    Requests: report.summary.requests_made,
  };
  for (const [label, value] of Object.entries(values)) {
    list.append(node("dt", "", label), node("dd", "", String(value)));
  }
  section.append(list);
}

function renderErrors(report) {
  const section = document.querySelector("#errors");
  section.replaceChildren();
  if (!report.errors.length) return;
  section.append(node("h2", "", "Errors and limitations"));
  const list = node("ul");
  for (const error of report.errors) list.append(node("li", "error", error));
  section.append(list);
}

function renderFindings(report) {
  const section = document.querySelector("#findings");
  section.replaceChildren(node("h2", "", `Confirmed findings (${report.findings.length})`));
  if (!report.findings.length) {
    section.append(node("p", "", "No unescaped payload reflection was confirmed."));
    return;
  }
  for (const finding of report.findings) {
    const card = node("article", "finding");
    card.append(node("h3", "", `${finding.parameter} — ${finding.url}`));
    card.append(node("p", finding.browser_confirmed ? "badge confirmed" : "badge", finding.browser_confirmed ? "Browser execution confirmed" : "Unescaped reflection confirmed"));
    card.append(node("p", "", `Method: ${finding.method} | Location: ${finding.location}`));
    card.append(node("h4", "", "Payload"));
    card.append(node("pre", "", finding.payload));
    card.append(node("h4", "", "Reproduction steps"));
    const steps = node("ol");
    for (const step of finding.steps) steps.append(node("li", "", step));
    card.append(steps);
    card.append(node("h4", "", "Response evidence"));
    card.append(node("pre", "evidence", finding.evidence));
    if (finding.screenshot) {
      const image = node("img", "screenshot");
      image.src = `/results/${finding.screenshot}`;
      image.alt = `Screenshot of ${finding.parameter} finding`;
      card.append(image);
    }
    section.append(card);
  }
}

function renderEndpoints(report) {
  const section = document.querySelector("#endpoints");
  section.replaceChildren(node("h2", "", `Discovered endpoints (${report.endpoints.length})`));
  const table = node("table");
  const head = node("thead");
  const headRow = node("tr");
  for (const label of ["Method", "URL", "Parameters", "Sources"]) headRow.append(node("th", "", label));
  head.append(headRow);
  table.append(head);
  const body = node("tbody");
  for (const endpoint of report.endpoints) {
    const row = node("tr");
    row.append(node("td", "", endpoint.method), node("td", "url", endpoint.url));
    row.append(node("td", "", endpoint.parameters.map((parameter) => `${parameter.name} (${parameter.location}${parameter.hidden ? ", hidden" : ""})`).join(", ")));
    row.append(node("td", "sources", endpoint.sources.join(", ")));
    body.append(row);
  }
  table.append(body);
  section.append(table);
}

function render(report) {
  renderSummary(report);
  renderErrors(report);
  renderFindings(report);
  renderEndpoints(report);
}

async function poll(reportId) {
  const report = await fetch(`/api/reports/${reportId}`).then(responseJSON);
  render(report);
  status.textContent = `Scan ${report.status}`;
  if (report.status === "running") {
    setTimeout(() => poll(reportId).catch((error) => { status.textContent = error.message; start.disabled = false; }), 1000);
  } else {
    start.disabled = false;
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  start.disabled = true;
  status.textContent = "Starting scan...";
  const payloads = document.querySelector("#custom-payloads").value.split("\n").map((line) => line.trim()).filter(Boolean);
  try {
    const result = await fetch("/api/scans", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        target: document.querySelector("#target").value,
        mode: document.querySelector("#mode").value,
        max_pages: Number(document.querySelector("#max-pages").value),
        max_depth: Number(document.querySelector("#max-depth").value),
        max_requests: Number(document.querySelector("#max-requests").value),
        custom_payloads: payloads,
        confirm_authorization: document.querySelector("#confirm").checked,
        browser_validation: document.querySelector("#browser-validation").checked,
      }),
    }).then(responseJSON);
    status.textContent = `Scan ${result.id} started`;
    await poll(result.id);
  } catch (error) {
    status.textContent = error.message;
    start.disabled = false;
  }
});
