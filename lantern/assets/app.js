import { scanFiles, RULES, reportToMarkdown, canonicalReport } from "../src/scanner.js";

// Lantern registry realm on the Onyx testnet. Updated after deployment.
const REGISTRY_PATH = "gno.land/r/g1vgwgk9s3sprcklcwf8g2g5duy5z2hspahd5zrd/lantern_registry";
const RPC = "https://rpc.onyx.testnets.gno.land:443";
const GNOWEB = "https://latest.testnets.gno.land";

const $ = (id) => document.getElementById(id);
const statusEl = $("status");
let lastReport = null;
let lastMeta = null;

$("registry-link").href = `${GNOWEB}/${REGISTRY_PATH.replace(/^gno\.land\//, "")}`;

function setStatus(msg, isError = false) {
  statusEl.textContent = msg;
  statusEl.classList.toggle("error", isError);
}

// --- tabs ---------------------------------------------------------------
function showTab(chain) {
  $("pane-chain").hidden = !chain;
  $("pane-paste").hidden = chain;
  $("tab-chain").classList.toggle("active", chain);
  $("tab-paste").classList.toggle("active", !chain);
  $("tab-chain").setAttribute("aria-selected", String(chain));
  $("tab-paste").setAttribute("aria-selected", String(!chain));
}
$("tab-chain").addEventListener("click", () => showTab(true));
$("tab-paste").addEventListener("click", () => showTab(false));

// --- on-chain fetch (vm/qfile via ABCI query) ----------------------------
async function abciQuery(path, data) {
  // Onyx RPC: POST JSON-RPC abci_query, params.data is base64 of the raw
  // string; result.response.ResponseBase.Data is base64 of the reply text.
  // CORS allows any origin (verified 4 Dec 2026), so no backend is needed.
  const res = await fetch(RPC, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0", id: 1, method: "abci_query",
      params: { path, data: btoa(data) },
    }),
  });
  if (!res.ok) throw new Error(`RPC returned HTTP ${res.status}`);
  const json = await res.json();
  if (json.error) throw new Error(json.error.message || "RPC error");
  const base = json?.result?.response?.ResponseBase;
  if (!base) throw new Error("Unexpected RPC response shape");
  if (base.Error) {
    const first = String(base.Log || "query error").split("\n").filter(Boolean)[0];
    throw new Error(first || "query error");
  }
  if (!base.Data) throw new Error("Empty response — is that realm deployed and activated on Onyx?");
  const bin = atob(base.Data);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

async function fetchRealmFiles(pkgPath) {
  const listing = await abciQuery("vm/qfile", pkgPath);
  const names = listing.split("\n").map((s) => s.trim()).filter(Boolean);
  const gnoFiles = names.filter((n) => n.endsWith(".gno") && !n.endsWith("_test.gno") && !n.endsWith("_filetest.gno"));
  if (gnoFiles.length === 0) throw new Error(`No .gno files found at ${pkgPath} (listing: ${names.join(", ") || "empty"})`);
  const files = [];
  for (const name of gnoFiles) {
    const content = await abciQuery("vm/qfile", `${pkgPath}/${name}`);
    files.push({ name, content });
  }
  return files;
}

// --- report rendering ----------------------------------------------------
function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function renderReport(report, meta) {
  lastReport = report;
  lastMeta = meta;
  $("report").hidden = false;
  $("score-value").textContent = report.score;
  $("score-grade").textContent = `grade ${report.grade}`;
  const ring = $("score-ring");
  ring.style.borderColor = report.score >= 90 ? "var(--ok)" : report.score >= 60 ? "var(--accent)" : "var(--crit)";
  $("report-title").textContent = `Report — ${meta.subject}`;
  $("report-meta").textContent =
    `${report.stats.fileCount} file(s) · ${report.stats.totalLines} lines · ${report.stats.functionCount} functions · ${report.findings.length} finding(s) · ${report.stats.rulesChecked} rules checked`;

  const box = $("findings");
  if (report.findings.length === 0) {
    box.innerHTML = `<div class="clean"><strong>No findings.</strong> None of Lantern's nine interrealm traps were detected in this source. That is a good sign, not a guarantee — read the code before trusting it with value.</div>`;
  } else {
    box.innerHTML = report.findings.map((f) => `
      <article class="finding ${esc(f.severity)}">
        <h3><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>${esc(f.title)}</h3>
        <div class="loc">${esc(f.ruleId)} · ${esc(f.file)}:${f.line}</div>
        <p>${esc(f.detail)}</p>
        ${f.evidence ? `<pre>${esc(f.evidence)}</pre>` : ""}
        <p class="fix"><strong>Fix:</strong> ${esc(f.fix)}</p>
      </article>`).join("");
  }

  const hash = await sha256Hex(canonicalReport(report));
  $("report-hash").textContent = `Report SHA-256: ${hash}`;
  $("anchor-cmd").textContent =
    `gnokey maketx call -pkgpath "${REGISTRY_PATH}" -func RegisterReport \\\n` +
    `  -args "${meta.subject}" -args "${hash}" -args "${report.score}" \\\n` +
    `  -gas-fee 5000ugnot -gas-wanted 2000000 -chainid onyx-1 \\\n` +
    `  -remote ${RPC} <your-key>`;
  $("report").scrollIntoView({ behavior: "smooth", block: "start" });
}

function download(name, text, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}
$("export-json").addEventListener("click", () => {
  if (lastReport) download("lantern-report.json", JSON.stringify({ ...lastMeta, ...lastReport }, null, 2), "application/json");
});
$("export-md").addEventListener("click", () => {
  if (lastReport) download("lantern-report.md", reportToMarkdown(lastReport, { title: `Lantern report — ${lastMeta.subject}`, realmPath: lastMeta.subject }), "text/markdown");
});
$("copy-anchor").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("anchor-cmd").textContent);
  setStatus("Anchor command copied.");
});

// --- actions -------------------------------------------------------------
async function scanChain() {
  const path = $("realm-path").value.trim().replace(/\/+$/, "");
  if (!path.startsWith("gno.land/")) {
    setStatus("Realm path must start with gno.land/ — e.g. gno.land/r/gnoland/wugnot", true);
    return;
  }
  const btn = $("scan-chain");
  btn.disabled = true;
  setStatus(`Fetching source of ${path} from Onyx…`);
  try {
    const files = await fetchRealmFiles(path);
    setStatus(`Fetched ${files.length} file(s). Inspecting…`);
    await renderReport(scanFiles(files), { subject: path, source: "onyx vm/qfile" });
    setStatus("Inspection complete.");
  } catch (err) {
    setStatus(`Could not fetch that realm: ${err.message}. Check the path, or paste the source in the other tab.`, true);
  } finally {
    btn.disabled = false;
  }
}
$("scan-chain").addEventListener("click", scanChain);
$("realm-path").addEventListener("keydown", (e) => { if (e.key === "Enter") scanChain(); });
document.querySelectorAll(".sample-path").forEach((b) =>
  b.addEventListener("click", () => { $("realm-path").value = b.dataset.path; scanChain(); }));

$("scan-paste").addEventListener("click", async () => {
  const content = $("paste-source").value;
  if (!content.trim()) { setStatus("Paste some Gno source first.", true); return; }
  const name = $("paste-name").value.trim() || "realm.gno";
  await renderReport(scanFiles([{ name, content }]), { subject: name, source: "pasted source" });
  setStatus("Inspection complete.");
});

const VULN_SAMPLE = `package tavern

import (
	"chain/banker"
	"chain/runtime/unsafe"
	"math/rand"
)

var (
	treasury = banker.NewBanker()
	owner    address
	notes    []string
)

// Deposit takes coins but never checks this is a direct user call.
func Deposit(cur realm) {
	sent := unsafe.OriginSend()
	treasury.SendCoins(cur.Current().Address(), owner, sent)
}

// Only the owner may withdraw — checked against a caller-supplied address.
func Withdraw(cur realm, who address, amount int64) {
	if who != owner {
		panic("not owner")
	}
	_ = amount
}

func PickWinner(cur realm) int {
	return rand.Intn(100)
}

func Render(path string) string {
	out := "# Notes\\n"
	for _, n := range notes {
		out += n + "\\n"
	}
	return out
}
`;

const SAFE_SAMPLE = `package vault

import (
	"chain/banker"
	"chain/runtime/unsafe"
	"gno.land/p/nt/markdown/sanitize/v0"
)

var owner address

func Deposit(cur realm) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	sent := unsafe.OriginSend()
	if sent.AmountOf("ugnot") == 0 {
		panic("no coins sent")
	}
	_ = sent
}

func Withdraw(cur realm) {
	if cur.Previous().Address() != owner {
		panic("not owner")
	}
	b := banker.NewBanker()
	_ = b
}

func Render(path string) string {
	return "# Vault\\nOwner: " + sanitize.InlineText(string(owner))
}
`;

$("load-vuln").addEventListener("click", () => { $("paste-source").value = VULN_SAMPLE; setStatus("Vulnerable sample loaded — hit Inspect."); });
$("load-safe").addEventListener("click", () => { $("paste-source").value = SAFE_SAMPLE; setStatus("Safe sample loaded — hit Inspect."); });

// --- rules list ----------------------------------------------------------
$("rule-list").innerHTML = RULES.map((r) => `
  <div class="rule">
    <span class="sev ${esc(r.severity)}">${esc(r.severity)}</span>
    <h3>${esc(r.id)} · ${esc(r.title)}</h3>
    <p>${esc(r.description)}</p>
  </div>`).join("");
