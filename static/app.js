"use strict";

let networks = [];
let sortKey = "rssi_dbm";
let sortAsc = false;

const $ = (sel) => document.querySelector(sel);

function securityClass(sec) {
  if (sec.startsWith("Open")) return "open";
  if (sec.startsWith("WPA3")) return "wpa3";
  return "wpa2";
}

// Hex dump: offset | 16 byte | ascii  (same as CLI tool)
function hexDump(hexStr) {
  const bytes = hexStr.trim().length ? hexStr.trim().split(" ").map((h) => parseInt(h, 16)) : [];
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = bytes.slice(off, off + 16);
    const hex = chunk.map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(16 * 3 - 1, " ");
    const ascii = chunk.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
    lines.push(off.toString(16).padStart(4, "0") + "  " + hex + "  " + ascii);
  }
  return lines.join("\n");
}

function renderTable() {
  const body = $("#apBody");
  body.innerHTML = "";
  const sorted = [...networks].sort((a, b) => {
    let x = a[sortKey], y = b[sortKey];
    if (typeof x === "string") { x = x.toLowerCase(); y = (y || "").toLowerCase(); }
    if (x === null) x = -999; if (y === null) y = -999;
    return (x < y ? -1 : x > y ? 1 : 0) * (sortAsc ? 1 : -1);
  });

  sorted.forEach((n, idx) => {
    const tr = document.createElement("tr");
    const barW = Math.max(4, Math.min(60, (n.rssi_dbm + 100) * 1.2));
    tr.innerHTML = `
      <td>${escapeHtml(n.ssid)}</td>
      <td><code>${n.bssid}</code></td>
      <td><span class="badge ${securityClass(n.security)}">${n.security}</span></td>
      <td>${n.cipher}</td>
      <td>${n.channel || "-"}</td>
      <td>${n.band}</td>
      <td>${n.phy}</td>
      <td><span class="rssi-bar" style="width:${barW}px"></span>${n.rssi_dbm}dBm</td>
      <td>${n.stations === null ? "-" : n.stations}</td>`;
    tr.addEventListener("click", () => showDetail(n, tr));
    body.appendChild(tr);
  });
  $("#count").textContent = `${networks.length} APs (BSSID)`;
}

function showDetail(n, tr) {
  document.querySelectorAll("#apBody tr").forEach((r) => r.classList.remove("active"));
  tr.classList.add("active");

  $("#detail").classList.remove("hidden");
  $("#detailTitle").textContent = `${n.ssid}  —  ${n.bssid}`;
  $("#detailMeta").innerHTML =
    `<b>Security:</b> ${n.security} &nbsp;|&nbsp; <b>Cipher:</b> ${n.cipher} &nbsp;|&nbsp; <b>AKM:</b> ${n.akm}<br>` +
    `<b>Channel:</b> ${n.channel} (${n.band}, ${n.freq_mhz} MHz) &nbsp;|&nbsp; <b>PHY:</b> ${n.phy}<br>` +
    `<b>RSSI:</b> ${n.rssi_dbm} dBm &nbsp;|&nbsp; <b>Stations:</b> ${n.stations ?? "-"} &nbsp;|&nbsp; ` +
    `<b>Capability:</b> 0x${n.capability.toString(16).padStart(4, "0")} (Privacy=${n.privacy_bit ? 1 : 0})<br>` +
    `<b>Raw IE bytes:</b> ${n.ie_len}`;

  $("#hexDump").textContent = hexDump(n.ie_hex);

  const tbody = $("#tlvBody");
  tbody.innerHTML = "";
  n.elements.forEach((e) => {
    const tr2 = document.createElement("tr");
    const hi = [0, 3, 11, 45, 48, 191, 221].includes(e.id) ? "tag-hi" : "";
    tr2.innerHTML =
      `<td class="${hi}">${e.id}</td>` +
      `<td>${e.name}</td>` +
      `<td>${e.length}</td>` +
      `<td><code>${e.raw_hex || "—"}</code></td>` +
      `<td>${escapeHtml(e.decoded)}</td>`;
    tbody.appendChild(tr2);
  });
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
}

async function doScan() {
  const btn = $("#scanBtn");
  const fast = $("#fastScan").checked;
  btn.disabled = true;
  $("#status").textContent = fast ? "Reading cache..." : "Scanning (few seconds)...";
  try {
    const res = await fetch("/api/scan?scan=" + (fast ? "0" : "1"));
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    networks = data.networks;
    renderTable();
    $("#status").textContent = `Done — ${new Date().toLocaleTimeString()}`;
  } catch (err) {
    $("#status").textContent = "Error: " + err.message;
  } finally {
    btn.disabled = false;
  }
}

// Sort on header click
document.querySelectorAll("#apTable thead th").forEach((th) => {
  th.addEventListener("click", () => {
    const k = th.dataset.k;
    if (sortKey === k) sortAsc = !sortAsc;
    else { sortKey = k; sortAsc = (k === "ssid" || k === "channel"); }
    renderTable();
  });
});

$("#scanBtn").addEventListener("click", doScan);
$("#closeDetail").addEventListener("click", () => {
  $("#detail").classList.add("hidden");
  document.querySelectorAll("#apBody tr").forEach((r) => r.classList.remove("active"));
});

// Initial scan (use cache for speed)
$("#fastScan").checked = true;
doScan();
