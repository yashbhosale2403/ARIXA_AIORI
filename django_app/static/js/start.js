/* ARIXA start page: upload log files, analyse them, then open the case dashboard. */
(function () {
  "use strict";
  const form = document.getElementById("start-upload");
  const input = document.getElementById("start-files");
  const drop = document.getElementById("drop");
  const sub = document.getElementById("drop-sub");
  const btn = document.getElementById("start-analyse");
  const msg = document.getElementById("start-msg");

  function picked() {
    const n = input.files.length;
    sub.textContent = n ? [...input.files].map((f) => f.name).join(", ") : "or drag them here";
    btn.disabled = !n;
  }
  input.addEventListener("change", picked);
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => {
    if (!e.dataTransfer.files.length) return;
    input.files = e.dataTransfer.files;
    picked();
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!input.files.length) return;
    btn.disabled = true;
    msg.className = "start-msg";
    msg.textContent = `Sealing and analysing ${input.files.length} file${input.files.length > 1 ? "s" : ""}…`;
    try {
      const r = await fetch("/api/ingest/", { method: "POST", body: new FormData(form) });
      if (r.status === 401) { location.href = "/login/?next=/start/"; return; }
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.success) throw new Error(d.error || `HTTP ${r.status}`);
      msg.textContent = "Done. Opening the case dashboard…";
      location.href = "/";
    } catch (err) {
      msg.className = "start-msg bad";
      msg.textContent = "Could not analyse: " + err.message;
      btn.disabled = false;
    }
  });
})();
