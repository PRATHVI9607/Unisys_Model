// Token box, approve, reject and kill switch buttons. The admin token is typed by the operator, checked
// against the server, kept in sessionStorage for this tab only once accepted, and sent only as an
// Authorization header. All output uses textContent.
(function () {
  "use strict";
  var KEY = "kubeheal-admin-token";
  var input = document.getElementById("admin-token");
  var form = document.getElementById("admin-form");
  var forget = document.getElementById("admin-forget");
  var state = document.getElementById("admin-state");
  var out = document.getElementById("admin-result");

  function saved() {
    try { return sessionStorage.getItem(KEY) || ""; } catch (e) { return ""; }
  }
  function store(value) {
    try {
      if (value) { sessionStorage.setItem(KEY, value); } else { sessionStorage.removeItem(KEY); }
    } catch (e) { /* storage blocked: the typed value is still used */ }
  }
  // A freshly typed value wins over the saved one.
  function token() { return ((input && input.value) || "").trim() || saved(); }

  function say(text) { if (out) { out.textContent = text; } }
  function showState(text, kind) {
    if (state) { state.textContent = text; state.className = kind || "hint"; }
  }

  function post(path, t, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Authorization": "Bearer " + t, "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { return { ok: r.ok, status: r.status, body: j }; });
    });
  }

  function failure(res) {
    return "Failed (" + res.status + "): " + (typeof res.body.detail === "string" ? res.body.detail : "see server log");
  }

  function verify(t) {
    showState("Checking token...");
    post("/api/admin/verify", t).then(function (res) {
      if (res.ok) {
        store(t);
        if (input) { input.value = ""; input.placeholder = "token saved for this tab"; }
        showState("Token accepted. Signed in as " + res.body.actor + ".", "ok");
      } else {
        if (res.status === 403 && saved() === t) { store(""); }
        showState(res.status === 403 ? "Token rejected: it does not match the dashboard's admin token." : failure(res), "warn");
      }
    }).catch(function () {
      showState("Could not check the token. Check the connection, and that the token has no unusual characters.", "warn");
    });
  }

  if (form) {
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var t = token();
      if (!t) { showState("Enter the admin token first.", "warn"); return; }
      verify(t);
    });
    if (saved()) { verify(saved()); }
  }
  if (forget) {
    forget.addEventListener("click", function () {
      store("");
      if (input) { input.value = ""; input.placeholder = "admin token"; }
      say("");
      showState("Token removed from this tab.");
    });
  }

  function call(path, body) {
    var t = token();
    if (!t) { say("Enter the admin token first."); return; }
    say("Working...");
    post(path, t, body).then(function (res) {
      if (res.ok) {
        store(t);
        // A dry run changed nothing: keep the message on screen instead of reloading.
        if (res.body.status === "dry_run_approved") {
          say("Dry run only: the kill switch is not in enforce mode, so nothing changes in the cluster and " +
              "the incident stays pending. Switch to enforce on the Approvals page, then approve again.");
          return;
        }
        say(typeof res.body.message === "string" ? res.body.message : "Done: " + (res.body.status || "ok"));
        if (res.body.status !== "dry_run") { setTimeout(function () { window.location.reload(); }, 600); }
      } else {
        say(failure(res));
      }
    }).catch(function () { say("Request failed."); });
  }

  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("button[data-action]");
    if (!b) { return; }
    var action = b.getAttribute("data-action");
    if (action === "mode") {
      call("/api/kill-switch", { mode: b.getAttribute("data-mode") });
    } else if (action === "baseline-approve" || action === "baseline-reject") {
      var reason = document.getElementById("baseline-reason");
      call("/api/baseline-candidates/" + encodeURIComponent(b.getAttribute("data-namespace")) + "/" +
           encodeURIComponent(b.getAttribute("data-deployment")) + "/" + action.replace("baseline-", ""),
           { candidate_id: b.getAttribute("data-candidate"), reason: reason ? reason.value : "" });
    } else if (action === "approve" || action === "reject") {
      call("/api/approvals/" + encodeURIComponent(b.getAttribute("data-incident")) + "/" + action, {});
    } else if (action === "snapshot-freeze-release") {
      var reason = document.getElementById("snapshot-freeze-reason");
      var force = document.getElementById("snapshot-freeze-force");
      call("/api/incidents/" + encodeURIComponent(b.getAttribute("data-incident")) + "/release-snapshot-freeze",
           { reason: reason ? reason.value : "", force: !!(force && force.checked) });
    }
  });
})();
