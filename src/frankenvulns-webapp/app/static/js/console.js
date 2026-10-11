(function () {
  function panel(el) {
    return el.closest(".panel");
  }

  function field(p, name) {
    var node = p.querySelector('[data-field="' + name + '"]');
    return node ? node.value : "";
  }

  function show(p, value, isHtml) {
    var out = p.querySelector("[data-out]");
    if (!out) return;
    out.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
    if (isHtml && typeof value === "string") {
      out.innerHTML = "";
      out.textContent = value;
    }
  }

  async function postJson(url, body) {
    var res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    var text = await res.text();
    try {
      return { ok: res.ok, data: JSON.parse(text) };
    } catch (e) {
      return { ok: res.ok, data: text };
    }
  }

  var lastNoteId = "";

  document.addEventListener("click", async function (ev) {
    var btn = ev.target.closest("[data-action]");
    if (!btn) return;
    var p = panel(btn);
    if (!p) return;
    var action = btn.getAttribute("data-action");
    try {
      if (action === "orders") {
        show(p, (await postJson("/api/orders/lookup", { order_ref: field(p, "order_ref") })).data);
      } else if (action === "finance") {
        show(p, (await postJson("/api/reports/finance", { filter: field(p, "filter") })).data);
      } else if (action === "note-store") {
        var stored = await postJson("/api/notes", {
          title: field(p, "title"),
          body: field(p, "body"),
        });
        lastNoteId = stored.data && stored.data.id ? stored.data.id : "";
        show(p, stored.data);
      } else if (action === "note-render") {
        if (!lastNoteId) {
          show(p, "Store a note first.");
          return;
        }
        var rendered = await fetch("/api/notes/" + lastNoteId + "/render", { method: "POST" });
        show(p, await rendered.text(), true);
      } else if (action === "echo") {
        if (window.ShopOps && window.ShopOps.echoFragment) {
          show(p, await window.ShopOps.echoFragment(field(p, "html")), true);
        } else {
          var echo = await postJson("/api/browser/echo", { html: field(p, "html") });
          show(p, echo.data, true);
        }
      } else if (action === "export") {
        show(
          p,
          (
            await postJson("/api/exports/run", {
              format: field(p, "format"),
              path: field(p, "path"),
            })
          ).data
        );
      } else if (action === "plugins") {
        show(
          p,
          (
            await postJson("/api/plugins/invoke", {
              handler: field(p, "handler"),
              arg: field(p, "arg"),
            })
          ).data
        );
      } else if (action === "jobs") {
        show(p, (await postJson("/api/jobs/enqueue", { cmd: field(p, "cmd") })).data);
      }
    } catch (err) {
      show(p, String(err));
    }
  });
})();
