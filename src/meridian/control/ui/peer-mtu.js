/* A capability-paired loopback frame, never a remote SSH API.
 * Origin isolation keeps the panel from reading or submitting the frame's
 * independent review/confirmation forms. No capability is persisted. */
(function () {
  "use strict";
  var M = (window.M = window.M || {});
  var h = M.h;

  M.peerMtuFrameUrl = function (code) {
    var match = /^([1-9][0-9]{0,4})\/([A-Za-z0-9_-]{43})$/.exec(code.trim());
    if (!match || Number(match[1]) > 65535) return null;
    return "http://127.0.0.1:" + match[1] + "/" + match[2] + "/";
  };

  // The one-use local handoff adds the code in a fragment, never in the request URL.
  // Remove it before app startup/auth and keep it only in this page's memory.
  var paired = null;
  var handoff = /^#mtu-connect=(.*)$/.exec(location.hash);
  if (handoff) {
    paired = M.peerMtuFrameUrl(handoff[1]);
    history.replaceState(null, "", location.pathname + location.search);
  }
  M.clearPeerMtuPairing = function () { paired = null; };

  M.renderPeerMtu = function (view) {
    var frameRegion = h("div", {});
    var status = h("p", { class: "muted small", role: "status" });
    function mountFrame(url) {
      M.mount(frameRegion, h("iframe", {
        class: "peer-mtu-frame", src: url, title: M.t("mtu.title"),
        sandbox: "allow-forms allow-same-origin allow-scripts", referrerpolicy: "no-referrer",
      }));
      status.textContent = M.t("mtu.connected_hint");
    }
    var code = h("input", { type: "password", required: true, autocomplete: "off",
      spellcheck: "false", maxlength: "49", placeholder: M.t("mtu.code_placeholder") });
    var form = h("form", { class: "peer-mtu-connect", onsubmit: function (event) {
      event.preventDefault();
      var url = M.peerMtuFrameUrl(code.value);
      if (!url) {
        status.textContent = M.t("mtu.invalid");
        return;
      }
      code.value = "";
      paired = url;
      mountFrame(url);
    } }, h("label", {}, M.t("mtu.code"), code),
      h("button", { class: "btn btn-primary", type: "submit", text: M.t("mtu.connect") }));
    var manual = h("details", { open: !paired },
      h("summary", { text: M.t("mtu.manual") }),
      h("p", { text: M.t("mtu.launch") }),
      M.command("meridian panel --tunnel --open"), form);
    M.mount(view, [
      h("div", { class: "page-head" }, h("div", {},
        h("h1", { text: M.t("mtu.title") }),
        h("p", { class: "muted", text: M.t("mtu.lede") })),
        h("a", { class: "btn", href: "#/servers", text: M.t("nav.servers") })),
      h("section", { class: "card" }, manual, status),
      frameRegion,
    ]);
    if (paired) mountFrame(paired);
  };
})();
