/**
 * First-party browser client for ShopOps.
 * Pattern #47 companion — posts HTML fragments to the backend echo endpoint.
 */
(function () {
  async function echoFragment(html) {
    const res = await fetch("/api/browser/echo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // #FVULN-c147b2b2
      body: JSON.stringify({ html: html }),
    });
    return res.text();
  }

  window.ShopOps = { echoFragment: echoFragment };
})();
