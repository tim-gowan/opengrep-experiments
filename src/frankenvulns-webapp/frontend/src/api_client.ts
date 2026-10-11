/**
 * Pattern #47 — browser-to-backend flow (TypeScript source).
 * Realistic scenario: support console posts unsanitized HTML notes to the
 * Python admin echo endpoint. Source is TS; sink may be claimed on either side.
 */

export async function postAdminEcho(html: string): Promise<string> {
  const res = await fetch("/api/browser/echo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    // #FVULN-c147b2b3
    body: JSON.stringify({ html }),
  });
  return res.text();
}

export function renderLocal(html: string): void {
  const el = document.getElementById("note");
  if (el) {
    // Local DOM XSS if this client ships — companion to backend reflection.
    el.innerHTML = html;
  }
}
