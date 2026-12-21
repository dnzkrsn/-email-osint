(() => {
  const KEY = "krypton_sentinel_consent";
  const IDKEY = "krypton_sentinel_id";
  const banner = document.getElementById("sentinel-consent");
  if (!banner) return;
  const consent = localStorage.getItem(KEY);
  if (consent !== "accepted" && consent !== "rejected") banner.hidden = false;
  const getId = () => {
    let id = localStorage.getItem(IDKEY);
    const created = Number(localStorage.getItem(IDKEY + "_created") || 0);
    if (created && Date.now() - created > 30 * 24 * 60 * 60 * 1000) { localStorage.removeItem(IDKEY); localStorage.removeItem(IDKEY + "_created"); id = null; }
    if (!id) {
      id = (crypto.randomUUID ? crypto.randomUUID() : ([1e7]+-1e3+-4e3+-8e3+-1e11).replace(/[018]/g,c=>(c^crypto.getRandomValues(new Uint8Array(1))[0]&15>>c/4).toString(16))).replace(/-/g,"");
      localStorage.setItem(IDKEY,id);
      localStorage.setItem(IDKEY + "_created", String(Date.now()));
    }
    return id;
  };
  async function send() {
    if (localStorage.getItem(KEY) !== "accepted") return;
    try {
      await fetch("/api/visitor", {
        method:"POST", headers:{"Content-Type":"application/json"},
        body:JSON.stringify({session_id:getId(),page:location.pathname,referrer:document.referrer||""}),
        keepalive:true
      });
    } catch (_) {}
  }
  document.getElementById("sentinel-accept")?.addEventListener("click", () => {
    localStorage.setItem(KEY,"accepted"); banner.hidden=true; send(); setInterval(send,30000);
  });
  document.getElementById("sentinel-reject")?.addEventListener("click", () => {
    localStorage.setItem(KEY,"rejected"); banner.hidden=true;
    localStorage.removeItem(IDKEY);
    localStorage.removeItem(IDKEY + "_created");
  });
  if (consent === "accepted") {
    send();
    setInterval(send,30000);
  }
})();