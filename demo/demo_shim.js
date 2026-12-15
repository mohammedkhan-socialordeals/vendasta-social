// DEMO ONLY. Replaces the local server with an in-browser fake so people can try the screens.
// Nothing here talks to Vendasta, stores anything outside this tab, or accepts a real key.
(function () {
  "use strict";
  const CAPS = ["read", "drafts", "scheduling", "images", "email"];
  const ALL_ON = {read: true, drafts: true, scheduling: true, images: true, email: false};
  const state = {
    key: false,
    clients: [{slug: "demo-dental", name: "Demo Dental", account: "AG-DEMO000001", enabled: Object.assign({}, ALL_ON)}],
    profiles: {}, posts: {}, activity: [], images: 0,
  };
  const CHANNELS = [
    {ssid: "FBP-demo001", serviceType: "facebook", name: "Demo Dental Facebook"},
    {ssid: "LIC-demo002", serviceType: "linkedin", name: "Demo Dental LinkedIn"},
    {ssid: "IGB-demo003", serviceType: "instagram", name: "Demo Dental Instagram"},
  ];
  class DemoError extends Error {}
  const fail = m => { throw new DemoError(m); };
  const log = (op, account, extra) => state.activity.unshift(Object.assign({ts: new Date().toISOString(), actor: "demo", operation: op, account: account || ""}, extra || {}));
  const client = slug => state.clients.find(c => c.slug === slug) || fail("No client folder for '" + slug + "'.");
  const need = (c, cap) => { if (!c.enabled[cap]) fail("'" + cap + "' is OFF for client '" + c.slug + "'."); };
  const str = (d, k, max) => { const v = d[k]; if (typeof v !== "string" || v.length > max) fail("'" + k + "' is missing or too long."); return v; };
  const NAME = /^[a-z0-9][a-z0-9_-]{1,60}$/, SLUG = /^[a-z0-9][a-z0-9-]{1,48}$/, AG = /^AG-[A-Z0-9]{6,20}$/;
  const TAG = /^#[A-Za-z0-9_]{2,60}$/, WHO = /^[A-Za-z0-9][A-Za-z0-9 ._@'\-]{1,79}$/;
  const SVG = "data:image/svg+xml;utf8," + encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' width='320' height='200'><rect width='320' height='200' fill='#c9d3ff'/><text x='160' y='105' font-size='20' text-anchor='middle' fill='#3b4fd8' font-family='sans-serif'>Demo image</text></svg>");

  function status() {
    return {version: "demo", caps: CAPS, kill_switch: false,
      key: state.key ? {configured: true, kid: "demo", alg: "RS256", source: "demo (nothing stored)"} : {configured: false, problem: "No key added yet. In this demo, pick any small non-secret file."},
      clients: state.clients.map(c => ({slug: c.slug, name: c.name, account: c.account, enabled: c.enabled}))};
  }
  function key(d) {
    const raw = str(d, "json", 20000);
    if (/PRIVATE KEY|private_key|partner-service-account|"type"\s*:\s*"service_account"/i.test(raw)) fail("This is a DEMO page. Never upload a real key here. Nothing was kept.");
    state.key = true; return status();
  }
  function createClient(d) {
    const slug = str(d, "slug", 49), ag = str(d, "account_group_id", 30), name = str(d, "name", 80) || "Client";
    if (!SLUG.test(slug)) fail("Client slug must be lowercase letters, numbers and hyphens (2-49 chars).");
    if (!AG.test(ag)) fail("account_group_id must look like AG-XXXXXXXXXX.");
    if (state.clients.some(c => c.slug === slug || c.account === ag)) fail("That client or account already exists.");
    state.clients.push({slug, name, account: ag, enabled: Object.assign({}, ALL_ON)});
    log("client-created", ag); return status();
  }
  function read(d) {
    const c = client(d.client); need(c, "read"); log(d.what, c.account, {status: 200});
    if (d.what === "channels") return {result: {services: CHANNELS}, channels: CHANNELS.map(x => ({ssid: x.ssid, type: x.serviceType, name: x.name}))};
    return {result: {items: []}};
  }
  function postSave(d) {
    const c = client(d.client), name = str(d, "name", 61), text = str(d, "text", 5000);
    if (!NAME.test(name)) fail("Names must be lowercase letters, numbers, hyphens or underscores (2-61 chars).");
    const key = c.slug + "/" + name; if (state.posts[key] && state.posts[key].sent) fail("That post was already sent for scheduling. Use a new name.");
    if (!text.trim()) fail("Post text must be 1-5000 characters.");
    const ch = d.channels, media = d.media_urls || [];
    if (!Array.isArray(ch) || !ch.length || ch.length > 10) fail("channels must be a list of 1-10 channel ids (ssid).");
    for (const x of ch) if (!CHANNELS.some(k => k.ssid === x)) fail("Bad channel id: " + String(x).slice(0, 40));
    for (const m of media) if (!/^https:\/\//.test(m) && !/^data:image\//.test(m)) fail("Media URLs must be https links with a normal host name.");
    state.posts[key] = {name, text, channels: ch, media_urls: media, sent: false}; return {saved: name, sha256: "demo0000demo0000"};
  }
  function postList(d) {
    const c = client(d.client);
    return {posts: Object.entries(state.posts).filter(([k]) => k.startsWith(c.slug + "/")).map(([, p]) => ({name: p.name, status: p.sent ? "scheduled" : "saved", text: p.text, channels: p.channels, media_urls: p.media_urls}))};
  }
  function profile(d) { client(d.client); return {profile: state.profiles[d.client] || null}; }
  function profileSave(d) {
    client(d.client); const p = d.profile || fail("Profile is missing.");
    for (const k of ["hashtags_always", "hashtags_never"]) for (const t of (p[k] || [])) if (!TAG.test(t)) fail("'" + String(t).slice(0, 30) + "' is not a valid hashtag (letters, numbers, underscore, starts with #).");
    state.profiles[d.client] = p; log("profile-saved", ""); return {profile: p};
  }
  function itemPreview(c, p, extra) {
    return JSON.stringify({accountGroupId: c.account, userId: "<service-account-user-id>", items: [Object.assign({type: "SOCIAL_CONTENT_TYPE_SOCIAL_POST", text: p.text, ssidTypes: p.channels.map(s => ({ssid: s}))}, extra)]}, null, 2);
  }
  function draft(d) {
    const c = client(d.client); need(c, "drafts"); const p = state.posts[c.slug + "/" + d.post] || fail("Save the post first.");
    if (d.live !== true) { log("draft-create", c.account, {dry_run: true}); return {live: false, log: ["[DEMO DRY-RUN] POST https://prod.apigateway.co/grpc/v1/social-content/create\n  (nothing is sent in this demo)\n  body: " + itemPreview(c, p, {mode: "PUBLISH_MODE_SAVE_DRAFT"})], result: {dry_run: true}}; }
    if (d.typed !== c.slug) fail("Not confirmed. Nothing was sent.");
    log("draft-create", c.account, {status: 200}); return {live: true, log: [], result: {ok: true, read_back_found: true, results: [{status: "success", errorMessage: ""}]}};
  }
  function schedule(d) {
    const c = client(d.client); need(c, "scheduling"); const p = state.posts[c.slug + "/" + d.post] || fail("Save the post first.");
    const who = str(d, "approved_by", 80); if (!WHO.test(who)) fail("approved_by is required: the name of the person who approved this exact post.");
    const when = new Date(d.at); if (isNaN(when)) fail("Pick a valid date and time.");
    const mins = (when - Date.now()) / 60000;
    if (mins < 15) fail("Schedule time must be at least 15 minutes from now.");
    if (mins > 180 * 1440) fail("Schedule time is more than 180 days away. Check the date.");
    if (d.live !== true) { log("schedule", c.account, {dry_run: true}); return {live: false, log: ["[DEMO DRY-RUN] POST https://prod.apigateway.co/grpc/v1/social-content/create\n  (nothing is sent in this demo)\n  body: " + itemPreview(c, p, {mode: "PUBLISH_MODE_SCHEDULE", scheduleAt: when.toISOString()})], result: {dry_run: true}}; }
    if (d.typed !== p.name) fail("Not confirmed. Nothing was sent.");
    p.sent = true; log("schedule", c.account, {status: 200});
    return {live: true, log: [], result: {ok: true, read_back_found: true, receipt: p.name + ".receipt.json"}};
  }
  function image(d) {
    const c = client(d.client); need(c, "images"); const prompt = str(d, "prompt", 2000);
    if (!prompt.trim()) fail("Prompt must be 1-2000 characters.");
    if (d.live !== true) return {live: false, log: ["[DEMO DRY-RUN] POST https://social-posts-prod.apigateway.co/socialposts.v2.SocialPostsV2/CreateImages\n  (nothing is sent in this demo)"], result: {dry_run: true}};
    if (d.typed !== c.slug) fail("Not confirmed. Nothing was sent.");
    state.images += 1; log("image-generate", c.account, {status: 200});
    return {live: true, log: [], result: {createdId: "demo" + state.images, urls: [SVG], images_used_today: state.images}};
  }
  function batch(d) {
    const c = client(d.client); const posts = d.posts;
    if (!Array.isArray(posts) || posts.length < 1 || posts.length > 62) fail("Add between 1 and 62 posts.");
    const id = str(d, "batch_id", 40), ch = d.channels;
    if (!Array.isArray(ch) || !ch.length) fail("channels must be a list of 1-10 channel ids (ssid).");
    const who = String(d.approved_by || "");
    if (posts.some(p => p.mode === "schedule") && !who.trim()) fail("Enter who approved these posts.");
    if (d.live === true && d.typed !== "SEND " + posts.length + " POSTS") fail("Not confirmed. Nothing was sent.");
    const results = posts.map((p, i) => {
      const name = id + "-" + String(i + 1).padStart(2, "0"), row = {name, mode: p.mode};
      try {
        if (p.mode === "draft") need(c, "drafts"); else { need(c, "scheduling"); if (!WHO.test(who)) fail("approved_by is required."); const m = (new Date(p.at) - Date.now()) / 60000; if (isNaN(m)) fail("Pick a valid date and time."); if (m < 15) fail("Schedule time must be at least 15 minutes from now."); if (m > 180 * 1440) fail("Schedule time is more than 180 days away. Check the date."); }
        if (!String(p.text || "").trim()) fail("Post text must be 1-5000 characters.");
        if (state.posts[c.slug + "/" + name] && state.posts[c.slug + "/" + name].sent) fail("That post was already sent for scheduling. Use a new name.");
        state.posts[c.slug + "/" + name] = {name, text: p.text, channels: ch, media_urls: p.media_urls || [], sent: d.live === true && p.mode === "schedule"};
        if (d.live === true) log(p.mode === "draft" ? "draft-create" : "schedule", c.account, {status: 200});
        return Object.assign(row, {ok: true, result: d.live === true ? {ok: true, read_back_found: true} : {dry_run: true}});
      } catch (e) { if (e instanceof DemoError) return Object.assign(row, {ok: false, error: e.message}); throw e; }
    });
    return {live: d.live === true, results, log: d.live === true ? [] : ["[DEMO DRY-RUN] " + results.length + " request(s) would be sent to Vendasta. Nothing is sent in this demo."]};
  }
  const routes = {batch, status, key, "client/create": createClient, read, "post/save": postSave, "post/list": postList, profile, "profile/save": profileSave, draft, schedule, image,
    activity: () => ({rows: state.activity.slice(0, 40)})};

  window.fetch = async function (url, opts) {
    const name = String(url).replace(/^\/api\//, "");
    let body = {}; try { body = JSON.parse((opts && opts.body) || "{}"); } catch (e) { /* ignore */ }
    await new Promise(r => setTimeout(r, 120));
    try {
      const fn = routes[name]; if (!fn) fail("Not found.");
      return new Response(JSON.stringify(fn(body)), {status: 200, headers: {"Content-Type": "application/json"}});
    } catch (e) {
      if (e instanceof DemoError) return new Response(JSON.stringify({error: e.message}), {status: 400, headers: {"Content-Type": "application/json"}});
      return new Response(JSON.stringify({error: "Unexpected demo error."}), {status: 500, headers: {"Content-Type": "application/json"}});
    }
  };
})();
