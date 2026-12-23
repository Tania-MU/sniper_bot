// sniper_bot on Cloudflare Workers — webhook version (no polling, no VM)
// Secret: TELEGRAM_BOT_TOKEN (wrangler secret put), WEBHOOK_SECRET optional
export default {
  async fetch(request, env) {
    if (request.method !== "POST") return new Response("sniper_bot webhook", { status: 200 });
    if (env.WEBHOOK_SECRET && request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== env.WEBHOOK_SECRET)
      return new Response("forbidden", { status: 403 });
    const update = await request.json().catch(() => null);
    const msg = update?.message;
    if (!msg?.chat?.id) return Response.json({ ok: true });
    const chatId = msg.chat.id;
    const text = (msg.text || "").trim();
    const send = (t) => fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text: t }),
    });
    if (text.startsWith("/start") || text.startsWith("/help")) {
      await send("Assalamu alaikum, NextiPress bot (Cloudflare Worker).\n/status - site check\n/ping - bot alive kina");
    } else if (text.startsWith("/ping")) {
      await send("pong, Cloudflare Worker theke.");
    } else if (text.startsWith("/status")) {
      const jobId = crypto.randomUUID().slice(0, 8);
      await send(`Job ${jobId}: checking https://nextipress.shop ...`);
      const t0 = Date.now();
      try {
        const r = await fetch("https://nextipress.shop", { headers: { "User-Agent": "NextiPressBot/1.0" } });
        await send(`Job ${jobId} done\nSite: https://nextipress.shop\nStatus: ${r.status}\nResponse time: ${((Date.now()-t0)/1000).toFixed(2)}s`);
      } catch (e) {
        await send(`Job ${jobId} failed: ${e.message}`);
      }
    } else {
      await send("Bujhlam na. /help dao.");
    }
    return Response.json({ ok: true });
  },
};
