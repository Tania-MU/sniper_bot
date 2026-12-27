/**
 * Minimal Telegram Bot API helper using native fetch.
 * Never logs bot tokens or user message content.
 */

export async function sendTelegramMessage(chatId, text, extra = {}) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) {
    throw new Error("Missing TELEGRAM_BOT_TOKEN");
  }

  const response = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      ...extra,
    }),
  });

  if (!response.ok) {
    throw new Error(`Telegram sendMessage failed with HTTP ${response.status}`);
  }

  const payload = await response.json();
  if (!payload.ok) {
    throw new Error(`Telegram API error: ${payload.description || "unknown"}`);
  }
  return payload.result;
}

/**
 * Sends a PNG screenshot buffer to Telegram for visual debugging.
 */
export async function sendTelegramPhoto(chatId, pngBuffer, caption = "") {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) {
    throw new Error("Missing TELEGRAM_BOT_TOKEN");
  }

  const form = new FormData();
  form.append("chat_id", String(chatId));
  if (caption) {
    form.append("caption", caption.slice(0, 1000));
  }
  form.append("photo", new Blob([pngBuffer], { type: "image/png" }), "debug.png");

  const response = await fetch(`https://api.telegram.org/bot${token}/sendPhoto`, {
    method: "POST",
    body: form,
  });

  if (!response.ok) {
    throw new Error(`Telegram sendPhoto failed with HTTP ${response.status}`);
  }
  const payload = await response.json();
  if (!payload.ok) {
    throw new Error(`Telegram sendPhoto API error: ${payload.description || "unknown"}`);
  }
  return payload.result;
}
