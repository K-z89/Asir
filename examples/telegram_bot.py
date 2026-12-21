"""Protected Telegram bot with python-telegram-bot v20+.

    pip install python-telegram-bot
    export BOT_TOKEN=123:abc        # never hard-code it
    python examples/telegram_bot.py
"""
import logging
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from telegram.ext import Application, CommandHandler, MessageHandler, filters

from asir import BudgetExceeded, CircuitOpen, Config, Asir, estimate_tokens, install_redaction
from asir.telegram import install

install_redaction()                       # keep the bot token out of logs
logging.basicConfig(level=logging.INFO)

guard = Asir(Config.from_env())          # ASIR_USER_DAILY_TOKENS=20000 ... (see README)


async def fake_llm(prompt: str):          # replace with your real (paid) API call
    return {"text": f"echo: {prompt}", "tokens": estimate_tokens(prompt) * 2}


async def on_text(update, context):
    user_id = update.effective_user.id
    prompt = update.message.text
    try:
        result = await guard.run(user_id, fake_llm, prompt,
                                 est_tokens=estimate_tokens(prompt) * 2,
                                 usage=lambda r: r["tokens"])
        await guard.upstream.call(update.message.reply_text, result["text"],
                                  target=update.effective_chat.id)
    except BudgetExceeded:
        await update.message.reply_text("📊 سهمیه‌ی امروزت تموم شده.")
    except CircuitOpen:
        await update.message.reply_text("🛠 سرویس موقتاً در دسترس نیست.")


async def on_start(update, context):
    await update.message.reply_text("سلام! 👋")


def main():
    app = Application.builder().token(os.environ["BOT_TOKEN"]).build()
    install(app, guard)                   # <-- the one line that protects every handler
    app.add_handler(CommandHandler("start", on_start))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.run_polling()


if __name__ == "__main__":
    main()
