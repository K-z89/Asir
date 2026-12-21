"""python-telegram-bot (v20+) adapter. One call protects every handler."""
from __future__ import annotations

import math
from typing import Dict, Optional

from .guard import Asir

DEFAULT_MESSAGES: Dict[str, str] = {
    "rate_limited": "⏳ آروم‌تر! {secs} ثانیه دیگه دوباره امتحان کن.",
    "duplicate": "♻️ این پیام رو چند بار فرستادی؛ کمی صبر کن.",
    "too_long": "✂️ پیامت خیلی بلنده.",
    "banned": "🚫 به‌خاطر ارسال بیش‌ازحد پیام، تا {mins} دقیقه محدود شدی.",
    "spam": "🚫 پیام شبیه اسپم بود.",
    "jailbreak": "🛡 این پیام شبیه تلاش برای دور زدن محدودیت‌های هوش مصنوعی بود و رد شد.",
    "robotic": "🤖 خیلی منظم و سریع پیام می‌دی؛ کمی صبر کن.",
    "challenge_failed": "❌ جواب اشتباه بود؛ دوباره امتحان کن.",
    "verified": "✅ تأیید شد! حالا می‌تونی ادامه بدی.",
    "overloaded": "🛠 الان شلوغه؛ چند لحظه بعد امتحان کن.",
    "user_budget": "📊 سهمیه‌ی امروزت تموم شده؛ فردا دوباره بیا.",
    "global_budget": "📊 ظرفیت امروز سرویس پر شده؛ بعداً امتحان کن.",
}


def install(app, guard: Asir, *, notify: bool = True,
            messages: Optional[Dict[str, str]] = None, cost: int = 0) -> None:
    """Attach Asir as the very first handler (group -1).

    Blocked updates never reach your handlers, so they cost you nothing:
    no handler code, no database, no LLM call.
    """
    from telegram import Update
    from telegram.ext import ApplicationHandlerStop, TypeHandler

    texts = {**DEFAULT_MESSAGES, **(messages or {})}

    async def gate(update, context):
        uid = getattr(update, "update_id", None)
        if uid is not None and guard.dedupe.seen(uid):     # webhook retry / replay
            raise ApplicationHandlerStop
        user = update.effective_user
        if user is None:          # channel posts, polls... nothing to rate-limit by user
            return
        msg = update.effective_message
        text = getattr(msg, "text", None) or getattr(msg, "caption", None)
        verdict = guard.check(user.id, text=text, cost=cost)
        if verdict:
            return
        if notify and verdict.notify and msg is not None and \
                (verdict.reason in texts or verdict.challenge):
            body = verdict.challenge or texts[verdict.reason].format(
                secs=max(1, math.ceil(verdict.retry_after)),
                mins=max(1, math.ceil(verdict.retry_after / 60)),
            )
            try:
                await guard.upstream.call(msg.reply_text, body, target=update.effective_chat.id)
            except Exception:
                pass
        raise ApplicationHandlerStop

    app.add_handler(TypeHandler(Update, gate), group=-1)
