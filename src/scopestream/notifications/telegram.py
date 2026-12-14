from __future__ import annotations

import os

import httpx


class TelegramNotifier:
    def __init__(self, *, timeout: float = 10.0) -> None:
        self.token = os.environ.get("TELEGRAM_BOT_TOKEN")
        self.chat_id = os.environ.get("TELEGRAM_CHAT_ID")
        self.timeout = timeout

    async def send(self, message: str) -> bool:
        if not self.token or not self.chat_id:
            raise ValueError(
                "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required"
            )
        if len(message) > 4096:
            raise ValueError("Telegram message exceeds 4096 characters")
        url = f"https://api.telegram.org/bot{self.token}/sendMessage"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                url,
                json={"chat_id": self.chat_id, "text": message},
            )
        response.raise_for_status()
        return True
