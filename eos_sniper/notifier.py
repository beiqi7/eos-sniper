"""Webhook and Telegram notifications with secret-safe error logging."""

from __future__ import annotations

import json
import logging
import urllib.request
from typing import Any

from .config import collect_secrets, redact_text

LOG = logging.getLogger("eos-sniper")


class Notifier:
    """Sends alerts to generic webhooks and/or Telegram Bot API."""

    def __init__(self, cfg: dict[str, Any], dry_run: bool = False) -> None:
        self.cfg = cfg
        self.dry_run = dry_run
        self._secrets = collect_secrets(cfg)

    def send(self, text: str, force: bool = False) -> None:
        if self.dry_run and not force:
            LOG.info("[DRY-RUN] Notification suppressed: %s", redact_text(text.replace("\n", " | "), self._secrets))
            return

        notif = self.cfg.get("notifications") or {}

        # 1. Generic webhook (Discord / Slack / custom)
        url = (notif.get("webhook_url") or "").strip()
        if url:
            try:
                payload = json.dumps({"content": text, "text": text}).encode("utf-8")
                req = urllib.request.Request(
                    url,
                    data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "eos-sniper/1.0"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    LOG.info("Webhook notified (HTTP %s)", resp.status)
            except Exception as exc:
                LOG.warning("Webhook notification failed: %s", redact_text(str(exc), self._secrets))

        # 2. Telegram Bot API
        tg_token = (notif.get("telegram_bot_token") or "").strip()
        tg_chat_id = str(notif.get("telegram_chat_id") or "").strip()
        if tg_token and tg_chat_id:
            try:
                tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                payload = json.dumps(
                    {
                        "chat_id": tg_chat_id,
                        "text": text,
                        "disable_web_page_preview": True,
                    }
                ).encode("utf-8")
                req = urllib.request.Request(
                    tg_url,
                    data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "eos-sniper/1.0"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    LOG.info("Telegram notified (HTTP %s)", resp.status)
            except Exception as exc:
                LOG.warning("Telegram notification failed: %s", redact_text(str(exc), self._secrets))
