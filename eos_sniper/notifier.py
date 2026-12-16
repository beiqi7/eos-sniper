"""Webhook and Telegram notifications with secret-safe error logging."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

from .config import collect_secrets, redact_text, validate_webhook_url

LOG = logging.getLogger("eos-sniper")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects on POST notifications to prevent downgrade or SSRF redirect leaks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect blocked ({code} {msg})",
            headers,
            fp,
        )


class Notifier:
    """Sends alerts to generic webhooks and/or Telegram Bot API."""

    def __init__(self, cfg: dict[str, Any], dry_run: bool = False) -> None:
        self.cfg = cfg
        self.dry_run = dry_run
        # Full secret set (including root_password & base64 variants) for log/error redaction.
        self._secrets = collect_secrets(cfg, include_root_password=True)
        # Credential-only set (excluding root_password) for outbound alert scrubbing so
        # intentional success notifications keep root_password while API errors never leak secrets.
        self._outbound_secrets = collect_secrets(cfg, include_root_password=False)
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def send(self, text: str, force: bool = False) -> None:
        if self.dry_run and not force:
            LOG.info("[DRY-RUN] Notification suppressed: %s", redact_text(text.replace("\n", " | "), self._secrets))
            return

        outbound_text = redact_text(text, self._outbound_secrets)
        notif = self.cfg.get("notifications") or {}

        # 1. Generic webhook (Discord / Slack / custom)
        url = (notif.get("webhook_url") or "").strip()
        if url:
            url_err, _ = validate_webhook_url(url)
            if url_err:
                LOG.warning("Webhook notification skipped: %s", redact_text(url_err, self._secrets))
            else:
                try:
                    payload = json.dumps({"content": outbound_text, "text": outbound_text}).encode("utf-8")
                    req = urllib.request.Request(
                        url,
                        data=payload,
                        headers={"Content-Type": "application/json", "User-Agent": "eos-sniper/1.0"},
                        method="POST",
                    )
                    with self._opener.open(req, timeout=10) as resp:
                        LOG.info("Webhook notified (HTTP %s)", resp.status)
                except Exception as exc:
                    LOG.warning("Webhook notification failed: %s", redact_text(str(exc), self._secrets))

        # 2. Telegram Bot API
        tg_token = (notif.get("telegram_bot_token") or "").strip()
        tg_chat_id = str(notif.get("telegram_chat_id") or "").strip()
        if tg_token and tg_chat_id:
            if any(ch in tg_token for ch in "/?# \t\r\n"):
                LOG.warning("Telegram notification skipped: invalid telegram_bot_token format")
                return
            try:
                tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                payload = json.dumps(
                    {
                        "chat_id": tg_chat_id,
                        "text": outbound_text,
                        "disable_web_page_preview": True,
                    }
                ).encode("utf-8")
                req = urllib.request.Request(
                    tg_url,
                    data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "eos-sniper/1.0"},
                    method="POST",
                )
                with self._opener.open(req, timeout=15) as resp:
                    LOG.info("Telegram notified (HTTP %s)", resp.status)
            except Exception as exc:
                LOG.warning("Telegram notification failed: %s", redact_text(str(exc), self._secrets))
