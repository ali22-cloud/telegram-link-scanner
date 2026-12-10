import base64
import logging
import os
import re
from typing import Optional

import requests
from dotenv import load_dotenv
from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

load_dotenv()

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
GOOGLE_SAFE_BROWSING_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY")

URL_REGEX = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)


def extract_urls(text: str) -> list[str]:
    """Extract and normalize URLs from incoming message text."""
    raw_urls = URL_REGEX.findall(text)
    normalized = []
    for url in raw_urls:
        clean_url = url.rstrip(".,;:!?)")
        if clean_url.lower().startswith("www."):
            clean_url = f"http://{clean_url}"
        if clean_url not in normalized:
            normalized.append(clean_url)
    return normalized


def check_virustotal(url: str) -> str:
    """Query VirusTotal v3 API for URL reputation."""
    if not VIRUSTOTAL_API_KEY:
        return "VirusTotal: API key not configured."

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        response = requests.get(endpoint, headers=headers, timeout=15)
        if response.status_code == 404:
            submit_resp = requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=15,
            )
            if submit_resp.status_code in (200, 201):
                return "VirusTotal: URL submitted for fresh analysis. Try again shortly."
            return "VirusTotal: Unable to submit URL for scanning."

        response.raise_for_status()
        stats = (
            response.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + harmless + undetected

        if malicious > 0 or suspicious > 0:
            return (
                f"VirusTotal: FLAGGED ({malicious} malicious, "
                f"{suspicious} suspicious out of {total} engines)"
            )
        return f"VirusTotal: Clean (0/{total} engines flagged)"
    except requests.RequestException as exc:
        logger.error("VirusTotal request failed: %s", exc)
        return "VirusTotal: Error contacting service."


def check_google_safe_browsing(url: str) -> str:
    """Query Google Safe Browsing v4 API for threat matches."""
    if not GOOGLE_SAFE_BROWSING_KEY:
        return "Google Safe Browsing: API key not configured."

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={GOOGLE_SAFE_BROWSING_KEY}"
    )
    payload = {
        "client": {
            "clientId": "telegram-link-scanner",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        response = requests.post(endpoint, json=payload, timeout=15)
        response.raise_for_status()
        matches = response.json().get("matches", [])
        if matches:
            threat_types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
            return f"Google Safe Browsing: THREAT DETECTED ({', '.join(threat_types)})"
        return "Google Safe Browsing: Clean (No threats matched)"
    except requests.RequestException as exc:
        logger.error("Google Safe Browsing request failed: %s", exc)
        return "Google Safe Browsing: Error contacting service."


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    await update.message.reply_text(
        "Send any message containing a URL and I will scan it using "
        "VirusTotal and Google Safe Browsing."
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    await update.message.reply_text(
        "Usage:\n"
        "1. Paste any link (http:// or https://) in this chat.\n"
        "2. The bot checks the URL against VirusTotal and Google Safe Browsing.\n"
        "3. Review the security verdict before opening the link."
    )


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.message.text:
        return

    urls = extract_urls(update.message.text)
    if not urls:
        return

    for url in urls[:5]:
        status_msg = await update.message.reply_text(f"Scanning URL:\n{url}")
        vt_result = check_virustotal(url)
        gsb_result = check_google_safe_browsing(url)

        is_unsafe = "FLAGGED" in vt_result or "THREAT DETECTED" in gsb_result
        verdict = "WARNING: Potentially unsafe link." if is_unsafe else "SAFE: No threats detected."

        report = (
            f"{verdict}\n\n"
            f"Target: {url}\n"
            f"- {vt_result}\n"
            f"- {gsb_result}"
        )
        await status_msg.edit_text(report)


def main() -> None:
    if not TELEGRAM_BOT_TOKEN:
        raise ValueError("Missing TELEGRAM_BOT_TOKEN environment variable.")

    application = Application.builder().token(TELEGRAM_BOT_TOKEN).build()
    application.add_handler(CommandHandler("start", start_command))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(
        MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message)
    )

    logger.info("Telegram Link Scanner bot started.")
    application.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
