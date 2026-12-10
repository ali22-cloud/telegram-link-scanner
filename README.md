# Telegram Malicious Link Scanner

An open-source Python Telegram bot that automatically extracts URLs from messages and scans them for phishing and malware threats using **VirusTotal** and **Google Safe Browsing** APIs.

## Features
- **Dual-Engine Threat Intelligence:** Cross-checks URLs against both VirusTotal (v3) and Google Safe Browsing (v4).
- **Automatic URL Extraction:** Detects and normalizes multiple links inside incoming messages.
- **Clear Security Verdicts:** Returns human-readable risk summaries directly in Telegram before users click suspicious links.
- **Privacy-First & Self-Hosted:** Uses environment variables (`.env`) with zero external database or user tracking.

## Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/ali22-cloud/telegram-link-scanner.git
   cd telegram-link-scanner
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment variables:**
   Copy `.env.example` to `.env` and add your API keys:
   ```bash
   cp .env.example .env
   ```

4. **Run the bot:**
   ```bash
   python main.py
   ```

## Roadmap
- [ ] Add automated `pytest` unit and mocked API integration tests
- [ ] Add caching layer to prevent redundant API calls for repeated URLs
- [ ] Support group chat moderation commands and domain/IP reputation lookups
- [ ] Add Dockerfile for containerized deployment

## License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
