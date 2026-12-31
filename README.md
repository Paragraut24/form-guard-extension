<p align="center"><img src="icons/icon128.png" width="84" alt="PhishGuard shield"></p>

# PhishGuard

**Chrome extension · Manifest V3 · v1.2.0**

PhishGuard checks the page you’re visiting and flags suspicious links and forms before you share information. Open the shield in Chrome’s toolbar to scan a page on demand, review its status or adjust how often you see warnings.

[Install](#install-in-chrome) · [Permissions](#what-the-extension-can-access) · [Security checklist](SECURITY_CHECKLIST.md)

## Install in Chrome

```bash
git clone https://github.com/Paragraut24/form-guard-extension.git
```

1. Open `chrome://extensions/` and enable **Developer mode**.
2. Select **Load unpacked** and choose the **form-guard-extension** folder containing [manifest.json](manifest.json).
3. Pin PhishGuard from Chrome’s Extensions menu. Open [example.org](https://example.org), click the shield and choose **Scan Current Page**.
4. Check **Current Page Status** in the popup. If you installed the extension with a tab already open, reload that tab first.

## When the shield speaks up

| Signal | What to do |
| --- | --- |
| A link is highlighted | Hover over it and compare the destination with the domain you expected. |
| A form triggers a warning | Pause before submitting. Open the service from a trusted bookmark and check where it asks you to sign in. |
| A block page appears | Close the tab and reach the site through a known address. |

A clean scan can miss new threats. Check the domain before entering passwords or payment details.

## Tune protection

Open **Settings** from the popup. Start with **Medium** sensitivity for warnings on suspicious sites. Choose **High** for more aggressive checks or **Low** to focus on confirmed threats. Select **Save Settings** after making changes.

For VirusTotal lookups, enter your own API key in Settings. Review **Privacy Mode** before scanning sensitive URLs. Addresses can contain private document IDs or sign-in tokens. Keep API keys out of commits and screenshots.

## What the extension can access

The [manifest](manifest.json) requests access to all sites, tabs and navigation events for page checks. It also requests local storage, notifications and clipboard read access. Review the [privacy policy source](privacy-policy.html) before enabling it in a daily browsing profile.

## Inside a scan

| Component | Responsibility |
| --- | --- |
| [Service worker](background/service-worker.js) | Coordinates background checks and messages from tabs. |
| [URL analyzer](background/ml-analyzer.js) | Evaluates URL features for phishing signals. |
| [Content script](content/content-script.js) | Checks links and forms inside the page. |
| [Popup](popup/popup.html) | Displays scan status, counters and quick actions. |

After editing the source, click **Reload** on the extension card and refresh your test page.

## Contributing

See [SECURITY_ANALYSIS.md](./SECURITY_ANALYSIS.md) for the complete enhancement roadmap.

---

## License

MIT — see [LICENSE](./LICENSE) for details

---

## Documentation

- [PHASE1_COMPLETE.md](./PHASE1_COMPLETE.md) — Security hardening implementation
- [PHASE2_COMPLETE.md](./PHASE2_COMPLETE.md) — Core functionality and ML integration
- [SECURITY_ANALYSIS.md](./SECURITY_ANALYSIS.md) — Deep security analysis and roadmap
- [SECURITY_CHECKLIST.md](./SECURITY_CHECKLIST.md) — Security audit checklist
