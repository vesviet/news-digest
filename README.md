# news-digest

Security and AI news bot for a homelab. It collects advisories and news, removes what was already sent, and posts to Telegram. It runs from systemd timers on one Ubuntu host as user `agybot`.

## Contents

| Path | Purpose |
|---|---|
| `news_bot.py` | Collectors, dedupe (SQLite), scoring, optional LLM summary, Telegram sender, source-health tracking |
| `backup_state.py` | Daily online backup of `state.db` (keeps the last 14) |
| `systemd/` | `news-alert`, `news-digest`, `news-backup` units and the `news-fail@` failure notifier |
| `.env.example` | Environment variable template (placeholders only) |

## Jobs

| Timer | Schedule | Command | LLM |
|---|---|---|---|
| `news-alert` | hourly at :07 | `news_bot.py --alert --send` | no |
| `news-digest` | 08:00 and 18:00 Asia/Ho_Chi_Minh | `news_bot.py --send` | yes (`agy`) |
| `news-backup` | 03:30 Asia/Ho_Chi_Minh | `backup_state.py` | no |

Jobs share a `flock` on `news/.lock`, so they never overlap. A failed job runs `news-fail@%n` and sends a Telegram notice.

## Sources

| Group | Source | Used by |
|---|---|---|
| KEV | CISA Known Exploited Vulnerabilities (last 3 days) | alert, digest |
| GHSA | GitHub Advisories, `critical`, reviewed | alert, digest |
| GHSA high | GitHub Advisories `high` for composer, npm, go, pip, actions (kept only if they match the watchlist) | digest |
| Repo advisories | n8n, vaultwarden, argo-cd, wg-easy, nginx-proxy-manager, nextcloud (max 3 per repo) | digest |
| Security RSS | The Hacker News, Krebs on Security, NCSC UK, Ubuntu USN (watchlist only, generic kernels), Kubernetes CVE feed, AWS Security Bulletins | alert (dedupe only), digest |
| Data breach RSS | Security Affairs, BleepingComputer, The Record, SecurityWeek, DataBreaches.net, Straits Times (Singapore). Only items stating 1 million or more records/people; big breaches from the general security feeds are moved here | alert, digest |
| AI RSS | OpenAI, Hugging Face, Google AI, Google DeepMind | digest |
| Enrichment | EPSS (FIRST.org), NVD CVSS | KEV items |

Items titled with "webinar" or "sponsored" are dropped. Official feeds are not removed by the vendor-based KEV dedupe.

## Runtime layout

| Item | Path |
|---|---|
| Code | `/home/agybot/news/` (owner `agybot`, mode 700) |
| State | `/home/agybot/news/state.db` |
| Backups | `/home/agybot/news/backup/state-YYYYmmdd-HHMMSS.db` |
| Environment | `/etc/news-bot.env` (see `.env.example`, not in git) |

## Deploy

```sh
sudo install -o agybot -g agybot -m 700 news_bot.py backup_state.py /home/agybot/news/
sudo install -m 644 systemd/* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now news-alert.timer news-digest.timer news-backup.timer
```

## Verify

Dry runs print the result, send nothing and write nothing:

```sh
sudo -u agybot -H bash -c 'cd /home/agybot/news && python3 news_bot.py --no-llm'
sudo -u agybot -H bash -c 'cd /home/agybot/news && python3 news_bot.py --alert'
systemctl list-timers 'news-*'
journalctl -u news-alert -u news-digest -n 40
```

The log line `per-feed: name=count, ...` shows how many items each RSS feed returned.

## Behaviour notes

- `--alert` sends new KEV items and critical GHSA items that match the watchlist. It never calls the LLM.
- The digest selects up to 8 KEV, 4 data breaches, 8 GHSA, 8 security items (max 4 from USN) and 3 AI items per source. The LLM output is accepted only if every URL comes from the collected data; otherwise a plain template is sent.
- Source health: each source's consecutive failures are stored in `source_health`. After 3 in a row one Telegram notice is sent per 24 hours; the counter resets on success. Dry runs do not update it.
- The unauthenticated GitHub API limit is 60 requests per hour; a digest uses about 12.

## Rollback

Restore the previous `news_bot.py` into `/home/agybot/news/` (owner `agybot`, mode 700). To restore state, copy a file from `backup/` over `state.db` while the timers are stopped.

Breach stories are deduplicated across sources (2 shared distinctive title words) and remembered for 7 days in the story table of state.db. The 1M threshold relies on the number appearing in the feed title or content; articles without a figure are missed.

## Known gaps

- No Magento/Adobe source (Adobe bulletins return 403, Sansec feed is gone).
- The alert sends every new KEV item, not only watchlist matches.
- `npm` in the watchlist can match every npm advisory in the critical alert.
