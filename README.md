# free-home-line-cloud

Cloud patrol for `free-home-line`: every 30 minutes GitHub Actions checks the URnetwork residential exit, rebinds when it dies, and publishes a fresh FlClash/mihomo YAML to a secret Gist. The phone subscribes to the Gist raw URL and auto-updates.

## Files

- `patrol.py` — probe -> rescreen -> IPPure/IP2Location gate -> bind -> publish YAML to Gist
- `screen.py` — URnetwork screening library (patched for cloud use)
- `.github/workflows/patrol.yml` — cron `*/30 * * * *` + manual dispatch
- Gist files: `home-line.yaml` (subscription, contains proxy token — keep URL secret), `state.json` (creds + results — keep URL secret)

## Secrets (repo Settings -> Secrets and variables -> Actions)

- `GIST_TOKEN` — classic GitHub PAT with `gist` scope (used to update the Gist)
- `GIST_ID` — id of the secret Gist

## Phone (FlClash)

Profiles -> URL -> paste:

```
https://gist.githubusercontent.com/<user>/<gist_id>/raw/home-line.yaml
```

Enable auto-update (e.g. every 30 minutes). The raw URL is unlisted but anyone with it can use the line; treat it as a password.

## Notes

- Free GitHub Actions minutes are unlimited for public repos; this repo contains no credentials.
- GitHub cron can be delayed under load; updates usually land within 5–15 minutes of a rebind.
- Free URnetwork plan: 30 GiB/day, one active exit per account. Volunteer exits can go offline at any time; patrol rebinds automatically.
- If no clean exit is found, the Gist keeps the previous YAML and the workflow logs `ALL_DOWN`; standards are not lowered.
