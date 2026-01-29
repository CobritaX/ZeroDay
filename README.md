# ZERODAY site

## Run
- `npm install`
- `npm start`

## Logging (Render)
- Set `TRUST_PROXY=true` to capture public IPs behind the Render proxy.
- Set `CLICK_LOG=file` to write JSON lines to a text file.
- Optional `CLICK_LOG_PATH` (example: `/var/data/clicks.txt` with a Render persistent disk).

The log includes IP (masked if enabled), geo by IP, user-agent, and basic device info.
