# ha-pacific-power

Home Assistant integration (domain `pacific_power`) for Pacific Power and Rocky Mountain Power (PacifiCorp) energy usage. Public on GitHub (`nkcx/ha-pacific-power`), installed through HACS. Its only dependency is `cryptography`; no browser is needed.

## Releases

The integration has real users, so every release ships with full notes:

1. Bump `version` in `manifest.json` (semantic versioning: patch for fixes, minor for features, major for breaking changes).
2. Commit and push, and fix any HACS, hassfest or CI warning the run shows (only by-design warnings stay).
3. `gh release create vX.Y.Z` with notes covering what changed, what was fixed, and any breaking change or migration step. Check `gh release list` to confirm it's live.

A version bump without a release ships nothing: HACS reads GitHub releases, not `manifest.json`. (v1.2.0 went out without one and had to be fixed after.)

Credit outside contributors in the notes. When a change builds on someone's issue, PR or fork, add a "Thanks to @handle" line linking it. v1.2.0 left out @mikeluebke, who did the first Rocky Mountain Power work.

Manifest keys: `domain`, `name`, then alphabetical (hassfest).

## API protocol

Reverse-engineered from the Angular customer portal.

1. Load `/idm/login` to get the `XSRF-TOKEN` cookie.
2. RSA-4096 key exchange: POST our public keys to `/idm/handshake`. The server returns an AES-256 key encrypted with our RSA-OAEP key. Key generation runs in `asyncio.to_thread` so it doesn't block the event loop.
3. Azure AD B2C login through `login.csapps.pacificpower.net`, policy `B2C_1A_PAC_SIGNIN`. Use `DummyCookieJar` plus manual cookie tracking: aiohttp's normal jar drops cookies between `csapps.pacificpower.net` and `login.csapps.pacificpower.net`.
   With MFA on, the `confirmed` step serves a verification page instead of redirecting (its `SETTINGS.api` is `Phonefactor`; a `UV_PHONE` variable lists the phones). Text a code with `POST .../Phonefactor/verify` (`request_type=VERIFICATION_REQUEST&auth_type=onewaysms&id=<phone id>`), check it with the same URL (`request_type=VALIDATION_REQUEST&verification_code=...`; status `200` is good, `449` is wrong or out of tries), then GET `.../api/Phonefactor/confirmed` and follow the redirects back to the portal. There is no trusted-device option (`rememberMe` is `false` and the portal's checkbox only prefills the username), and the portal session lasts 2 hours, so every login needs a code. MFA entries (`CONF_MFA`) don't poll: the options flow's "Sync now" logs in with a code and calls `coordinator.async_manual_sync`. The same sync can be run from a dashboard: `button.py` and `text.py` (MFA entries only) drive `coordinator.async_request_code` / `async_submit_code`, which hold the signed-in client between presses for up to `PENDING_LOGIN_TIMEOUT` and report their phase through the `sync_status` enum sensor. The text entity is write-only (its state stays empty) so the code is never recorded; `coordinator.set_pending_code` flips the status to `code_entered` instead. Every phase needs a state name in `strings.json`, and every error phase a `sync_<phase>` exception message (a test checks). Verified against one recorded SMS login only.
4. Every API call is encrypted: the body is AES-256-GCM ciphertext, and the `X-WCSSS-Content-Signature` header is an RSASSA-PKCS1-v1_5 signature.

Call order matters:

1. `/api/user/me` (body `null`): returns `webUserId`.
2. `/api/self-service/getAccountList`: **must** be called first to set the account context, or every account endpoint returns 403.
3. `/api/account/getMeteredAgreements`: returns `agreementSequence`, `siteIDN`, `serviceSequence`. Discover `agreementSequence` here; never assume it.
4. `/api/energy-usage/getMeterType`: `isAMIMeter` says whether hourly data exists.
5. `/api/energy-usage/getIntervalUsageForDate`: hourly kWh (AMI only; needs `siteIDN`, `serviceSequence`, `registerType="KWH"`).
6. `/api/energy-usage/getUsageForDateRange`: daily kWh, the fallback for non-AMI meters.

## Quirks

- `getUsageForDateRange` only returns data inside one billing cycle. A range across cycles returns only the first, so request month by month.
- `getIntervalUsageForDate` reports end of day as `"24:00"`. Use `timedelta(hours=hour)`, not `replace(hour=hour)`.
- ISO dates (`2026-07-01`) work for both usage endpoints.
- Timestamps are in the utility's local time zone (Pacific or Mountain), not UTC. Parse them with `ZoneInfo` before writing HA statistics.
- `getGreenButtonData` returns a 400 validation error even with the portal's exact request, so it isn't used.
- Account numbers look like `XXXXXXXX-XXX`: `customerIDN` is the first 8 digits, `accountSequence` the last 3.
- The initial backfill is capped at 30 days for polled entries (365 days timed out HA's setup) and 90 days for manual-sync entries, which is about all the hourly data the utility keeps.
- Hourly refreshes overlap 3 days (daily ones 30) to keep API calls down.

## Trust boundary

The portal is a web service we don't control, and its session cookies open the account, so `api.py` treats every reply as untrusted:

- Redirects, and the B2C URLs built from the login page's embedded `SETTINGS`, must stay on the two configured hosts over HTTPS (`_check_url`, `_login_endpoint`). The tenant path must be a plain path. A link anywhere else raises a connection error and nothing is sent.
- Bodies are read through `_read_text`, which refuses anything over 4 MiB (the largest real reply, a month of daily usage, is far smaller).
- Usage figures must be finite (`NaN`/`Infinity` parse as JSON and would poison the recorder's cumulative sum), and the coordinator skips readings it can't date or that are dated after tomorrow.
- One refresh reaches back at most 90 days hourly or 366 daily, whatever the stored history says, so an idle entry can't loop for hours.
