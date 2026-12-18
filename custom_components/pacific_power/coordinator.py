"""DataUpdateCoordinator for Pacific Power energy data."""

from __future__ import annotations

import asyncio
import logging
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from homeassistant.components.recorder import get_instance
from homeassistant.components.recorder.history import state_changes_during_period
from homeassistant.components.recorder.models import (
    StatisticData,
    StatisticMeanType,
    StatisticMetaData,
)
from homeassistant.components.recorder.statistics import (
    async_add_external_statistics,
    get_last_statistics,
    statistics_during_period,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME, UnitOfEnergy
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.issue_registry import (
    IssueSeverity,
    async_create_issue,
    async_delete_issue,
)
from homeassistant.helpers.update_coordinator import (
    DataUpdateCoordinator,
    UpdateFailed,
)

from .api import (
    AccountInfo,
    DailyUsage,
    HourlyUsage,
    PacificPowerApi,
    PacificPowerApiError,
    PacificPowerAuthError,
    PacificPowerConnectionError,
    PacificPowerInvalidCode,
    PacificPowerMfaRequired,
)
from .const import (
    CONF_ACCOUNT_SEQUENCE,
    CONF_AGREEMENT_SEQUENCE,
    CONF_COST_ENTITY,
    CONF_COST_PER_KWH,
    CONF_CUSTOMER_IDN,
    CONF_MFA,
    CONF_SERVICE_ADDRESS,
    CONF_SERVICE_LABEL,
    CONF_STAT_KEY,
    CONF_TIMEZONE,
    CONF_UTILITY,
    DOMAIN,
    UTILITY_DOMAINS,
    UTILITY_PACIFIC_POWER,
)

_LOGGER = logging.getLogger(__name__)

UPDATE_INTERVAL = timedelta(hours=12)
OVERLAP_DAYS_DAILY = 30
OVERLAP_DAYS_HOURLY = 3
INITIAL_HISTORY_DAYS = 30
# A polled entry stays at 30 days so HA's setup finishes in time. A sync the
# user runs by hand has no such limit, so its first fetch takes everything the
# utility keeps.
INITIAL_HISTORY_DAYS_MANUAL = 90
# How far back one refresh may reach, whatever the stored history says. The
# utility keeps about 90 days of hourly data, and each hourly day is one API
# call, so an entry that sat idle for a year must not loop for hours.
MAX_HOURLY_DAYS = 90
MAX_DAILY_DAYS = 366
# A reading dated later than this far ahead of now is bogus: stored, it would
# become the newest statistic and every later refresh would start after today.
FUTURE_SLACK = timedelta(days=1)
CONSECUTIVE_FAILURES_FOR_REPAIR = 3
# How long a dashboard-started login waits for its verification code before
# the signed-in client (and its session cookies) is dropped.
PENDING_LOGIN_TIMEOUT = timedelta(minutes=10)

# Phases of a sync run from the dashboard entities, shown by the sync status
# sensor. Each is a state of the ``sync_status`` enum in strings.json.
SYNC_IDLE = "idle"
SYNC_CODE_SENT = "code_sent"
SYNC_CODE_ENTERED = "code_entered"
SYNC_SYNCING = "syncing"
SYNC_SYNCED = "synced"
SYNC_NO_DATA = "no_data"
SYNC_NO_CODE = "no_code"
SYNC_INVALID_CODE = "invalid_code"
SYNC_TOO_MANY_ATTEMPTS = "too_many_attempts"
SYNC_EXPIRED = "expired"
SYNC_SEND_FAILED = "send_failed"
SYNC_CANNOT_CONNECT = "cannot_connect"
SYNC_INVALID_AUTH = "invalid_auth"
SYNC_FAILED = "failed"
SYNC_PHASES = (
    SYNC_IDLE,
    SYNC_CODE_SENT,
    SYNC_CODE_ENTERED,
    SYNC_SYNCING,
    SYNC_SYNCED,
    SYNC_NO_DATA,
    SYNC_NO_CODE,
    SYNC_INVALID_CODE,
    SYNC_TOO_MANY_ATTEMPTS,
    SYNC_EXPIRED,
    SYNC_SEND_FAILED,
    SYNC_CANNOT_CONNECT,
    SYNC_INVALID_AUTH,
    SYNC_FAILED,
)
# Phases in which pressing Sync can't do anything useful.
_SYNC_ERROR_PHASES = frozenset(
    {
        SYNC_NO_CODE,
        SYNC_INVALID_CODE,
        SYNC_TOO_MANY_ATTEMPTS,
        SYNC_EXPIRED,
        SYNC_SEND_FAILED,
        SYNC_CANNOT_CONNECT,
        SYNC_INVALID_AUTH,
        SYNC_FAILED,
    }
)
# A price change scheduled for the top of the hour lands a moment after it,
# so look up the price this long after each reading starts.
PRICE_GRACE = timedelta(minutes=1)

_STAT_ID_RE = re.compile(r"[^a-z0-9_]")

PacificPowerConfigEntry = ConfigEntry["PacificPowerCoordinator"]


@dataclass
class PacificPowerData:
    """Data returned by the coordinator."""

    account: AccountInfo
    last_data_received: datetime | None
    # None until the first sync of an account that's synced by hand.
    last_updated: datetime | None
    # State of a sync driven from the dashboard entities (MFA accounts).
    sync_phase: str = SYNC_IDLE
    sync_phone: str = ""
    sync_attempts_left: int | None = None
    sync_error: str = ""


def _slugify(value: str) -> str:
    return _STAT_ID_RE.sub("_", value.lower()).strip("_")


def _make_stat_id(stat_key: str, kind: str = "energy_consumption") -> str:
    return f"{DOMAIN}:{_slugify(stat_key)}_{kind}"


def entry_stat_key(entry: ConfigEntry) -> str:
    """Return the key for an entry's statistic IDs, sensors and device."""
    return entry.data.get(
        CONF_STAT_KEY,
        f"{entry.data[CONF_CUSTOMER_IDN]}_{entry.data[CONF_ACCOUNT_SEQUENCE]}",
    )


def _price(value: Any) -> float | None:
    """Parse a state as a price, or None if it isn't a usable number."""
    try:
        price = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(price) or price < 0:
        return None
    return price


def _reading_start(
    date_str: str, hour_offset: int, tz: ZoneInfo, now: datetime
) -> datetime | None:
    """Turn a portal date into a reading's start, or None if it's unusable.

    The portal's dates aren't trusted: a malformed one must not fail the
    whole refresh, and one in the future must not be stored.
    """
    try:
        start = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=tz)
    except (TypeError, ValueError):
        _LOGGER.debug("Skipping reading with unusable date %r", date_str)
        return None
    start += timedelta(hours=hour_offset)
    if start > now + FUTURE_SLACK:
        _LOGGER.warning("Skipping reading dated in the future: %s", start)
        return None
    return start


def _usable_kwh(kwh: float) -> bool:
    """Whether a usage figure may go into the recorder.

    The portal's numbers aren't trusted: a negative, NaN or infinite value
    would corrupt the cumulative sum, which can't be undone from the UI.
    """
    return math.isfinite(kwh) and kwh >= 0


class PacificPowerCoordinator(DataUpdateCoordinator[PacificPowerData]):
    """Fetches energy data and inserts HA statistics."""

    config_entry: PacificPowerConfigEntry

    def __init__(self, hass: Any, entry: PacificPowerConfigEntry) -> None:
        # An account that asks for an SMS code at each login can't be polled:
        # it's synced by hand with ``async_manual_sync``.
        self.manual_sync: bool = bool(entry.data.get(CONF_MFA))
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=None if self.manual_sync else UPDATE_INTERVAL,
        )
        self._entry = entry
        self._last_data_received: datetime | None = None
        self._last_sync: datetime | None = None
        # A login started from the dashboard that's waiting for its code.
        self._pending_api: PacificPowerApi | None = None
        self._pending_timer: asyncio.TimerHandle | None = None
        self._pending_lock = asyncio.Lock()
        self._sync_phase: str = SYNC_IDLE
        self._sync_phone: str = ""
        self._sync_attempts_left: int | None = None
        self._sync_error: str = ""
        # The code typed into the text entity, waiting for the Sync button.
        # Kept here, never as entity state, so it's not recorded anywhere.
        self._pending_code: str = ""
        self._consecutive_failures: int = 0
        self._account = AccountInfo(
            customer_idn=entry.data[CONF_CUSTOMER_IDN],
            account_sequence=entry.data[CONF_ACCOUNT_SEQUENCE],
            agreement_sequence=entry.data[CONF_AGREEMENT_SEQUENCE],
            address=entry.data[CONF_SERVICE_ADDRESS],
        )
        self._stat_key = entry_stat_key(entry)

    async def _async_update_data(self) -> PacificPowerData:
        if self.manual_sync:
            # No login, so no SMS code: show what the last sync stored.
            if self._last_data_received is None:
                self._last_data_received = await self._last_statistic_time()
            return self._data(self._last_sync)

        api = PacificPowerApi(
            username=self._entry.data[CONF_USERNAME],
            password=self._entry.data[CONF_PASSWORD],
            utility=self._entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER),
        )
        try:
            await api.async_start()
            await api.async_login()
            new_data_ts = await self._async_fetch(api)
        except PacificPowerAuthError as err:
            self._consecutive_failures += 1
            raise ConfigEntryAuthFailed(
                translation_domain=DOMAIN,
                translation_key="auth_failed",
                translation_placeholders={"error": str(err)},
            ) from err
        except PacificPowerConnectionError as err:
            self._consecutive_failures += 1
            self._maybe_create_repair(str(err))
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="connection_failed",
                translation_placeholders={"error": str(err)},
            ) from err
        except PacificPowerApiError as err:
            self._consecutive_failures += 1
            self._maybe_create_repair(str(err))
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="api_error",
                translation_placeholders={"error": str(err)},
            ) from err
        finally:
            await api.async_stop()

        self._consecutive_failures = 0
        async_delete_issue(
            self.hass,
            DOMAIN,
            f"persistent_failure_{self._entry.entry_id}",
        )

        if new_data_ts:
            self._last_data_received = new_data_ts
        return self._data(datetime.now(UTC))

    async def async_manual_sync(self, api: PacificPowerApi) -> datetime | None:
        """Fetch and store usage through a client that's already logged in.

        Used for accounts that need an SMS code to log in, where the user
        signs in once and this does the work a poll would. Errors propagate
        as API errors for the caller to show.
        """
        new_data_ts = await self._async_fetch(api)
        if new_data_ts:
            self._last_data_received = new_data_ts
        self._last_sync = datetime.now(UTC)
        self.async_set_updated_data(self._data(self._last_sync))
        return self._last_data_received

    async def _async_fetch(self, api: PacificPowerApi) -> datetime | None:
        """Fetch usage for this service and insert the statistics."""
        user = await api.async_get_user_info()
        accounts = await api.async_get_accounts(user.get("webUserId", ""))

        self._match_account(accounts)

        is_ami = await api.async_is_ami_meter(self._account)
        _LOGGER.debug("AMI meter: %s", is_ami)

        if is_ami and self._account.site_idn:
            new_data_ts = await self._fetch_hourly(api)
            await self._fetch_returned_daily(api)
            return new_data_ts
        return await self._fetch_daily(api)

    def _data(self, last_updated: datetime | None) -> PacificPowerData:
        return PacificPowerData(
            account=self._account,
            last_data_received=self._last_data_received,
            last_updated=last_updated,
            sync_phase=self._sync_phase,
            sync_phone=self._sync_phone,
            sync_attempts_left=self._sync_attempts_left,
            sync_error=self._sync_error,
        )

    # -- Syncing from the dashboard (MFA accounts) --
    #
    # The options flow asks for the code in a form. Dashboards can't show a
    # form, so these methods split the same job across entities: a button
    # that logs in and has the code texted, a text entity for the code, and
    # a button that submits it and syncs. Between the two presses the
    # signed-in client waits here, as it waits in the options flow between
    # its two steps, and is dropped after PENDING_LOGIN_TIMEOUT.

    @property
    def sync_phase(self) -> str:
        """The current phase of a dashboard-driven sync."""
        return self._sync_phase

    @property
    def pending_code(self) -> str:
        """The code waiting to be submitted."""
        return self._pending_code

    def set_pending_code(self, code: str) -> None:
        """Hold a typed code, and say so on the status sensor."""
        self._pending_code = code.strip()
        if self._pending_code and self._pending_api is not None:
            self._set_sync_phase(
                SYNC_CODE_ENTERED, attempts_left=self._sync_attempts_left
            )

    @property
    def sync_error_message(self) -> str:
        """Detail for the last failure, if the portal gave any."""
        return self._sync_error

    def _set_sync_phase(
        self, phase: str, *, attempts_left: int | None = None, error: str = ""
    ) -> None:
        self._sync_phase = phase
        self._sync_attempts_left = attempts_left
        self._sync_error = error
        self.async_set_updated_data(self._data(self._last_sync))

    async def async_request_code(self) -> str:
        """Log in and have the portal text a verification code.

        Returns the resulting phase: ``code_sent`` when a code is on its
        way, ``synced``/``no_data`` when the account turned out not to need
        one, or an error phase.
        """
        async with self._pending_lock:
            await self._async_drop_pending()
            api = PacificPowerApi(
                username=self._entry.data[CONF_USERNAME],
                password=self._entry.data[CONF_PASSWORD],
                utility=self._entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER),
            )
            try:
                await api.async_start()
                await api.async_login()
            except PacificPowerMfaRequired:
                try:
                    await api.async_request_mfa_code()
                except PacificPowerConnectionError:
                    await api.async_stop()
                    self._set_sync_phase(SYNC_CANNOT_CONNECT)
                except PacificPowerAuthError:
                    await api.async_stop()
                    self._set_sync_phase(SYNC_SEND_FAILED)
                else:
                    self._pending_api = api
                    self._sync_phone = api.mfa_phone
                    self._pending_code = ""
                    self._pending_timer = self.hass.loop.call_later(
                        PENDING_LOGIN_TIMEOUT.total_seconds(), self._expire_pending
                    )
                    self._set_sync_phase(
                        SYNC_CODE_SENT, attempts_left=api.mfa_attempts_left
                    )
                return self._sync_phase
            except PacificPowerAuthError:
                await api.async_stop()
                self._set_sync_phase(SYNC_INVALID_AUTH)
                return self._sync_phase
            except PacificPowerConnectionError:
                await api.async_stop()
                self._set_sync_phase(SYNC_CANNOT_CONNECT)
                return self._sync_phase
            except Exception:
                _LOGGER.exception("Unexpected error logging in for a sync")
                await api.async_stop()
                self._set_sync_phase(SYNC_FAILED)
                return self._sync_phase
            # No code was asked for (MFA was turned off): the login is enough.
            return await self._async_sync_with(api)

    async def async_submit_code(self) -> str:
        """Submit the code in ``pending_code`` and sync. Returns the phase."""
        async with self._pending_lock:
            api = self._pending_api
            code = self._pending_code
            if api is None:
                phase = SYNC_NO_CODE
                if self._sync_phase == SYNC_EXPIRED:
                    phase = SYNC_EXPIRED
                self._set_sync_phase(phase)
                return phase
            if not code:
                self._set_sync_phase(
                    SYNC_INVALID_CODE, attempts_left=self._sync_attempts_left
                )
                return SYNC_INVALID_CODE
            try:
                await api.async_submit_mfa_code(code)
            except PacificPowerInvalidCode as err:
                self._pending_code = ""
                if err.attempts_left <= 0:
                    await self._async_drop_pending()
                    self._set_sync_phase(SYNC_TOO_MANY_ATTEMPTS)
                else:
                    self._set_sync_phase(
                        SYNC_INVALID_CODE, attempts_left=err.attempts_left
                    )
                return self._sync_phase
            except PacificPowerConnectionError:
                await self._async_drop_pending()
                self._set_sync_phase(SYNC_CANNOT_CONNECT)
                return self._sync_phase
            except PacificPowerAuthError:
                await self._async_drop_pending()
                self._set_sync_phase(SYNC_INVALID_AUTH)
                return self._sync_phase
            except Exception:
                _LOGGER.exception("Unexpected error submitting a verification code")
                await self._async_drop_pending()
                self._set_sync_phase(SYNC_FAILED)
                return self._sync_phase
            # The client is signed in: it's no longer pending, and the code
            # is spent either way.
            self._pending_api = None
            self._cancel_pending_timer()
            self._pending_code = ""
            return await self._async_sync_with(api)

    async def _async_sync_with(self, api: PacificPowerApi) -> str:
        """Run the sync through a signed-in client, then close it."""
        self._set_sync_phase(SYNC_SYNCING)
        try:
            through = await self.async_manual_sync(api)
        except PacificPowerConnectionError:
            self._set_sync_phase(SYNC_CANNOT_CONNECT)
        except PacificPowerAuthError:
            self._set_sync_phase(SYNC_INVALID_AUTH)
        except PacificPowerApiError as err:
            self._set_sync_phase(SYNC_FAILED, error=str(err))
        except Exception:
            _LOGGER.exception("Unexpected error during sync")
            self._set_sync_phase(SYNC_FAILED)
        else:
            self._set_sync_phase(SYNC_SYNCED if through else SYNC_NO_DATA)
        finally:
            await api.async_stop()
        return self._sync_phase

    def sync_phase_is_error(self, phase: str) -> bool:
        """Whether a phase means the last press didn't get its job done."""
        return phase in _SYNC_ERROR_PHASES

    def _cancel_pending_timer(self) -> None:
        if self._pending_timer is not None:
            self._pending_timer.cancel()
            self._pending_timer = None

    async def _async_drop_pending(self) -> None:
        self._cancel_pending_timer()
        api, self._pending_api = self._pending_api, None
        self._pending_code = ""
        if api is not None:
            await api.async_stop()

    def _expire_pending(self) -> None:
        """Drop a login whose code never came (runs from the event loop)."""
        self._pending_timer = None
        self.hass.async_create_task(self._async_expire_pending())

    async def _async_expire_pending(self) -> None:
        async with self._pending_lock:
            if self._pending_api is None:
                return
            await self._async_drop_pending()
            self._set_sync_phase(SYNC_EXPIRED)

    async def async_shutdown(self) -> None:
        """Drop any pending login when the entry unloads."""
        await self._async_drop_pending()
        await super().async_shutdown()

    def _match_account(self, accounts: list[AccountInfo]) -> None:
        """Find this entry's service among the discovered ones.

        Match on the agreement too, since one account can have several
        services. If the agreement is gone but the account has exactly one
        service left and no other entry tracks it, use that one (the
        utility may have renumbered it).
        With several left and none matching, guessing could mix one
        service's usage into another's history, so fail instead.
        """
        same_account = [
            a
            for a in accounts
            if a.customer_idn == self._account.customer_idn
            and a.account_sequence == self._account.account_sequence
        ]
        match = next(
            (
                a
                for a in same_account
                if a.agreement_sequence == self._account.agreement_sequence
            ),
            None,
        )
        if (
            match is None
            and len(same_account) == 1
            and not self._service_claimed(same_account[0])
        ):
            match = same_account[0]
            _LOGGER.warning(
                "Service %s not found; using the account's only service, %s",
                self._account.agreement_sequence,
                match.agreement_sequence,
            )
            self._account.agreement_sequence = match.agreement_sequence
        if match is None:
            if not same_account:
                # Keep the old behavior: try with the stored details.
                return
            raise PacificPowerApiError(
                f"Service {self._account.agreement_sequence} is no longer "
                "listed on this account"
            )
        self._account.site_idn = match.site_idn
        self._account.service_sequence = match.service_sequence

    def _service_claimed(self, account: AccountInfo) -> bool:
        """Whether another config entry already tracks this service."""
        return any(
            e.entry_id != self._entry.entry_id
            and e.data.get(CONF_CUSTOMER_IDN) == account.customer_idn
            and e.data.get(CONF_ACCOUNT_SEQUENCE) == account.account_sequence
            and str(e.data.get(CONF_AGREEMENT_SEQUENCE, ""))
            == account.agreement_sequence
            for e in self.hass.config_entries.async_entries(DOMAIN)
        )

    async def _fetch_hourly(self, api: PacificPowerApi) -> datetime | None:
        """Fetch hour-by-hour data for AMI meters."""
        start = await self._fetch_start(OVERLAP_DAYS_HOURLY, max_days=MAX_HOURLY_DAYS)

        tz = ZoneInfo(self._entry.data.get(CONF_TIMEZONE, self.hass.config.time_zone))
        now = datetime.now(UTC)
        cursor = start.replace(hour=0, minute=0, second=0, microsecond=0)
        all_readings: list[HourlyUsage] = []

        while cursor.date() <= now.date():
            try:
                readings = await api.async_get_hourly_usage(self._account, cursor)
                all_readings.extend(readings)
            except PacificPowerApiError:
                _LOGGER.debug("No hourly data for %s", cursor.date())
            cursor += timedelta(days=1)

        deduped: dict[tuple[str, str], HourlyUsage] = {}
        for reading in all_readings:
            deduped[(reading.date, reading.time)] = reading

        normalized: list[tuple[datetime, float]] = []
        for reading in deduped.values():
            if not _usable_kwh(reading.kwh):
                continue
            # readTime is hour-ending: "01:00" covers 00:00-01:00
            try:
                hour = int(reading.time.split(":")[0])
            except ValueError:
                _LOGGER.debug("Skipping reading with unusable time %r", reading.time)
                continue
            # Hour-ending runs 01:00 to 24:00; anything else is a bad reading.
            if not 0 <= hour <= 24:
                continue
            start_dt = _reading_start(reading.date, hour - 1, tz, now)
            if start_dt is not None:
                normalized.append((start_dt, reading.kwh))

        return await self._insert_statistics(normalized)

    async def _fetch_daily(self, api: PacificPowerApi) -> datetime | None:
        """Fetch day-by-day data for non-AMI meters."""
        start = await self._fetch_start(OVERLAP_DAYS_DAILY, max_days=MAX_DAILY_DAYS)
        readings = await self._fetch_daily_readings(api, start)

        await self._insert_returned(readings)
        return await self._insert_statistics(
            self._normalize_daily([(r.date, r.kwh) for r in readings])
        )

    async def _fetch_returned_daily(self, api: PacificPowerApi) -> None:
        """Fetch day-by-day grid export for AMI meters.

        The interval endpoint only reports delivered energy, so export comes
        from the daily view even when consumption is hourly.
        """
        start = await self._fetch_start(
            OVERLAP_DAYS_DAILY, "energy_returned", max_days=MAX_DAILY_DAYS
        )
        readings = await self._fetch_daily_readings(api, start)
        await self._insert_returned(readings)

    async def _fetch_daily_readings(
        self, api: PacificPowerApi, start: datetime
    ) -> list[DailyUsage]:
        """Fetch daily readings month by month from start, deduplicated by date."""
        now = datetime.now(UTC)
        all_readings: list[DailyUsage] = []
        cursor = start.replace(day=1)
        while cursor <= now:
            month_end = (cursor.replace(day=28) + timedelta(days=4)).replace(
                day=1
            ) - timedelta(days=1)
            if month_end > now:
                month_end = now
            try:
                readings = await api.async_get_daily_usage(
                    self._account, cursor, month_end
                )
                all_readings.extend(readings)
            except PacificPowerApiError:
                _LOGGER.debug("No daily data for %s", cursor.strftime("%Y-%m"))
            cursor = month_end + timedelta(days=1)

        deduped: dict[str, DailyUsage] = {}
        for reading in all_readings:
            deduped[reading.date] = reading
        return list(deduped.values())

    def _normalize_daily(
        self, values: list[tuple[str, float]]
    ) -> list[tuple[datetime, float]]:
        """Convert (usagePeriodEndDate, kWh) pairs to (day start, kWh).

        Despite its name, usagePeriodEndDate is the day the energy was used
        or exported: it matches the portal's labels and the summed hourly
        interval data for the same date.
        """
        tz = ZoneInfo(self._entry.data.get(CONF_TIMEZONE, self.hass.config.time_zone))
        now = datetime.now(UTC)
        normalized: list[tuple[datetime, float]] = []
        for date_str, kwh in values:
            if not _usable_kwh(kwh):
                continue
            start_dt = _reading_start(date_str, 0, tz, now)
            if start_dt is not None:
                normalized.append((start_dt, kwh))
        return normalized

    async def _fetch_start(
        self,
        overlap_days: int,
        kind: str = "energy_consumption",
        max_days: int = MAX_DAILY_DAYS,
    ) -> datetime:
        """Return the datetime to start fetching from, at most max_days ago."""
        now = datetime.now(UTC)
        last_ts = await self._last_statistic_time(kind)
        if last_ts:
            start = last_ts - timedelta(days=overlap_days)
        else:
            history = INITIAL_HISTORY_DAYS
            if self.manual_sync:
                history = INITIAL_HISTORY_DAYS_MANUAL
            start = now - timedelta(days=history)
        return max(start, now - timedelta(days=max_days))

    async def _last_statistic_time(
        self, kind: str = "energy_consumption"
    ) -> datetime | None:
        """Return the start of the newest stored statistic, if there is one."""
        stat_id = _make_stat_id(self._stat_key, kind)
        last_stats = await get_instance(self.hass).async_add_executor_job(
            get_last_statistics, self.hass, 1, stat_id, False, {"start"}
        )
        if last_stats and stat_id in last_stats:
            return datetime.fromtimestamp(last_stats[stat_id][0]["start"], tz=UTC)
        return None

    async def _insert_statistics(
        self, readings: list[tuple[datetime, float]]
    ) -> datetime | None:
        """Build and insert usage (and optional cost) statistics from readings."""
        if not readings:
            _LOGGER.debug("No usage data returned")
            return None

        readings.sort(key=lambda r: r[0])

        stat_id = _make_stat_id(self._stat_key)
        await self._insert_series(self._make_metadata(stat_id), readings)

        await self._insert_cost(readings)
        return readings[-1][0]

    async def _insert_cost(self, readings: list[tuple[datetime, float]]) -> None:
        """Insert cost statistics for sorted (start, kWh) readings."""
        rate = _price(self._entry.options.get(CONF_COST_PER_KWH)) or 0.0
        entity_id = self._entry.options.get(CONF_COST_ENTITY)
        if not entity_id and rate <= 0:
            return

        cost_id = _make_stat_id(self._stat_key, "energy_cost")
        if not entity_id:
            costs = [(start_dt, kwh * rate) for start_dt, kwh in readings]
        else:
            costs = await self._entity_costs(readings, entity_id, cost_id, rate)
        if costs:
            await self._insert_series(self._make_cost_metadata(cost_id), costs)

    async def _entity_costs(
        self,
        readings: list[tuple[datetime, float]],
        entity_id: str,
        cost_id: str,
        rate: float,
    ) -> list[tuple[datetime, float]]:
        """Cost each reading at the entity's price at that time.

        In order: the entity's recorded price when the reading started, the
        cost already stored for that hour (so re-read days aren't re-priced
        once their history is purged), the fixed rate, then the entity's
        current price. A reading with none of these gets no cost.
        """
        price_at = await self._price_history(readings, entity_id)
        stored = await self._stored_values(cost_id, readings)
        state = self.hass.states.get(entity_id)
        current = _price(state.state) if state is not None else None

        costs: list[tuple[datetime, float]] = []
        for start_dt, kwh in readings:
            price = price_at(start_dt + PRICE_GRACE)
            if price is not None:
                costs.append((start_dt, kwh * price))
                continue
            existing = stored.get(round(start_dt.timestamp()))
            if existing is not None:
                costs.append((start_dt, existing))
            elif rate > 0:
                costs.append((start_dt, kwh * rate))
            elif current is not None:
                costs.append((start_dt, kwh * current))
        return costs

    async def _price_history(
        self, readings: list[tuple[datetime, float]], entity_id: str
    ) -> Callable[[datetime], float | None]:
        """Return a lookup of the entity's recorded price at a given time.

        A state that isn't a number (unavailable, unknown) means no price
        until the next numeric state; the last good price isn't carried
        across it.
        """
        start = readings[0][0].astimezone(UTC)
        end = readings[-1][0].astimezone(UTC) + PRICE_GRACE + timedelta(seconds=1)

        def _query() -> list[Any]:
            return state_changes_during_period(
                self.hass,
                start,
                end,
                entity_id,
                no_attributes=True,
                include_start_time_state=True,
            ).get(entity_id, [])

        states = await get_instance(self.hass).async_add_executor_job(_query)
        changes = sorted(
            ((s.last_changed, _price(s.state)) for s in states),
            key=lambda c: c[0],
        )

        def lookup(when: datetime) -> float | None:
            price: float | None = None
            for changed, value in changes:
                if changed > when:
                    break
                price = value
            return price

        return lookup

    async def _stored_values(
        self, stat_id: str, readings: list[tuple[datetime, float]]
    ) -> dict[int, float]:
        """Return the stored state per start timestamp over the readings."""
        start = readings[0][0]
        end = readings[-1][0] + timedelta(hours=1)

        def _lookup() -> dict[int, float]:
            rows = statistics_during_period(
                self.hass, start, end, {stat_id}, "hour", None, {"state"}
            ).get(stat_id, [])
            return {
                round(row["start"]): row["state"]
                for row in rows
                if row.get("state") is not None
            }

        return await get_instance(self.hass).async_add_executor_job(_lookup)

    async def _insert_returned(self, daily: list[DailyUsage]) -> None:
        """Insert grid-export statistics from daily readings.

        Accounts without solar report zero export every day, so the series
        is only created once some export shows up; after that, zero days
        are inserted like any other reading.
        """
        readings = self._normalize_daily(
            [(r.date, r.returned_kwh) for r in daily if r.returned_kwh is not None]
        )
        if not readings:
            return
        stat_id = _make_stat_id(self._stat_key, "energy_returned")
        if not any(kwh > 0 for _, kwh in readings):
            last_stats = await get_instance(self.hass).async_add_executor_job(
                get_last_statistics, self.hass, 1, stat_id, False, {"start"}
            )
            if not last_stats or stat_id not in last_stats:
                return

        readings.sort(key=lambda r: r[0])
        await self._insert_series(
            self._make_metadata(stat_id, " Grid Return"), readings
        )

    async def _insert_series(
        self, metadata: StatisticMetaData, readings: list[tuple[datetime, float]]
    ) -> None:
        """Insert sorted (start, value) readings as a cumulative-sum statistic."""
        stat_id = metadata["statistic_id"]
        running_sum = await self._sum_before(stat_id, readings[0][0])

        statistics: list[StatisticData] = []
        for start_dt, value in readings:
            running_sum += value
            statistics.append(
                StatisticData(start=start_dt, state=value, sum=running_sum)
            )

        async_add_external_statistics(self.hass, metadata, statistics)
        _LOGGER.debug("Inserted %d statistics for %s", len(statistics), stat_id)

    async def _sum_before(self, stat_id: str, first_start: datetime) -> float:
        """Return the cumulative sum just before first_start.

        Seeds the running sum from the row immediately preceding the
        first re-inserted timestamp, not from the newest row — otherwise
        the overlap window's usage would be double-counted on every refresh.
        """

        def _lookup() -> float:
            rows = statistics_during_period(
                self.hass,
                first_start,
                first_start + timedelta(hours=1),
                {stat_id},
                "hour",
                None,
                {"state", "sum"},
            ).get(stat_id)
            if rows and abs(rows[0]["start"] - first_start.timestamp()) < 1:
                return (rows[0].get("sum") or 0.0) - (rows[0].get("state") or 0.0)

            rows = statistics_during_period(
                self.hass,
                first_start - timedelta(days=31),
                first_start,
                {stat_id},
                "hour",
                None,
                {"sum"},
            ).get(stat_id)
            if rows:
                return rows[-1].get("sum") or 0.0
            return 0.0

        return await get_instance(self.hass).async_add_executor_job(_lookup)

    def _maybe_create_repair(self, error: str) -> None:
        if self._consecutive_failures < CONSECUTIVE_FAILURES_FOR_REPAIR:
            return
        async_create_issue(
            self.hass,
            DOMAIN,
            f"persistent_failure_{self._entry.entry_id}",
            is_fixable=False,
            severity=IssueSeverity.ERROR,
            translation_key="persistent_failure",
            translation_placeholders={
                "name": self._entry.title,
                "error": error,
                "count": str(self._consecutive_failures),
            },
        )

    def _place(self) -> str:
        """The address, plus the service when the account has several."""
        address = self._account.address
        service = self._entry.data.get(CONF_SERVICE_LABEL)
        return f"{address} {service}" if service else address

    def _make_metadata(self, stat_id: str, name_suffix: str = "") -> StatisticMetaData:
        utility = self._entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER)
        utility_name = UTILITY_DOMAINS[utility]["name"]
        return StatisticMetaData(
            mean_type=StatisticMeanType.NONE,
            has_sum=True,
            name=f"{utility_name} {self._place()}{name_suffix}",
            source=DOMAIN,
            statistic_id=stat_id,
            unit_class="energy",
            unit_of_measurement=UnitOfEnergy.KILO_WATT_HOUR,
        )

    def _make_cost_metadata(self, stat_id: str) -> StatisticMetaData:
        utility = self._entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER)
        utility_name = UTILITY_DOMAINS[utility]["name"]
        return StatisticMetaData(
            mean_type=StatisticMeanType.NONE,
            has_sum=True,
            name=f"{utility_name} {self._place()} Cost",
            source=DOMAIN,
            statistic_id=stat_id,
            unit_class=None,
            unit_of_measurement=None,
        )
