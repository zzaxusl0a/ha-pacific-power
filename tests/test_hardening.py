"""Tests for how the client treats a portal that misbehaves.

The portal is a web service the integration doesn't control. Its redirects,
embedded login settings, response sizes and usage figures are all checked
before they can carry the session or the password elsewhere, exhaust memory,
or poison the recorder.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.pacific_power.api import (
    _MAX_RESPONSE_BYTES,
    AccountInfo,
    DailyUsage,
    HourlyUsage,
    PacificPowerApi,
    PacificPowerApiError,
    PacificPowerConnectionError,
    _read_text,
)
from custom_components.pacific_power.coordinator import PacificPowerCoordinator

from .conftest import (
    mock_async_add_external_statistics,
    mock_get_last_statistics,
    mock_statistics_during_period,
)
from .test_api import _AsyncContextManager, _make_mock_response
from .test_coordinator import _make_coordinator
from .test_mfa import BASE, LOGIN, TENANT, _Portal, _settings

ACCOUNT = AccountInfo("C1", "01", "01", "Addr", site_idn=1, service_sequence=1)


class _Scripted(_Portal):
    """A portal whose first redirect and login page can be swapped out."""

    def __init__(self, *, redirect_to: str | None = None, page: str | None = None):
        super().__init__(mfa=False)
        self.redirect_to = redirect_to
        self.page = page

    def _respond(self, method: str, url: str, kwargs: dict) -> _AsyncContextManager:
        if url.endswith("/oauth2/authorization/B2C_1A_PAC_SIGNIN"):
            self.calls.append((method, url, kwargs))
            if self.redirect_to is not None:
                return _AsyncContextManager(
                    _make_mock_response(
                        status=302, headers={"Location": self.redirect_to}, url=url
                    )
                )
            if self.page is not None:
                return _AsyncContextManager(
                    _make_mock_response(text=self.page, url=url)
                )
        return super()._respond(method, url, kwargs)


async def _login(portal: _Portal) -> None:
    api = PacificPowerApi("user@example.com", "pw")
    await api.async_start()
    api._session.get = portal.get  # type: ignore[union-attr]
    api._session.post = portal.post  # type: ignore[union-attr]
    try:
        await api._b2c_login()
    finally:
        await api.async_stop()


def _page_with_tenant(tenant: str, trans_id: str = "StateProperties=t") -> str:
    settings = {
        "api": "CombinedSigninAndSignup",
        "csrf": "csrf",
        "transId": trans_id,
        "hosts": {"tenant": tenant, "policy": "B2C_1A_PAC_signin"},
    }
    return f"<script>var SETTINGS = {json.dumps(settings)};</script>"


class TestRedirects:
    """Redirects stay on the utility's hosts, over TLS."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "target",
        [
            "https://evil.example/landing",
            "https://login.csapps.pacificpower.net.evil.example/x",
            "http://login.csapps.pacificpower.net/plain",
            "//evil.example/landing",
        ],
    )
    async def test_off_site_or_plain_http_redirect_is_refused(self, target):
        portal = _Scripted(redirect_to=target)
        with pytest.raises(PacificPowerConnectionError, match="off the utility"):
            await _login(portal)
        assert len(portal.calls) == 1, "nothing was requested after the redirect"

    @pytest.mark.asyncio
    async def test_relative_redirect_on_the_portal_is_followed(self):
        portal = _Scripted(redirect_to="/oauth2/authorization/B2C_1A_PAC_SIGNIN")
        # Each hop lands on the same redirect; the cap says when to stop.
        with pytest.raises(PacificPowerConnectionError, match="Too many"):
            await _login(portal)
        assert len(portal.calls) == 10

    @pytest.mark.asyncio
    async def test_login_host_redirect_is_followed(self):
        portal = _Scripted(
            redirect_to=f"{LOGIN}/oauth2/authorization/B2C_1A_PAC_SIGNIN"
        )
        with pytest.raises(PacificPowerConnectionError, match="Too many"):
            await _login(portal)
        assert portal.calls[1][1].startswith(LOGIN)


class TestLoginPageSettings:
    """What the login page says can't move the password off the login host."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tenant",
        ["@evil.example/t", ".evil.example/t", "/t?x=@evil.example", "/t#x", "t"],
    )
    async def test_odd_tenant_path_is_refused(self, tenant):
        portal = _Scripted(page=_page_with_tenant(tenant))
        with pytest.raises(PacificPowerConnectionError, match="Refusing"):
            await _login(portal)
        assert portal.posted("SelfAsserted") == [], "the password never left"

    @pytest.mark.asyncio
    async def test_empty_tenant_path_stays_on_the_login_host(self):
        portal = _Scripted(page=_page_with_tenant(""))
        await _login(portal)
        assert portal.posted("SelfAsserted")[0]["_url"].startswith(LOGIN + "/")

    @pytest.mark.asyncio
    async def test_transaction_id_is_quoted_but_keeps_its_equals_sign(self):
        """ "&" and "#" can't add parameters or cut the URL; "=" stays as the
        portal's own JavaScript sends it."""
        portal = _Scripted(page=_page_with_tenant(TENANT, "StateProperties=a&p=evil#f"))
        await _login(portal)
        url = portal.posted("SelfAsserted")[0]["_url"]
        assert "tx=StateProperties=a%26p=evil%23f&p=B2C_1A_PAC_signin" in url


class TestResponseSize:
    """A reply larger than the cap is refused before it's held in memory."""

    @pytest.mark.asyncio
    async def test_content_length_over_cap(self):
        resp = _make_mock_response(text="x")
        resp.content_length = _MAX_RESPONSE_BYTES + 1
        with pytest.raises(PacificPowerApiError, match="too large"):
            await _read_text(resp)
        resp.content.read.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_chunked_body_over_cap_stops_reading(self):
        resp = MagicMock()
        resp.content_length = None
        resp.charset = None
        chunk = b"x" * (1024 * 1024)
        resp.content.read = AsyncMock(return_value=chunk)  # never ends
        with pytest.raises(PacificPowerApiError, match="too large"):
            await _read_text(resp)
        assert resp.content.read.await_count <= _MAX_RESPONSE_BYTES // len(chunk) + 1

    @pytest.mark.asyncio
    async def test_normal_body_is_decoded(self):
        resp = _make_mock_response(text="héllo")
        assert await _read_text(resp) == "héllo"

    @pytest.mark.asyncio
    async def test_api_call_refuses_oversized_reply(self):
        api = PacificPowerApi("u", "p")
        api._sign_key = MagicMock()
        api._sign_key.sign.return_value = b"sig"
        api._aes_key = b"k" * 32
        resp = _make_mock_response(text="{}")
        resp.content_length = _MAX_RESPONSE_BYTES * 10
        session = MagicMock()
        session.post = MagicMock(return_value=_AsyncContextManager(resp))
        api._session = session
        with pytest.raises(PacificPowerApiError, match="too large"):
            await api._api_call("/api/user/me", None)


class TestUsageValues:
    """Figures from the portal must be finite numbers; the rest are skipped."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad", ["NaN", "Infinity", "-Infinity", "1e999", "lots"])
    async def test_hourly_non_finite_usage_is_skipped(self, bad):
        api = PacificPowerApi("u", "p")
        text = (
            '{"getIntervalUsageForDateResponseBody":{"intervalDataExists":true,'
            '"response":{"intervalDataResponse":['
            '{"readDate":"2025-08-01","readTime":"01:00","usage":"1.5"},'
            f'{{"readDate":"2025-08-01","readTime":"02:00","usage":{bad}}}]}}}}}}'
        )
        if bad == "lots":
            text = text.replace("lots", '"lots"')

        async def call(path, body):
            return json.loads(text)

        api._api_call = call  # type: ignore[assignment]
        result = await api.async_get_hourly_usage(ACCOUNT, datetime(2025, 8, 1))
        assert result == [HourlyUsage("2025-08-01", "01:00", 1.5)]

    @pytest.mark.asyncio
    async def test_daily_non_finite_usage_and_export_are_skipped(self):
        api = PacificPowerApi("u", "p")
        canned = json.loads(
            '{"getUsageForDateRangeResponseBody":{"dailyUsageList":'
            '{"usgHistoryLineItem":['
            '{"usagePeriodEndDate":"2025-08-01","kwhUsageQuantity":NaN},'
            '{"usagePeriodEndDate":"2025-08-02","kwhUsageQuantity":"3",'
            '"kwhReverseUsageQuantity":Infinity}]}}}'
        )

        async def call(path, body):
            return canned

        api._api_call = call  # type: ignore[assignment]
        result = await api.async_get_daily_usage(
            ACCOUNT, datetime(2025, 8, 1), datetime(2025, 8, 2)
        )
        assert result == [DailyUsage("2025-08-02", 3.0, None)]


def _stored_states() -> list[float]:
    return [s["state"] for s in mock_async_add_external_statistics.call_args[0][2]]


class TestCoordinatorValidation:
    """The coordinator keeps bad readings out of the recorder."""

    @pytest.mark.asyncio
    async def test_hourly_bad_rows_are_skipped_not_fatal(self, mock_hass, mock_entry):
        now = datetime.now(UTC)
        today = now.strftime("%Y-%m-%d")
        far = (now + timedelta(days=30)).strftime("%Y-%m-%d")
        api = AsyncMock()
        api.async_get_hourly_usage = AsyncMock(
            return_value=[
                HourlyUsage(date="2025-08-01", time="01:00", kwh=1.0),
                HourlyUsage(date="2025-08-01", time="02:00", kwh=float("nan")),
                HourlyUsage(date="2025-08-01", time="03:00", kwh=float("inf")),
                HourlyUsage(date="not a date", time="04:00", kwh=1.0),
                HourlyUsage(date="2025-08-01", time="late", kwh=1.0),
                HourlyUsage(date="2025-08-01", time="99:00", kwh=1.0),
                HourlyUsage(date=far, time="01:00", kwh=1.0),
                HourlyUsage(date=today, time="01:00", kwh=2.0),
            ]
        )
        mock_get_last_statistics.return_value = {}
        mock_statistics_during_period.return_value = {}
        mock_async_add_external_statistics.reset_mock()

        coord: PacificPowerCoordinator = _make_coordinator(mock_hass, mock_entry)
        result = await coord._fetch_hourly(api)

        assert _stored_states() == [1.0, 2.0]
        assert result is not None
        assert result.date() <= now.date()

    @pytest.mark.asyncio
    async def test_daily_bad_rows_are_skipped_not_fatal(self, mock_hass, mock_entry):
        now = datetime.now(UTC)
        far = (now + timedelta(days=30)).strftime("%Y-%m-%d")
        api = AsyncMock()
        api.async_get_daily_usage = AsyncMock(
            return_value=[
                DailyUsage(date="2025-08-01", kwh=5.0),
                DailyUsage(date="2025-08-02", kwh=float("nan")),
                DailyUsage(date="2025/08/03", kwh=1.0),
                DailyUsage(date=far, kwh=1.0),
            ]
        )
        mock_get_last_statistics.return_value = {}
        mock_statistics_during_period.return_value = {}
        mock_async_add_external_statistics.reset_mock()

        coord: PacificPowerCoordinator = _make_coordinator(mock_hass, mock_entry)
        await coord._fetch_daily(api)

        assert _stored_states() == [5.0]

    @pytest.mark.asyncio
    async def test_future_reading_in_recorder_does_not_stop_fetching(
        self, mock_hass, mock_entry
    ):
        """Even if a bogus date got stored, the fetch window stays sane."""
        future = datetime.now(UTC) + timedelta(days=3650)
        mock_get_last_statistics.return_value = {
            "pacific_power:12345_001_energy_consumption": [
                {"start": future.timestamp()}
            ]
        }
        coord: PacificPowerCoordinator = _make_coordinator(mock_hass, mock_entry)
        start = await coord._fetch_start(3, max_days=90)
        mock_get_last_statistics.return_value = {}
        # Still in the future: the stored row wins. Documented limitation;
        # the row has to be purged. But nothing loops or crashes.
        assert start > datetime.now(UTC)


class TestEmbeddedSettingsStillWork:
    """The recorded login page keeps working after the URL checks."""

    @pytest.mark.asyncio
    async def test_recorded_shape_logs_in(self):
        portal = _Scripted(
            page=_settings("CombinedSigninAndSignup", "StateProperties=x", "c")
        )
        await _login(portal)
        posted = portal.posted("SelfAsserted")[0]
        assert (
            posted["_url"]
            == f"{LOGIN}{TENANT}/SelfAsserted?tx=StateProperties=x&p=B2C_1A_PAC_signin"
        )
        assert posted["password"] == "pw"
        assert BASE in portal.calls[0][1]
