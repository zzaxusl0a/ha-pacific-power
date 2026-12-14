"""Tests for accounts that need an SMS code at login (synced by hand)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.pacific_power.api import (
    PacificPowerApiError,
    PacificPowerAuthError,
    PacificPowerConnectionError,
    PacificPowerInvalidCode,
    PacificPowerMfaRequired,
)
from custom_components.pacific_power.config_flow import (
    PacificPowerOptionsFlow,
)
from custom_components.pacific_power.const import (
    CONF_CUSTOMER_IDN,
    CONF_MFA,
)
from custom_components.pacific_power.coordinator import (
    UPDATE_INTERVAL,
    PacificPowerCoordinator,
)

from .conftest import MOCK_PASSWORD, MOCK_USERNAME, mock_get_last_statistics
from .test_config_flow import _make_flow, _user_input
from .test_coordinator import _make_mock_api

COORD = "custom_components.pacific_power.coordinator"
FLOW = "custom_components.pacific_power.config_flow"
STAT_ID = "pacific_power:12345_001_energy_consumption"


@pytest.fixture(autouse=True)
def _reset_stats():
    mock_get_last_statistics.return_value = {}
    yield
    mock_get_last_statistics.return_value = {}


@pytest.fixture
def mfa_entry(mock_entry):
    mock_entry.data = {**mock_entry.data, CONF_MFA: True}
    return mock_entry


# ---------------------------------------------------------------------------
# Coordinator
# ---------------------------------------------------------------------------


class TestManualCoordinator:
    def test_does_not_poll(self, mock_hass, mfa_entry, mock_entry):
        assert PacificPowerCoordinator(mock_hass, mfa_entry).update_interval is None

    def test_other_entries_still_poll(self, mock_hass, mock_entry):
        coord = PacificPowerCoordinator(mock_hass, mock_entry)
        assert coord.update_interval == UPDATE_INTERVAL
        assert not coord.manual_sync

    @pytest.mark.asyncio
    async def test_refresh_never_logs_in(self, mock_hass, mfa_entry):
        coord = PacificPowerCoordinator(mock_hass, mfa_entry)
        with patch(f"{COORD}.PacificPowerApi") as api_cls:
            data = await coord._async_update_data()
        api_cls.assert_not_called()
        assert data.last_updated is None
        assert data.last_data_received is None

    @pytest.mark.asyncio
    async def test_shows_the_newest_stored_statistic_after_a_restart(
        self, mock_hass, mfa_entry
    ):
        ts = datetime(2025, 8, 3, 23, 0, tzinfo=UTC)
        mock_get_last_statistics.return_value = {STAT_ID: [{"start": ts.timestamp()}]}
        coord = PacificPowerCoordinator(mock_hass, mfa_entry)
        data = await coord._async_update_data()
        assert data.last_data_received == ts

    @pytest.mark.asyncio
    async def test_sync_fetches_through_the_signed_in_client(
        self, mock_hass, mfa_entry, mock_account, sample_daily_readings
    ):
        api = _make_mock_api(accounts=[mock_account], daily=sample_daily_readings)
        coord = PacificPowerCoordinator(mock_hass, mfa_entry)
        coord.data = await coord._async_update_data()

        through = await coord.async_manual_sync(api)

        api.async_login.assert_not_called()  # the caller already signed in
        api.async_get_daily_usage.assert_awaited()
        assert through is not None
        assert coord.data.last_data_received == through
        assert coord.data.last_updated is not None

    @pytest.mark.asyncio
    async def test_a_gap_since_the_last_sync_is_backfilled(
        self, mock_hass, mfa_entry, mock_account, sample_hourly_readings
    ):
        """Fetching starts from the newest stored hour, weeks ago or not.

        (Up to the 90 days the utility keeps; older gaps are cut there.)
        """
        mock_account.site_idn = 100
        api = _make_mock_api(
            accounts=[mock_account], is_ami=True, hourly=sample_hourly_readings
        )
        last = (datetime.now(UTC) - timedelta(days=40)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        mock_get_last_statistics.return_value = {STAT_ID: [{"start": last.timestamp()}]}
        coord = PacificPowerCoordinator(mock_hass, mfa_entry)

        await coord.async_manual_sync(api)

        first_day = api.async_get_hourly_usage.await_args_list[0].args[1]
        assert first_day.date() <= last.date()

    @pytest.mark.asyncio
    async def test_errors_reach_the_caller(self, mock_hass, mfa_entry):
        api = _make_mock_api()
        api.async_get_user_info = AsyncMock(side_effect=PacificPowerApiError("boom"))
        coord = PacificPowerCoordinator(mock_hass, mfa_entry)
        with pytest.raises(PacificPowerApiError, match="boom"):
            await coord.async_manual_sync(api)
        assert coord._last_sync is None


# ---------------------------------------------------------------------------
# Setup: config flow
# ---------------------------------------------------------------------------


def _mfa_api(accounts, *, submit_side_effect=None) -> MagicMock:
    api = MagicMock()
    api.async_start = AsyncMock()
    api.async_stop = AsyncMock()
    api.async_login = AsyncMock(side_effect=PacificPowerMfaRequired("code"))
    api.async_request_mfa_code = AsyncMock()
    api.async_submit_mfa_code = AsyncMock(side_effect=submit_side_effect)
    api.async_get_user_info = AsyncMock(return_value={"webUserId": "w"})
    api.async_get_accounts = AsyncMock(return_value=accounts)
    api.mfa_phone = "XXX-XXX-1648"
    return api


class TestSetupFlow:
    @pytest.mark.asyncio
    async def test_asks_for_the_code_and_keeps_the_login_open(
        self, mock_hass, mock_account
    ):
        flow = _make_flow(mock_hass)
        api = _mfa_api([mock_account])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())

        api.async_request_mfa_code.assert_awaited_once()
        api.async_stop.assert_not_awaited()
        kwargs = flow.async_show_form.call_args[1]
        assert kwargs["step_id"] == "mfa"
        assert kwargs["description_placeholders"] == {"phone": "XXX-XXX-1648"}

    @pytest.mark.asyncio
    async def test_failure_to_send_the_code_closes_the_login(
        self, mock_hass, mock_account
    ):
        flow = _make_flow(mock_hass)
        api = _mfa_api([mock_account])
        api.async_request_mfa_code = AsyncMock(side_effect=PacificPowerAuthError("x"))
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())

        kwargs = flow.async_show_form.call_args[1]
        assert kwargs["step_id"] == "user"
        assert kwargs["errors"] == {"base": "mfa_send_failed"}
        api.async_stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_good_code_creates_an_entry_flagged_for_manual_sync(
        self, mock_hass, mock_account
    ):
        flow = _make_flow(mock_hass)
        api = _mfa_api([mock_account])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())
        await flow.async_step_mfa({"code": "123456"})

        api.async_submit_mfa_code.assert_awaited_once_with("123456")
        api.async_stop.assert_awaited_once()
        data = flow.async_create_entry.call_args[1]["data"]
        assert data[CONF_MFA] is True
        assert data["username"] == MOCK_USERNAME
        assert data["password"] == MOCK_PASSWORD
        assert data[CONF_CUSTOMER_IDN] == mock_account.customer_idn

    @pytest.mark.asyncio
    async def test_several_accounts_still_ask_which(
        self, mock_hass, mock_account, mock_account_2
    ):
        flow = _make_flow(mock_hass)
        api = _mfa_api([mock_account, mock_account_2])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())
        await flow.async_step_mfa({"code": "123456"})
        assert flow.async_show_form.call_args[1]["step_id"] == "select_account"
        await flow.async_step_select_account({"account": "1"})
        assert flow.async_create_entry.call_args[1]["data"][CONF_MFA] is True

    @pytest.mark.asyncio
    async def test_wrong_code_shows_the_form_again(self, mock_hass, mock_account):
        flow = _make_flow(mock_hass)
        api = _mfa_api(
            [mock_account], submit_side_effect=PacificPowerInvalidCode("bad", 2)
        )
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())
        await flow.async_step_mfa({"code": "000000"})

        kwargs = flow.async_show_form.call_args[1]
        assert kwargs["step_id"] == "mfa"
        assert kwargs["errors"] == {"base": "invalid_code"}
        flow.async_create_entry.assert_not_called()
        api.async_stop.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_giving_up_after_the_last_attempt(self, mock_hass, mock_account):
        flow = _make_flow(mock_hass)
        api = _mfa_api(
            [mock_account], submit_side_effect=PacificPowerInvalidCode("bad", 0)
        )
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())
        await flow.async_step_mfa({"code": "000000"})

        flow.async_abort.assert_called_once_with(reason="too_many_attempts")
        api.async_stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_empty_code_is_rejected_without_calling_the_portal(
        self, mock_hass, mock_account
    ):
        flow = _make_flow(mock_hass)
        api = _mfa_api([mock_account])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())
        await flow.async_step_mfa({"code": "  "})
        api.async_submit_mfa_code.assert_not_awaited()
        assert flow.async_show_form.call_args[1]["errors"] == {"base": "invalid_code"}

    @pytest.mark.asyncio
    async def test_resend_asks_for_a_new_code(self, mock_hass, mock_account):
        flow = _make_flow(mock_hass)
        api = _mfa_api([mock_account])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())
        await flow.async_step_mfa({"resend": True})
        assert api.async_request_mfa_code.await_count == 2
        api.async_submit_mfa_code.assert_not_awaited()
        assert flow.async_show_form.call_args[1]["errors"] == {}

    @pytest.mark.asyncio
    async def test_abandoned_flow_closes_the_login(self, mock_hass, mock_account):
        flow = _make_flow(mock_hass)
        api = _mfa_api([mock_account])
        mock_hass.async_create_task = MagicMock(side_effect=lambda coro: coro.close())
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_user(_user_input())
        flow.async_remove()
        mock_hass.async_create_task.assert_called_once()
        assert flow._api is None

    @pytest.mark.asyncio
    async def test_mfa_step_without_a_login_goes_back_to_the_start(self, mock_hass):
        flow = _make_flow(mock_hass)
        await flow.async_step_mfa()
        assert flow.async_show_form.call_args[1]["step_id"] == "user"


# ---------------------------------------------------------------------------
# Reauth / reconfigure
# ---------------------------------------------------------------------------


class TestCredentialsWithMfa:
    @pytest.mark.asyncio
    async def test_reauth_switches_the_entry_to_manual_sync(
        self, mock_hass, mock_entry
    ):
        """An account that turned MFA on lands here from a failed poll."""
        flow = _make_flow(mock_hass)
        flow.context = {"entry_id": mock_entry.entry_id}
        mock_hass.config_entries.async_get_entry.return_value = mock_entry
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_reauth_confirm(
                {"username": MOCK_USERNAME, "password": "new"}
            )

        data = mock_hass.config_entries.async_update_entry.call_args[1]["data"]
        assert data[CONF_MFA] is True
        assert data["password"] == "new"
        api.async_request_mfa_code.assert_not_awaited()  # no text for a password check
        mock_hass.config_entries.async_reload.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_reauth_without_mfa_clears_the_flag(
        self, mock_hass, mfa_entry, mock_account
    ):
        flow = _make_flow(mock_hass)
        flow.context = {"entry_id": mfa_entry.entry_id}
        mock_hass.config_entries.async_get_entry.return_value = mfa_entry
        api = _mfa_api([mock_account])
        api.async_login = AsyncMock()  # MFA was switched off at the utility
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_reauth_confirm(
                {"username": MOCK_USERNAME, "password": "pw"}
            )
        data = mock_hass.config_entries.async_update_entry.call_args[1]["data"]
        assert CONF_MFA not in data

    @pytest.mark.asyncio
    async def test_reconfigure_with_mfa(self, mock_hass, mock_entry):
        flow = _make_flow(mock_hass)
        flow._get_reconfigure_entry = MagicMock(return_value=mock_entry)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_reconfigure(
                {"username": MOCK_USERNAME, "password": "new"}
            )
        data = flow.async_update_reload_and_abort.call_args[1]["data"]
        assert data[CONF_MFA] is True

    @pytest.mark.asyncio
    async def test_a_wrong_password_is_still_rejected(self, mock_hass, mock_entry):
        flow = _make_flow(mock_hass)
        flow._get_reconfigure_entry = MagicMock(return_value=mock_entry)
        api = _mfa_api([])
        api.async_login = AsyncMock(side_effect=PacificPowerAuthError("bad"))
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_reconfigure(
                {"username": MOCK_USERNAME, "password": "bad"}
            )
        flow.async_update_reload_and_abort.assert_not_called()
        assert flow.async_show_form.call_args[1]["errors"] == {"base": "invalid_auth"}


# ---------------------------------------------------------------------------
# Options flow: "Sync now"
# ---------------------------------------------------------------------------


def _options_flow(entry, coordinator=None) -> PacificPowerOptionsFlow:
    flow = PacificPowerOptionsFlow()
    flow.config_entry = entry
    flow.hass = MagicMock()
    flow.hass.async_create_task = MagicMock(side_effect=lambda coro: coro.close())
    flow.async_show_form = MagicMock(return_value={"type": "form"})
    flow.async_show_menu = MagicMock(return_value={"type": "menu"})
    flow.async_create_entry = MagicMock(return_value={"type": "create_entry"})
    flow.async_abort = MagicMock(return_value={"type": "abort"})
    entry.runtime_data = coordinator or MagicMock(async_manual_sync=AsyncMock())
    return flow


class TestOptionsMenu:
    @pytest.mark.asyncio
    async def test_mfa_entries_get_a_menu(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        await flow.async_step_init()
        kwargs = flow.async_show_menu.call_args[1]
        assert kwargs["step_id"] == "init"
        assert kwargs["menu_options"] == ["settings", "sync"]
        flow.async_show_form.assert_not_called()

    @pytest.mark.asyncio
    async def test_other_entries_go_straight_to_the_cost_form(self, mock_entry):
        flow = _options_flow(mock_entry)
        await flow.async_step_init()
        flow.async_show_menu.assert_not_called()
        assert flow.async_show_form.call_args[1]["step_id"] == "init"

    @pytest.mark.asyncio
    async def test_cost_form_from_the_menu(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        await flow.async_step_settings()
        assert flow.async_show_form.call_args[1]["step_id"] == "settings"
        await flow.async_step_settings({"cost_per_kwh": 0.2})
        flow.async_create_entry.assert_called_once_with(data={"cost_per_kwh": 0.2})


class TestSyncNow:
    @pytest.mark.asyncio
    async def test_texts_a_code_then_asks_for_it(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()

        api.async_request_mfa_code.assert_awaited_once()
        api.async_stop.assert_not_awaited()
        kwargs = flow.async_show_form.call_args[1]
        assert kwargs["step_id"] == "sync_code"
        assert kwargs["description_placeholders"] == {"phone": "XXX-XXX-1648"}

    @pytest.mark.asyncio
    async def test_good_code_syncs_and_reports_how_far_it_got(self, mfa_entry):
        through = datetime(2025, 8, 4, 7, 0, tzinfo=UTC)
        coordinator = MagicMock(async_manual_sync=AsyncMock(return_value=through))
        flow = _options_flow(mfa_entry, coordinator)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        await flow.async_step_sync_code({"code": "123456"})

        api.async_submit_mfa_code.assert_awaited_once_with("123456")
        coordinator.async_manual_sync.assert_awaited_once_with(api)
        api.async_stop.assert_awaited()
        kwargs = flow.async_abort.call_args[1]
        assert kwargs["reason"] == "sync_complete"
        # 07:00 UTC is midnight Pacific.
        assert kwargs["description_placeholders"]["through"] == "2025-08-04 00:00"
        # The flow ends without saving options, which would reload the entry.
        flow.async_create_entry.assert_not_called()

    @pytest.mark.asyncio
    async def test_no_data_yet(self, mfa_entry):
        coordinator = MagicMock(async_manual_sync=AsyncMock(return_value=None))
        flow = _options_flow(mfa_entry, coordinator)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        await flow.async_step_sync_code({"code": "123456"})
        assert flow.async_abort.call_args[1]["reason"] == "sync_no_data"

    @pytest.mark.asyncio
    async def test_sync_failure_is_shown(self, mfa_entry):
        coordinator = MagicMock(
            async_manual_sync=AsyncMock(side_effect=PacificPowerApiError("portal down"))
        )
        flow = _options_flow(mfa_entry, coordinator)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        await flow.async_step_sync_code({"code": "123456"})
        kwargs = flow.async_abort.call_args[1]
        assert kwargs["reason"] == "sync_failed"
        assert kwargs["description_placeholders"]["error"] == "portal down"
        api.async_stop.assert_awaited()

    @pytest.mark.asyncio
    async def test_connection_failure_during_sync(self, mfa_entry):
        coordinator = MagicMock(
            async_manual_sync=AsyncMock(side_effect=PacificPowerConnectionError("x"))
        )
        flow = _options_flow(mfa_entry, coordinator)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        await flow.async_step_sync_code({"code": "123456"})
        assert flow.async_abort.call_args[1]["reason"] == "cannot_connect"

    @pytest.mark.asyncio
    async def test_wrong_code_asks_again(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        api = _mfa_api([], submit_side_effect=PacificPowerInvalidCode("bad", 1))
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        await flow.async_step_sync_code({"code": "000000"})
        kwargs = flow.async_show_form.call_args[1]
        assert kwargs["step_id"] == "sync_code"
        assert kwargs["errors"] == {"base": "invalid_code"}
        mfa_entry.runtime_data.async_manual_sync.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_gives_up_after_the_last_attempt(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        api = _mfa_api([], submit_side_effect=PacificPowerInvalidCode("bad", 0))
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        await flow.async_step_sync_code({"code": "000000"})
        flow.async_abort.assert_called_once_with(reason="too_many_attempts")
        api.async_stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_resend(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        await flow.async_step_sync_code({"resend": True})
        assert api.async_request_mfa_code.await_count == 2
        assert flow.async_show_form.call_args[1]["errors"] == {}

    @pytest.mark.asyncio
    async def test_bad_password_aborts(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        api = _mfa_api([])
        api.async_login = AsyncMock(side_effect=PacificPowerAuthError("bad"))
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        flow.async_abort.assert_called_once_with(reason="invalid_auth")
        api.async_stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_unloaded_entry_aborts(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        mfa_entry.runtime_data = None
        await flow.async_step_sync()
        flow.async_abort.assert_called_once_with(reason="not_loaded")

    @pytest.mark.asyncio
    async def test_account_that_dropped_mfa_syncs_without_a_code(self, mfa_entry):
        coordinator = MagicMock(
            async_manual_sync=AsyncMock(
                return_value=datetime(2025, 8, 4, 7, 0, tzinfo=UTC)
            )
        )
        flow = _options_flow(mfa_entry, coordinator)
        api = _mfa_api([])
        api.async_login = AsyncMock()
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        api.async_request_mfa_code.assert_not_awaited()
        assert flow.async_abort.call_args[1]["reason"] == "sync_complete"

    @pytest.mark.asyncio
    async def test_abandoned_flow_closes_the_login(self, mfa_entry):
        flow = _options_flow(mfa_entry)
        api = _mfa_api([])
        with patch(f"{FLOW}.PacificPowerApi", return_value=api):
            await flow.async_step_sync()
        flow.async_remove()
        flow.hass.async_create_task.assert_called_once()
        assert flow._api is None
