"""Tests for syncing an MFA account from dashboard entities."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.pacific_power.api import (
    PacificPowerApiError,
    PacificPowerAuthError,
    PacificPowerConnectionError,
    PacificPowerInvalidCode,
    PacificPowerMfaRequired,
)
from custom_components.pacific_power.button import (
    BUTTON_DESCRIPTIONS,
    PacificPowerButton,
)
from custom_components.pacific_power.button import (
    async_setup_entry as button_setup,
)
from custom_components.pacific_power.const import CONF_MFA
from custom_components.pacific_power.coordinator import (
    PENDING_LOGIN_TIMEOUT,
    SYNC_CANNOT_CONNECT,
    SYNC_CODE_ENTERED,
    SYNC_CODE_SENT,
    SYNC_EXPIRED,
    SYNC_FAILED,
    SYNC_IDLE,
    SYNC_INVALID_AUTH,
    SYNC_INVALID_CODE,
    SYNC_NO_CODE,
    SYNC_NO_DATA,
    SYNC_PHASES,
    SYNC_SEND_FAILED,
    SYNC_SYNCED,
    SYNC_TOO_MANY_ATTEMPTS,
    PacificPowerCoordinator,
)
from custom_components.pacific_power.text import (
    CODE_DESCRIPTION,
    PacificPowerCodeText,
)
from custom_components.pacific_power.text import (
    async_setup_entry as text_setup,
)

from .conftest import mock_get_last_statistics

COORD = "custom_components.pacific_power.coordinator"


@pytest.fixture(autouse=True)
def _reset_stats():
    mock_get_last_statistics.return_value = {}
    yield
    mock_get_last_statistics.return_value = {}


@pytest.fixture
def mfa_entry(mock_entry):
    mock_entry.data = {**mock_entry.data, CONF_MFA: True}
    mock_entry.runtime_data = None
    return mock_entry


def _mfa_api(*, login=None, request=None, submit=None, phone="XXX-XXX-1234"):
    """A fake client whose login asks for a code unless told otherwise."""
    api = MagicMock()
    api.async_start = AsyncMock()
    api.async_stop = AsyncMock()
    api.async_login = AsyncMock(side_effect=login or PacificPowerMfaRequired("code"))
    api.async_request_mfa_code = AsyncMock(side_effect=request)
    api.async_submit_mfa_code = AsyncMock(side_effect=submit)
    api.mfa_phone = phone
    api.mfa_attempts_left = 3
    return api


async def _coordinator(mock_hass, mfa_entry):
    coord = PacificPowerCoordinator(mock_hass, mfa_entry)
    await coord.async_config_entry_first_refresh()
    mfa_entry.runtime_data = coord
    coord.async_manual_sync = AsyncMock(
        return_value=datetime(2026, 12, 16, 23, 0, tzinfo=UTC)
    )
    return coord


class TestRequestCode:
    @pytest.mark.asyncio
    async def test_sends_a_code_and_keeps_the_client(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        api = _mfa_api()
        with patch(f"{COORD}.PacificPowerApi", return_value=api):
            phase = await coord.async_request_code()
        assert phase == SYNC_CODE_SENT
        assert coord.data.sync_phase == SYNC_CODE_SENT
        assert coord.data.sync_phone == "XXX-XXX-1234"
        assert coord.data.sync_attempts_left == 3
        api.async_request_mfa_code.assert_awaited_once()
        api.async_stop.assert_not_awaited()
        # The client is dropped if the code never comes.
        mock_hass.loop.call_later.assert_called_once()
        delay = mock_hass.loop.call_later.call_args[0][0]
        assert delay == PENDING_LOGIN_TIMEOUT.total_seconds()

    @pytest.mark.asyncio
    async def test_pressing_again_replaces_the_pending_login(
        self, mock_hass, mfa_entry
    ):
        coord = await _coordinator(mock_hass, mfa_entry)
        first, second = _mfa_api(), _mfa_api()
        with patch(f"{COORD}.PacificPowerApi", side_effect=[first, second]):
            await coord.async_request_code()
            coord.set_pending_code("111111")
            await coord.async_request_code()
        first.async_stop.assert_awaited_once()
        second.async_stop.assert_not_awaited()
        assert coord.pending_code == ""
        assert coord.data.sync_phase == SYNC_CODE_SENT

    @pytest.mark.asyncio
    async def test_no_code_needed_syncs_at_once(self, mock_hass, mfa_entry):
        """MFA turned off at the utility: the login alone is enough."""
        coord = await _coordinator(mock_hass, mfa_entry)
        api = _mfa_api(login=None)
        api.async_login = AsyncMock()
        with patch(f"{COORD}.PacificPowerApi", return_value=api):
            phase = await coord.async_request_code()
        assert phase == SYNC_SYNCED
        coord.async_manual_sync.assert_awaited_once_with(api)
        api.async_stop.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("login", "send", "phase"),
        [
            (PacificPowerAuthError("bad"), None, SYNC_INVALID_AUTH),
            (PacificPowerConnectionError("down"), None, SYNC_CANNOT_CONNECT),
            (RuntimeError("boom"), None, SYNC_FAILED),
            (None, PacificPowerConnectionError("down"), SYNC_CANNOT_CONNECT),
            (None, PacificPowerAuthError("no sms"), SYNC_SEND_FAILED),
        ],
    )
    async def test_failures_close_the_client(
        self, mock_hass, mfa_entry, login, send, phase
    ):
        coord = await _coordinator(mock_hass, mfa_entry)
        api = _mfa_api(login=login, request=send)
        with patch(f"{COORD}.PacificPowerApi", return_value=api):
            assert await coord.async_request_code() == phase
        assert coord.data.sync_phase == phase
        api.async_stop.assert_awaited_once()
        assert coord.sync_phase_is_error(phase)


class TestSubmitCode:
    async def _pending(self, mock_hass, mfa_entry, **kw):
        coord = await _coordinator(mock_hass, mfa_entry)
        api = _mfa_api(**kw)
        with patch(f"{COORD}.PacificPowerApi", return_value=api):
            await coord.async_request_code()
        return coord, api

    @pytest.mark.asyncio
    async def test_without_a_pending_login(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        coord.set_pending_code("123456")
        assert await coord.async_submit_code() == SYNC_NO_CODE
        assert coord.data.sync_phase == SYNC_NO_CODE

    @pytest.mark.asyncio
    async def test_empty_code(self, mock_hass, mfa_entry):
        coord, api = await self._pending(mock_hass, mfa_entry)
        coord.set_pending_code("   ")
        assert await coord.async_submit_code() == SYNC_INVALID_CODE
        api.async_submit_mfa_code.assert_not_awaited()
        # The login is still pending: a real code can follow.
        assert coord.data.sync_attempts_left == 3

    @pytest.mark.asyncio
    async def test_good_code_syncs_and_clears(self, mock_hass, mfa_entry):
        coord, api = await self._pending(mock_hass, mfa_entry)
        coord.set_pending_code(" 123456 ")
        phases = []
        orig = coord._set_sync_phase
        coord._set_sync_phase = lambda phase, **kw: (
            phases.append(phase),
            orig(phase, **kw),
        )
        assert await coord.async_submit_code() == SYNC_SYNCED
        api.async_submit_mfa_code.assert_awaited_once_with("123456")
        coord.async_manual_sync.assert_awaited_once_with(api)
        api.async_stop.assert_awaited_once()
        assert phases == ["syncing", "synced"]
        assert coord.pending_code == ""
        mock_hass.loop.call_later.return_value.cancel.assert_called_once()

    @pytest.mark.asyncio
    async def test_sync_with_nothing_new(self, mock_hass, mfa_entry):
        coord, api = await self._pending(mock_hass, mfa_entry)
        coord.async_manual_sync = AsyncMock(return_value=None)
        coord.set_pending_code("123456")
        assert await coord.async_submit_code() == SYNC_NO_DATA

    @pytest.mark.asyncio
    async def test_wrong_code_keeps_the_login(self, mock_hass, mfa_entry):
        coord, api = await self._pending(
            mock_hass, mfa_entry, submit=PacificPowerInvalidCode("no", 2)
        )
        coord.set_pending_code("000000")
        assert await coord.async_submit_code() == SYNC_INVALID_CODE
        assert coord.data.sync_attempts_left == 2
        assert coord.pending_code == ""
        api.async_stop.assert_not_awaited()
        # A second try goes through the same client.
        api.async_submit_mfa_code = AsyncMock()
        coord.set_pending_code("123456")
        assert await coord.async_submit_code() == SYNC_SYNCED

    @pytest.mark.asyncio
    async def test_last_wrong_code_drops_the_login(self, mock_hass, mfa_entry):
        coord, api = await self._pending(
            mock_hass, mfa_entry, submit=PacificPowerInvalidCode("no", 0)
        )
        coord.set_pending_code("000000")
        assert await coord.async_submit_code() == SYNC_TOO_MANY_ATTEMPTS
        api.async_stop.assert_awaited_once()
        coord.set_pending_code("123456")
        assert await coord.async_submit_code() == SYNC_NO_CODE

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("submit", "phase"),
        [
            (PacificPowerConnectionError("down"), SYNC_CANNOT_CONNECT),
            (PacificPowerAuthError("bad"), SYNC_INVALID_AUTH),
            (RuntimeError("boom"), SYNC_FAILED),
        ],
    )
    async def test_submit_failures_drop_the_login(
        self, mock_hass, mfa_entry, submit, phase
    ):
        coord, api = await self._pending(mock_hass, mfa_entry, submit=submit)
        coord.set_pending_code("123456")
        assert await coord.async_submit_code() == phase
        api.async_stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_sync_error_is_reported(self, mock_hass, mfa_entry):
        coord, api = await self._pending(mock_hass, mfa_entry)
        coord.async_manual_sync = AsyncMock(
            side_effect=PacificPowerApiError("meter went away")
        )
        coord.set_pending_code("123456")
        assert await coord.async_submit_code() == SYNC_FAILED
        assert coord.data.sync_error == "meter went away"
        assert coord.sync_error_message == "meter went away"
        api.async_stop.assert_awaited_once()


class TestExpiry:
    @pytest.mark.asyncio
    async def test_timeout_drops_the_login(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        api = _mfa_api()
        with patch(f"{COORD}.PacificPowerApi", return_value=api):
            await coord.async_request_code()
        coord.set_pending_code("123456")
        await coord._async_expire_pending()
        api.async_stop.assert_awaited_once()
        assert coord.data.sync_phase == SYNC_EXPIRED
        assert coord.pending_code == ""
        assert await coord.async_submit_code() == SYNC_EXPIRED

    @pytest.mark.asyncio
    async def test_timer_callback_schedules_the_drop(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        coord._expire_pending()
        mock_hass.async_create_task.assert_called_once()
        # Let the scheduled coroutine run (nothing pending: a no-op).
        await mock_hass.async_create_task.call_args[0][0]

    @pytest.mark.asyncio
    async def test_expiry_after_sync_is_a_no_op(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        await coord._async_expire_pending()
        assert coord.data.sync_phase == SYNC_IDLE

    @pytest.mark.asyncio
    async def test_unload_drops_the_login(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        api = _mfa_api()
        with patch(f"{COORD}.PacificPowerApi", return_value=api):
            await coord.async_request_code()
        await coord.async_shutdown()
        api.async_stop.assert_awaited_once()


class TestEntities:
    @pytest.mark.asyncio
    async def test_only_mfa_entries_get_them(self, mock_entry):
        mock_entry.runtime_data = MagicMock()
        add = MagicMock()
        await button_setup(MagicMock(), mock_entry, add)
        await text_setup(MagicMock(), mock_entry, add)
        add.assert_not_called()

    @pytest.mark.asyncio
    async def test_mfa_entry_gets_two_buttons_and_a_code_box(
        self, mock_hass, mfa_entry
    ):
        await _coordinator(mock_hass, mfa_entry)
        add = MagicMock()
        await button_setup(mock_hass, mfa_entry, add)
        buttons = add.call_args[0][0]
        assert [b._attr_unique_id for b in buttons] == [
            "12345_001_request_code",
            "12345_001_sync",
        ]
        assert buttons[0]._attr_device_info["manufacturer"] == "PacifiCorp"
        add.reset_mock()
        await text_setup(mock_hass, mfa_entry, add)
        (text,) = add.call_args[0][0]
        assert text._attr_unique_id == "12345_001_verification_code"
        assert CODE_DESCRIPTION.mode == "password"

    @pytest.mark.asyncio
    async def test_code_box_is_write_only(self, mock_hass, mfa_entry):
        """The code goes to the coordinator; the entity's state stays empty."""
        coord = await _coordinator(mock_hass, mfa_entry)
        api = _mfa_api()
        with patch(f"{COORD}.PacificPowerApi", return_value=api):
            await coord.async_request_code()
        text = PacificPowerCodeText(mfa_entry, CODE_DESCRIPTION)
        await text.async_set_value(" 123456 ")
        assert coord.pending_code == "123456"
        assert text.native_value == ""
        # Feedback comes from the status sensor instead.
        assert coord.data.sync_phase == SYNC_CODE_ENTERED
        assert coord.data.sync_attempts_left == 3

    @pytest.mark.asyncio
    async def test_code_without_a_login_changes_no_status(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        coord.set_pending_code("123456")
        assert coord.pending_code == "123456"
        assert coord.data.sync_phase == SYNC_IDLE

    @pytest.mark.asyncio
    async def test_buttons_call_the_coordinator(self, mock_hass, mfa_entry):
        coord = await _coordinator(mock_hass, mfa_entry)
        coord.async_request_code = AsyncMock(return_value=SYNC_CODE_SENT)
        coord.async_submit_code = AsyncMock(return_value=SYNC_SYNCED)
        request, sync = (PacificPowerButton(mfa_entry, d) for d in BUTTON_DESCRIPTIONS)
        await request.async_press()
        await sync.async_press()
        coord.async_request_code.assert_awaited_once()
        coord.async_submit_code.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_button_raises_on_an_error_phase(self, mock_hass, mfa_entry):
        from homeassistant.exceptions import HomeAssistantError

        coord = await _coordinator(mock_hass, mfa_entry)
        coord.async_submit_code = AsyncMock(return_value=SYNC_NO_CODE)
        sync = PacificPowerButton(mfa_entry, BUTTON_DESCRIPTIONS[1])
        with pytest.raises(HomeAssistantError) as err:
            await sync.async_press()
        assert err.value.translation_key == "sync_no_code"


class TestStrings:
    def test_every_phase_has_a_state_name_and_icon_phases_exist(self):
        import json
        from pathlib import Path

        base = Path(__file__).parent.parent / "custom_components" / "pacific_power"
        strings = json.loads((base / "strings.json").read_text())
        states = strings["entity"]["sensor"]["sync_status"]["state"]
        assert set(states) == set(SYNC_PHASES)
        exceptions = strings["exceptions"]
        for phase in SYNC_PHASES:
            if PacificPowerCoordinator.sync_phase_is_error(None, phase):
                assert f"sync_{phase}" in exceptions, phase
        icons = json.loads((base / "icons.json").read_text())
        assert set(icons["entity"]["sensor"]["sync_status"]["state"]) <= set(
            SYNC_PHASES
        )
        assert set(icons["entity"]["button"]) == {"request_code", "sync"}
        en = json.loads((base / "translations" / "en.json").read_text())
        assert en == strings
