"""Config flow for Pacific Power / Rocky Mountain Power integration."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any
from zoneinfo import ZoneInfo

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import callback
from homeassistant.helpers.selector import EntitySelector, EntitySelectorConfig

from .api import (
    AccountInfo,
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
    UTILITY_ROCKY_MOUNTAIN,
    entry_unique_id,
)

_LOGGER = logging.getLogger(__name__)

CONF_CODE = "code"
CONF_RESEND = "resend"

CREDENTIALS_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_UTILITY, default=UTILITY_PACIFIC_POWER): vol.In(
            {
                UTILITY_PACIFIC_POWER: "Pacific Power",
                UTILITY_ROCKY_MOUNTAIN: "Rocky Mountain Power",
            }
        ),
        vol.Required(CONF_USERNAME): str,
        vol.Required(CONF_PASSWORD): str,
    }
)


def _code_schema() -> vol.Schema:
    """Form asking for the SMS verification code, or for a new one."""
    return vol.Schema(
        {
            vol.Optional(CONF_CODE): str,
            vol.Optional(CONF_RESEND, default=False): bool,
        }
    )


def _close(api: PacificPowerApi | None, hass: Any) -> None:
    """Close a client left open between flow steps."""
    if api is not None:
        hass.async_create_task(api.async_stop())


def _base_key(account: AccountInfo) -> str:
    return f"{account.customer_idn}_{account.account_sequence}"


def _service_label(account: AccountInfo, accounts: list[AccountInfo]) -> str:
    """Name the service when its account has more than one, else empty."""
    siblings = [a for a in accounts if _base_key(a) == _base_key(account)]
    if len(siblings) < 2:
        return ""
    return f"service {account.agreement_sequence}"


def _account_label(account: AccountInfo, accounts: list[AccountInfo]) -> str:
    label = f"{account.address} ({account.customer_idn}-{account.account_sequence})"
    service = _service_label(account, accounts)
    return f"{label}, {service}" if service else label


class PacificPowerConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Pacific Power."""

    VERSION = 1
    MINOR_VERSION = 2

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: ConfigEntry,
    ) -> PacificPowerOptionsFlow:
        """Create the options flow."""
        return PacificPowerOptionsFlow()

    def __init__(self) -> None:
        self._utility: str = UTILITY_PACIFIC_POWER
        self._username: str = ""
        self._password: str = ""
        self._accounts: list[AccountInfo] = []
        # A login waiting for the SMS code is kept open between steps.
        self._api: PacificPowerApi | None = None
        self._mfa: bool = False
        self._credentials_need_mfa: bool = False

    @callback
    def async_remove(self) -> None:
        """Close the client if the flow ends before the code is entered."""
        _close(self._api, self.hass)
        self._api = None

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle credentials and account discovery."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._utility = user_input[CONF_UTILITY]
            self._username = user_input[CONF_USERNAME]
            self._password = user_input[CONF_PASSWORD]

            api = PacificPowerApi(self._username, self._password, utility=self._utility)
            try:
                await api.async_start()
                await api.async_login()
                user = await api.async_get_user_info()
                self._accounts = await api.async_get_accounts(user.get("webUserId", ""))
            except PacificPowerMfaRequired:
                try:
                    await api.async_request_mfa_code()
                except PacificPowerConnectionError:
                    errors["base"] = "cannot_connect"
                except PacificPowerAuthError:
                    errors["base"] = "mfa_send_failed"
                else:
                    self._api = api
                    return await self.async_step_mfa()
            except PacificPowerAuthError:
                errors["base"] = "invalid_auth"
            except PacificPowerConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during login")
                errors["base"] = "unknown"
            else:
                result = await self._async_after_accounts()
                if result is not None:
                    return result
                errors["base"] = "no_accounts"
            finally:
                if api is not self._api:
                    await api.async_stop()

        return self.async_show_form(
            step_id="user",
            data_schema=CREDENTIALS_SCHEMA,
            errors=errors,
        )

    async def _async_after_accounts(self) -> ConfigFlowResult | None:
        """Continue with the accounts found: add the only one, or ask which."""
        if len(self._accounts) == 1:
            return await self._create_entry(self._accounts[0])
        if len(self._accounts) > 1:
            return await self.async_step_select_account()
        return None

    async def async_step_mfa(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the verification code the portal texted."""
        api = self._api
        if api is None:
            return await self.async_step_user()
        errors: dict[str, str] = {}

        if user_input is not None:
            code = str(user_input.get(CONF_CODE) or "").strip()
            if user_input.get(CONF_RESEND):
                try:
                    await api.async_request_mfa_code()
                except PacificPowerApiError:
                    errors["base"] = "mfa_send_failed"
            elif not code:
                errors["base"] = "invalid_code"
            else:
                try:
                    await api.async_submit_mfa_code(code)
                    user = await api.async_get_user_info()
                    self._accounts = await api.async_get_accounts(
                        user.get("webUserId", "")
                    )
                except PacificPowerInvalidCode as err:
                    if err.attempts_left <= 0:
                        await self._async_drop_api()
                        return self.async_abort(reason="too_many_attempts")
                    errors["base"] = "invalid_code"
                except PacificPowerConnectionError:
                    errors["base"] = "cannot_connect"
                except PacificPowerAuthError:
                    errors["base"] = "invalid_auth"
                except Exception:
                    _LOGGER.exception("Unexpected error during verification")
                    errors["base"] = "unknown"
                else:
                    await self._async_drop_api()
                    self._mfa = True
                    result = await self._async_after_accounts()
                    if result is not None:
                        return result
                    return self.async_abort(reason="no_accounts")

        return self.async_show_form(
            step_id="mfa",
            data_schema=_code_schema(),
            errors=errors,
            description_placeholders={"phone": api.mfa_phone},
        )

    async def _async_drop_api(self) -> None:
        api, self._api = self._api, None
        if api is not None:
            await api.async_stop()

    async def async_step_select_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Let the user pick which account to add."""
        if user_input is not None:
            index = int(user_input["account"])
            if 0 <= index < len(self._accounts):
                return await self._create_entry(self._accounts[index])

        labels = {
            str(i): _account_label(a, self._accounts)
            for i, a in enumerate(self._accounts)
        }
        return self.async_show_form(
            step_id="select_account",
            data_schema=vol.Schema({vol.Required("account"): vol.In(labels)}),
        )

    def _stat_key(self, account: AccountInfo) -> str:
        """Pick the key for this service's statistic IDs.

        The account's first listed service keeps the plain account key, as
        every entry made before multiple services were supported did, so
        re-adding one keeps its history. Other services, or a first service
        whose plain key another entry already holds, get the agreement
        appended.
        """
        base = _base_key(account)
        first = next((a for a in self._accounts if _base_key(a) == base), account)
        claimed = {
            e.data.get(
                CONF_STAT_KEY,
                f"{e.data.get(CONF_CUSTOMER_IDN)}_{e.data.get(CONF_ACCOUNT_SEQUENCE)}",
            )
            for e in self._async_current_entries()
        }
        if first is account and base not in claimed:
            return base
        return f"{base}_{account.agreement_sequence}"

    async def _create_entry(self, account: AccountInfo) -> ConfigFlowResult:
        await self.async_set_unique_id(
            entry_unique_id(
                account.customer_idn,
                account.account_sequence,
                account.agreement_sequence,
            )
        )
        self._abort_if_unique_id_configured()
        # Entries from before 1.5.0 that haven't been migrated yet (for
        # example, disabled ones) still have the old unique ID, so also
        # compare what they track.
        for entry in self._async_current_entries(include_ignore=False):
            if (
                entry.data.get(CONF_CUSTOMER_IDN) == account.customer_idn
                and entry.data.get(CONF_ACCOUNT_SEQUENCE) == account.account_sequence
                and str(entry.data.get(CONF_AGREEMENT_SEQUENCE, ""))
                == account.agreement_sequence
            ):
                return self.async_abort(reason="already_configured")
        utility_name = UTILITY_DOMAINS[self._utility]["name"]
        service = _service_label(account, self._accounts)
        place = f"{account.address}, {service}" if service else account.address
        mfa_data = {CONF_MFA: True} if self._mfa else {}
        return self.async_create_entry(
            title=f"{utility_name} ({place})",
            data={
                **mfa_data,
                CONF_UTILITY: self._utility,
                CONF_USERNAME: self._username,
                CONF_PASSWORD: self._password,
                CONF_CUSTOMER_IDN: account.customer_idn,
                CONF_ACCOUNT_SEQUENCE: account.account_sequence,
                CONF_AGREEMENT_SEQUENCE: account.agreement_sequence,
                CONF_SERVICE_ADDRESS: account.address,
                CONF_SERVICE_LABEL: service,
                CONF_STAT_KEY: self._stat_key(account),
                CONF_TIMEZONE: self.hass.config.time_zone,
            },
        )

    async def _validate_and_update_credentials(
        self,
        username: str,
        password: str,
        utility: str,
        errors: dict[str, str],
    ) -> list[AccountInfo] | None:
        """Validate credentials and check account access."""
        self._credentials_need_mfa = False
        api = PacificPowerApi(username, password, utility=utility)
        try:
            await api.async_start()
            await api.async_login()
            user = await api.async_get_user_info()
            return await api.async_get_accounts(user.get("webUserId", ""))
        except PacificPowerMfaRequired:
            # The password was accepted. Which accounts it opens can't be
            # checked without a code, and the entry is synced by hand.
            self._credentials_need_mfa = True
        except PacificPowerAuthError:
            errors["base"] = "invalid_auth"
        except PacificPowerConnectionError:
            errors["base"] = "cannot_connect"
        except Exception:
            _LOGGER.exception("Unexpected error during credential validation")
            errors["base"] = "unknown"
        finally:
            await api.async_stop()
        return None

    def _credentials_data(
        self, data: Mapping[str, Any], user_input: dict[str, Any]
    ) -> dict[str, Any]:
        """New entry data with the credentials just checked.

        The MFA flag follows what the login did, so an account that turned
        MFA on (or off) at the utility switches between polling and syncing
        by hand.
        """
        new = {
            **data,
            CONF_USERNAME: user_input[CONF_USERNAME],
            CONF_PASSWORD: user_input[CONF_PASSWORD],
        }
        if self._credentials_need_mfa:
            new[CONF_MFA] = True
        else:
            new.pop(CONF_MFA, None)
        return new

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Allow the user to update credentials for an existing entry."""
        errors: dict[str, str] = {}
        entry = self._get_reconfigure_entry()
        current_utility = entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER)

        if user_input is not None:
            accounts = await self._validate_and_update_credentials(
                user_input[CONF_USERNAME],
                user_input[CONF_PASSWORD],
                current_utility,
                errors,
            )
            accepted = self._credentials_need_mfa
            if accounts is not None:
                configured_idn = entry.data.get(CONF_CUSTOMER_IDN)
                accepted = any(a.customer_idn == configured_idn for a in accounts)
                if not accepted:
                    errors["base"] = "invalid_auth"
            if accepted:
                return self.async_update_reload_and_abort(
                    entry, data=self._credentials_data(entry.data, user_input)
                )

        reconfigure_schema = vol.Schema(
            {
                vol.Required(
                    CONF_USERNAME,
                    default=entry.data.get(CONF_USERNAME, ""),
                ): str,
                vol.Required(CONF_PASSWORD): str,
            }
        )

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=reconfigure_schema,
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        entry = self.hass.config_entries.async_get_entry(self.context["entry_id"])
        if not entry:
            return self.async_abort(reason="reauth_successful")

        current_utility = entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER)

        if user_input is not None:
            accounts = await self._validate_and_update_credentials(
                user_input[CONF_USERNAME],
                user_input[CONF_PASSWORD],
                current_utility,
                errors,
            )
            accepted = self._credentials_need_mfa
            if accounts is not None:
                configured_idn = entry.data.get(CONF_CUSTOMER_IDN)
                accepted = any(a.customer_idn == configured_idn for a in accounts)
                if not accepted:
                    errors["base"] = "invalid_auth"
            if accepted:
                self.hass.config_entries.async_update_entry(
                    entry, data=self._credentials_data(entry.data, user_input)
                )
                await self.hass.config_entries.async_reload(entry.entry_id)
                return self.async_abort(reason="reauth_successful")

        reauth_schema = vol.Schema(
            {
                vol.Required(
                    CONF_USERNAME,
                    default=entry.data.get(CONF_USERNAME, ""),
                ): str,
                vol.Required(CONF_PASSWORD): str,
            }
        )

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=reauth_schema,
            errors=errors,
        )


class PacificPowerOptionsFlow(OptionsFlow):
    """Handle Pacific Power options."""

    def __init__(self) -> None:
        # The login waiting for the SMS code, kept open between steps.
        self._api: PacificPowerApi | None = None

    @callback
    def async_remove(self) -> None:
        """Close the client if the flow ends before the code is entered."""
        _close(self._api, self.hass)
        self._api = None

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show the options, with a sync action for accounts that need a code."""
        if self.config_entry.data.get(CONF_MFA):
            return self.async_show_menu(
                step_id="init", menu_options=["settings", "sync"]
            )
        return await self._async_step_costs("init", user_input)

    async def async_step_settings(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage the cost tracking options."""
        return await self._async_step_costs("settings", user_input)

    async def async_step_sync(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Log in and have the portal text a verification code."""
        entry = self.config_entry
        if getattr(entry, "runtime_data", None) is None:
            return self.async_abort(reason="not_loaded")

        api = PacificPowerApi(
            entry.data[CONF_USERNAME],
            entry.data[CONF_PASSWORD],
            utility=entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER),
        )
        try:
            await api.async_start()
            await api.async_login()
        except PacificPowerMfaRequired:
            try:
                await api.async_request_mfa_code()
            except PacificPowerConnectionError:
                return self.async_abort(reason="cannot_connect")
            except PacificPowerAuthError:
                return self.async_abort(reason="mfa_send_failed")
            self._api = api
            return await self.async_step_sync_code()
        except PacificPowerAuthError:
            return self.async_abort(reason="invalid_auth")
        except PacificPowerConnectionError:
            return self.async_abort(reason="cannot_connect")
        except Exception:
            _LOGGER.exception("Unexpected error during login")
            return self.async_abort(reason="unknown")
        finally:
            if api is not self._api:
                await api.async_stop()
        # No code was asked for (MFA was turned off): the login is enough.
        return await self._async_run_sync(api)

    async def async_step_sync_code(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the code, then sync."""
        api = self._api
        if api is None:
            return await self.async_step_sync()
        errors: dict[str, str] = {}

        if user_input is not None:
            code = str(user_input.get(CONF_CODE) or "").strip()
            if user_input.get(CONF_RESEND):
                try:
                    await api.async_request_mfa_code()
                except PacificPowerApiError:
                    errors["base"] = "mfa_send_failed"
            elif not code:
                errors["base"] = "invalid_code"
            else:
                try:
                    await api.async_submit_mfa_code(code)
                except PacificPowerInvalidCode as err:
                    if err.attempts_left <= 0:
                        await self._async_drop_api()
                        return self.async_abort(reason="too_many_attempts")
                    errors["base"] = "invalid_code"
                except PacificPowerConnectionError:
                    errors["base"] = "cannot_connect"
                except PacificPowerAuthError:
                    errors["base"] = "invalid_auth"
                else:
                    return await self._async_run_sync(api)

        return self.async_show_form(
            step_id="sync_code",
            data_schema=_code_schema(),
            errors=errors,
            description_placeholders={"phone": api.mfa_phone},
        )

    async def _async_run_sync(self, api: PacificPowerApi) -> ConfigFlowResult:
        """Pull the usage the signed-in client can see, then finish."""
        entry = self.config_entry
        placeholders = {"through": "", "error": ""}
        try:
            through = await entry.runtime_data.async_manual_sync(api)
        except PacificPowerConnectionError:
            reason = "cannot_connect"
        except PacificPowerAuthError:
            reason = "invalid_auth"
        except PacificPowerApiError as err:
            reason = "sync_failed"
            placeholders["error"] = str(err)
        except Exception:
            _LOGGER.exception("Unexpected error during sync")
            reason = "unknown"
        else:
            reason = "sync_complete"
            if through:
                tz = ZoneInfo(entry.data.get(CONF_TIMEZONE, "UTC"))
                placeholders["through"] = through.astimezone(tz).strftime(
                    "%Y-%m-%d %H:%M"
                )
            else:
                reason = "sync_no_data"
        finally:
            await self._async_drop_api()
            await api.async_stop()
        return self.async_abort(reason=reason, description_placeholders=placeholders)

    async def _async_drop_api(self) -> None:
        api, self._api = self._api, None
        if api is not None:
            await api.async_stop()

    async def _async_step_costs(
        self, step_id: str, user_input: dict[str, Any] | None
    ) -> ConfigFlowResult:
        if user_input is not None:
            data = dict(user_input)
            if not data.get(CONF_COST_ENTITY):
                data.pop(CONF_COST_ENTITY, None)
            return self.async_create_entry(data=data)

        return self.async_show_form(
            step_id=step_id,
            data_schema=vol.Schema(
                {
                    vol.Optional(
                        CONF_COST_PER_KWH,
                        default=self.config_entry.options.get(CONF_COST_PER_KWH, 0.0),
                    ): vol.All(vol.Coerce(float), vol.Range(min=0)),
                    # No default, so the user can clear it.
                    vol.Optional(
                        CONF_COST_ENTITY,
                        description={
                            "suggested_value": self.config_entry.options.get(
                                CONF_COST_ENTITY
                            )
                        },
                    ): EntitySelector(
                        EntitySelectorConfig(
                            domain=["sensor", "input_number", "number"]
                        )
                    ),
                }
            ),
        )
