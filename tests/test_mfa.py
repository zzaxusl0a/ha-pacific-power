"""Tests for the SMS verification step of the B2C login.

The pages and endpoints mirror a recorded login from an account with MFA on:
after the password, B2C serves a "Phonefactor" page instead of redirecting
back to the portal.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from urllib.parse import parse_qs, urlparse

import pytest

from custom_components.pacific_power.api import (
    PacificPowerApi,
    PacificPowerAuthError,
    PacificPowerInvalidCode,
    PacificPowerMfaRequired,
)
from custom_components.pacific_power.const import UTILITY_DOMAINS, UTILITY_PACIFIC_POWER

from .test_api import _AsyncContextManager, _make_mock_response

INFO = UTILITY_DOMAINS[UTILITY_PACIFIC_POWER]
LOGIN = INFO["login_url"]
BASE = INFO["base_url"]
TENANT = "/bheb2c.onmicrosoft.com/B2C_1A_PAC_signin"


def _settings(api: str, trans_id: str, csrf: str) -> str:
    settings = {
        "retryLimit": 3,
        "api": api,
        "csrf": csrf,
        "transId": trans_id,
        "hosts": {"tenant": TENANT, "policy": "B2C_1A_PAC_signin"},
        "config": {"retryLimit": "3"},
    }
    return f"<script>var SETTINGS = {json.dumps(settings)};</script>"


def _login_page() -> str:
    return _settings("CombinedSigninAndSignup", "StateProperties=login", "csrf-login")


def _mfa_page(phones: str | None = None) -> str:
    if phones is None:
        phones = (
            '{"PhoneNumbers":[{"Id":1,"DisplayName":"Phone Number",'
            '"ClaimTypeId":"strongAuthenticationPhoneNumber",'
            '"MaskedNumber":"XXX-XXX-1648"}]}'
        )
    return (
        f"<script>var UV_PHONE = {phones};</script>"
        + _settings("Phonefactor", "StateProperties=mfa", "csrf-mfa")
    )


class _Portal:
    """A scripted B2C: answers each request by its URL and records the calls."""

    def __init__(
        self,
        *,
        mfa: bool = True,
        phones: str | None = None,
        validate_status: Callable[[], str] | None = None,
    ) -> None:
        self.mfa = mfa
        self.phones = phones
        self.validate_status = validate_status or (lambda: "200")
        self.calls: list[tuple[str, str, dict]] = []

    def _respond(self, method: str, url: str, kwargs: dict) -> _AsyncContextManager:
        self.calls.append((method, url, kwargs))
        path = urlparse(url).path
        if path.endswith("/oauth2/authorization/B2C_1A_PAC_SIGNIN"):
            return _AsyncContextManager(
                _make_mock_response(text=_login_page(), url=url)
            )
        if path.endswith("/SelfAsserted"):
            return _AsyncContextManager(_make_mock_response(text='{"status":"200"}'))
        if path.endswith("/CombinedSigninAndSignup/confirmed"):
            text = _mfa_page(self.phones) if self.mfa else "<html>portal</html>"
            return _AsyncContextManager(_make_mock_response(text=text, url=url))
        if path.endswith("/Phonefactor/verify"):
            body = kwargs["data"].decode()
            if "VALIDATION_REQUEST" in body:
                text = json.dumps({"status": self.validate_status()})
            else:
                text = '{"status":"200"}'
            return _AsyncContextManager(_make_mock_response(text=text))
        if path.endswith("/api/Phonefactor/confirmed"):
            return _AsyncContextManager(
                _make_mock_response(
                    status=302,
                    headers={"Location": f"{BASE}/login/oauth2/code/?code=abc"},
                    url=url,
                )
            )
        if path.endswith("/login/oauth2/code/"):
            return _AsyncContextManager(
                _make_mock_response(
                    text="<html>portal</html>",
                    headers={"Set-Cookie": "WCSSSID=session; Path=/"},
                    url=url,
                )
            )
        raise AssertionError(f"unexpected {method} {url}")

    def get(self, url: str, **kwargs: object) -> _AsyncContextManager:
        return self._respond("GET", url, dict(kwargs))

    def post(self, url: str, **kwargs: object) -> _AsyncContextManager:
        return self._respond("POST", url, dict(kwargs))

    def posted(self, fragment: str) -> list[dict]:
        return [
            {k: v[0] for k, v in parse_qs(c[2]["data"].decode()).items()}
            | {"_headers": c[2]["headers"], "_url": c[1]}
            for c in self.calls
            if c[0] == "POST" and fragment in c[1]
        ]


async def _api(portal: _Portal) -> PacificPowerApi:
    api = PacificPowerApi("user@example.com", "pw")
    await api.async_start()
    api._session.get = portal.get  # type: ignore[union-attr]
    api._session.post = portal.post  # type: ignore[union-attr]
    return api


class TestMfaDetection:
    @pytest.mark.asyncio
    async def test_password_step_pauses_for_the_code(self) -> None:
        api = await _api(_Portal())
        with pytest.raises(PacificPowerMfaRequired):
            await api._b2c_login()
        assert api.mfa_phone == "XXX-XXX-1648"
        await api.async_stop()

    @pytest.mark.asyncio
    async def test_is_an_auth_error_for_callers_that_do_not_handle_it(self) -> None:
        api = await _api(_Portal())
        with pytest.raises(PacificPowerAuthError):
            await api._b2c_login()
        await api.async_stop()

    @pytest.mark.asyncio
    async def test_no_mfa_logs_in_as_before(self) -> None:
        portal = _Portal(mfa=False)
        api = await _api(portal)
        await api._b2c_login()
        assert api.mfa_phone == ""
        assert not any("Phonefactor" in c[1] for c in portal.calls)
        await api.async_stop()

    @pytest.mark.asyncio
    async def test_account_without_a_phone_is_an_auth_error(self) -> None:
        api = await _api(_Portal(phones='{"PhoneNumbers":null}'))
        with pytest.raises(PacificPowerAuthError, match="no phone") as exc:
            await api._b2c_login()
        assert not isinstance(exc.value, PacificPowerMfaRequired)
        await api.async_stop()


class TestRequestCode:
    @pytest.mark.asyncio
    async def test_asks_for_a_text_to_the_phone_on_file(self) -> None:
        portal = _Portal()
        api = await _api(portal)
        with pytest.raises(PacificPowerMfaRequired):
            await api._b2c_login()
        await api.async_request_mfa_code()

        (sent,) = portal.posted("/Phonefactor/verify")
        assert sent["request_type"] == "VERIFICATION_REQUEST"
        assert sent["auth_type"] == "onewaysms"
        assert sent["id"] == "1"
        # The verification page's own tokens, not the password page's.
        assert sent["_headers"]["X-CSRF-TOKEN"] == "csrf-mfa"
        assert "tx=StateProperties=mfa" in sent["_url"]
        await api.async_stop()

    @pytest.mark.asyncio
    async def test_without_a_pending_login(self) -> None:
        api = PacificPowerApi("u", "p")
        with pytest.raises(PacificPowerAuthError, match="pending"):
            await api.async_request_mfa_code()

    @pytest.mark.asyncio
    async def test_refused_request_is_an_auth_error(self) -> None:
        portal = _Portal()
        api = await _api(portal)
        with pytest.raises(PacificPowerMfaRequired):
            await api._b2c_login()
        original = portal._respond

        def refuse(method: str, url: str, kwargs: dict) -> _AsyncContextManager:
            if "/Phonefactor/verify" in url:
                return _AsyncContextManager(
                    _make_mock_response(text='{"status":"400","message":"nope"}')
                )
            return original(method, url, kwargs)

        portal._respond = refuse  # type: ignore[method-assign]
        with pytest.raises(PacificPowerAuthError, match="nope"):
            await api.async_request_mfa_code()
        await api.async_stop()


class TestSubmitCode:
    @pytest.mark.asyncio
    async def test_good_code_finishes_the_login(self) -> None:
        portal = _Portal()
        api = await _api(portal)
        with pytest.raises(PacificPowerMfaRequired):
            await api._b2c_login()
        await api.async_submit_mfa_code(" 123456 ")

        validate = portal.posted("/Phonefactor/verify")[-1]
        assert validate["request_type"] == "VALIDATION_REQUEST"
        assert validate["verification_code"] == "123456"
        # Followed the redirect chain through to the portal and kept its cookie.
        assert any(c[1].endswith("/login/oauth2/code/?code=abc") for c in portal.calls)
        assert api._cookies["WCSSSID"] == "session"
        assert api.mfa_phone == ""
        await api.async_stop()

    @pytest.mark.asyncio
    async def test_wrong_code_counts_down_the_attempts(self) -> None:
        portal = _Portal(validate_status=lambda: "449")
        api = await _api(portal)
        with pytest.raises(PacificPowerMfaRequired):
            await api._b2c_login()

        left = []
        for _ in range(3):
            with pytest.raises(PacificPowerInvalidCode) as exc:
                await api.async_submit_mfa_code("000000")
            left.append(exc.value.attempts_left)
        assert left == [2, 1, 0]
        # Still waiting for a good code; the portal was never redirected to.
        assert api.mfa_phone == "XXX-XXX-1648"
        assert not any("/api/Phonefactor/confirmed" in c[1] for c in portal.calls)
        await api.async_stop()

    @pytest.mark.asyncio
    async def test_code_is_url_encoded(self) -> None:
        portal = _Portal()
        api = await _api(portal)
        with pytest.raises(PacificPowerMfaRequired):
            await api._b2c_login()
        await api.async_submit_mfa_code("12&3=")
        verify = [c for c in portal.calls if "/Phonefactor/verify" in c[1]][-1]
        assert verify[2]["data"].decode().endswith("verification_code=12%263%3D")
        await api.async_stop()

    @pytest.mark.asyncio
    async def test_without_a_pending_login(self) -> None:
        api = PacificPowerApi("u", "p")
        with pytest.raises(PacificPowerAuthError, match="pending"):
            await api.async_submit_mfa_code("123456")
