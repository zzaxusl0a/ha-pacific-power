"""PacifiCorp (Pacific Power / Rocky Mountain Power) API client.

Authenticates via Azure AD B2C, performs an RSA/AES key exchange with the
portal's /idm/handshake endpoint, then makes encrypted API calls using
RSASSA-PKCS1-v1_5 signatures and AES-256-GCM encryption — the same
protocol the portal's Angular app uses.

Trust boundary: the portal is a remote web service and is treated as
untrusted. Every request carries the session cookies, and whoever holds
those can act on the account, so the client never sends them anywhere but
the utility's own hosts over HTTPS. Replies are size-capped before they're
parsed, and numbers and dates in them are checked before they reach the
recorder. The checks below that say "untrusted" exist for that reason.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import math
import os
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import quote, urljoin, urlsplit

import aiohttp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .const import UTILITY_DOMAINS, UTILITY_PACIFIC_POWER

_LOGGER = logging.getLogger(__name__)

_SETTINGS_RE = re.compile(r"var\s+SETTINGS\s*=\s*(\{.*?\})\s*;", re.DOTALL)
_UV_PHONE_RE = re.compile(r"var\s+UV_PHONE\s*=\s*(\{.*?\})\s*;", re.DOTALL)
# B2C's wording: the verification service is "Phonefactor", and a text
# message is the "onewaysms" authentication type.
_MFA_API = "Phonefactor"
_MFA_SMS = "onewaysms"
_MFA_STATUS_OK = "200"
_MFA_MAX_ATTEMPTS = 3
# The portal is not trusted to be well-behaved: cap what one reply may hold
# so a runaway or hostile response can't exhaust Home Assistant's memory. The
# largest expected reply, a month of daily usage, is a few hundred KB.
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_READ_CHUNK = 64 * 1024
# Characters left as-is in a B2C transaction ID or policy name when they go
# into a URL. The portal sends "tx=StateProperties=..." with the "=" bare.
_B2C_PARAM_SAFE = "="
# A B2C tenant path: "/bheb2c.onmicrosoft.com/B2C_1A_PAC_signin" and the like.
_TENANT_PATH_RE = re.compile(r"(/[A-Za-z0-9._\-]+)+")
_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36"
)


class PacificPowerApiError(Exception):
    """Base exception for Pacific Power API errors."""


class PacificPowerAuthError(PacificPowerApiError):
    """Authentication failed."""


class PacificPowerConnectionError(PacificPowerApiError):
    """Connection to Pacific Power failed."""


class PacificPowerMfaRequired(PacificPowerAuthError):
    """The password was accepted, but the account needs an SMS verification code.

    Subclasses the auth error so anything that doesn't handle MFA still treats
    it as a failed login. ``async_request_mfa_code`` and
    ``async_submit_mfa_code`` finish the login on the same client.
    """


class PacificPowerInvalidCode(PacificPowerAuthError):
    """The verification code was wrong or has expired."""

    def __init__(self, message: str, attempts_left: int) -> None:
        super().__init__(message)
        self.attempts_left = attempts_left


@dataclass
class _MfaState:
    """Where a login paused for the verification code."""

    trans_id: str
    csrf: str
    tenant_path: str
    policy: str
    referer: str
    phone_id: int
    masked_number: str
    attempts_left: int = _MFA_MAX_ATTEMPTS


@dataclass
class AccountInfo:
    """Pacific Power account information."""

    customer_idn: str
    account_sequence: str
    agreement_sequence: str
    address: str
    site_idn: int = 0
    service_sequence: int = 0


@dataclass
class DailyUsage:
    """A single day's energy usage."""

    date: str
    kwh: float
    returned_kwh: float | None = None


@dataclass
class HourlyUsage:
    """A single hour's energy usage."""

    date: str
    time: str
    kwh: float


def _collect_cookies(resp: aiohttp.ClientResponse, cookies: dict[str, str]) -> None:
    for header_val in resp.headers.getall("Set-Cookie", []):
        parts = header_val.split(";")
        if parts:
            nv = parts[0].strip()
            eq = nv.find("=")
            if eq > 0:
                cookies[nv[:eq]] = nv[eq + 1 :]


def _strip_trailing_commas(raw: str) -> str:
    """Make B2C's embedded settings valid JSON."""
    raw = re.sub(r",\s*}", "}", raw)
    return re.sub(r",\s*]", "]", raw)


def _optional_float(value: object) -> float | None:
    """Parse a numeric API field, returning None when absent or malformed.

    Non-finite values are malformed too: JSON parsing lets ``NaN`` and
    ``Infinity`` through, and one of either would poison the cumulative
    sum in the recorder for good.
    """
    if value is None or value == "":
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


async def _read_text(resp: aiohttp.ClientResponse) -> str:
    """Read a response body, refusing one over ``_MAX_RESPONSE_BYTES``.

    Used in place of ``resp.text()`` everywhere: that reads the whole body
    first, so an untrusted reply could grow without limit in memory. The
    cap is checked both on the declared Content-Length and while streaming,
    since a chunked reply declares none.
    """
    length = resp.content_length
    if length is not None and length > _MAX_RESPONSE_BYTES:
        raise PacificPowerApiError(f"Response too large: {length} bytes")
    body = bytearray()
    while True:
        chunk = await resp.content.read(_READ_CHUNK)
        if not chunk:
            break
        body += chunk
        if len(body) > _MAX_RESPONSE_BYTES:
            raise PacificPowerApiError("Response too large")
    return body.decode(resp.charset or "utf-8", errors="replace")


class PacificPowerApi:
    """Client for PacifiCorp's encrypted API."""

    def __init__(
        self,
        username: str,
        password: str,
        utility: str = UTILITY_PACIFIC_POWER,
    ) -> None:
        self._username = username
        self._password = password

        info = UTILITY_DOMAINS.get(utility, UTILITY_DOMAINS[UTILITY_PACIFIC_POWER])
        self._base_url: str = info["base_url"]
        self._login_url: str = info["login_url"]
        self._subsidiary: str = info["subsidiary"]
        self._policy: str = info["policy"]
        # The only hosts a redirect may lead to or a login step may post to.
        # Everything sent carries the session cookies, and the login step the
        # password, so a link anywhere else is refused.
        self._hosts: frozenset[str | None] = frozenset(
            urlsplit(u).hostname for u in (self._base_url, self._login_url)
        )

        self._cookies: dict[str, str] = {}
        self._session: aiohttp.ClientSession | None = None
        self._sign_key: rsa.RSAPrivateKey | None = None
        self._aes_key: bytes | None = None
        self._web_user_id: str | None = None
        self._mfa: _MfaState | None = None

    @property
    def mfa_phone(self) -> str:
        """The masked number the verification code goes to, e.g. XXX-XXX-1234."""
        return self._mfa.masked_number if self._mfa else ""

    @property
    def mfa_attempts_left(self) -> int:
        """How many more wrong codes the portal will take before locking out."""
        return self._mfa.attempts_left if self._mfa else 0

    async def async_start(self) -> None:
        """Create the HTTP session."""
        self._session = aiohttp.ClientSession(
            cookie_jar=aiohttp.DummyCookieJar(),
            headers={"User-Agent": _USER_AGENT},
        )

    async def async_stop(self) -> None:
        """Close the HTTP session."""
        if self._session:
            await self._session.close()
            self._session = None

    async def async_login(self) -> None:
        """Full login: load IDM page, key exchange, B2C auth."""
        assert self._session is not None
        try:
            await self._load_idm()
            await self._handshake()
            await self._b2c_login()
        except PacificPowerApiError:
            raise
        except aiohttp.ClientError as err:
            raise PacificPowerConnectionError(
                "Failed to connect to utility portal"
            ) from err

    async def async_get_accounts(self, web_user_id: str) -> list[AccountInfo]:
        """Discover accounts and their metered agreements."""
        acct_resp = await self._api_call(
            "/api/self-service/getAccountList",
            {
                "getAccountListRequestBody": {
                    "request": {"webUserID": web_user_id},
                    "domain": {"pacifiCorpSubsidiary": self._subsidiary},
                }
            },
        )
        web_accounts = (
            acct_resp.get("getAccountListResponseBody", {})
            .get("accountList", {})
            .get("webAccount", [])
        )
        if isinstance(web_accounts, dict):
            web_accounts = [web_accounts]

        active: list[AccountInfo] = []
        inactive: list[AccountInfo] = []
        statuses: list[str] = []
        for wa in web_accounts:
            cid = str(wa.get("customer", {}).get("idn", ""))
            aseq = str(wa.get("sequence", ""))
            addr = (wa.get("mailingAddressLine1") or "").strip()
            if not cid or not aseq:
                continue
            ma_resp = await self._api_call(
                "/api/account/getMeteredAgreements",
                {
                    "getMeteredAgreementsRequestBody": {
                        "agreementRequest": {
                            "customerIDN": cid,
                            "accountSequence": aseq,
                        }
                    }
                },
            )
            metered_agreements = (
                ma_resp.get("getMeteredAgreementsResponseBody", {})
                .get("meteredAgreementList", {})
                .get("meteredAgreement", [])
            )
            if isinstance(metered_agreements, dict):
                metered_agreements = [metered_agreements]
            for ma in metered_agreements:
                status = str(ma.get("agreementStatus", ""))
                statuses.append(status)
                account = AccountInfo(
                    customer_idn=cid,
                    account_sequence=aseq,
                    agreement_sequence=str(ma.get("agreementSequence", "")),
                    address=addr,
                    site_idn=ma.get("siteIDN", 0),
                    service_sequence=ma.get("serviceSequence", 0),
                )
                # New accounts report "Open" rather than "Active".
                if status.lower() in ("active", "open"):
                    active.append(account)
                else:
                    inactive.append(account)

        if active:
            return active
        # Unrecognized statuses: rather than finding nothing, offer whatever
        # agreements exist.
        if inactive:
            _LOGGER.warning(
                "No active metered agreements found; using agreements with status %s",
                statuses,
            )
            return inactive
        _LOGGER.warning(
            "No metered agreements found (%d web account(s) returned)",
            len(web_accounts),
        )
        return []

    async def async_is_ami_meter(self, account: AccountInfo) -> bool:
        """Check if the account has an AMI smart meter (hourly data)."""
        try:
            data = await self._api_call(
                "/api/energy-usage/getMeterType",
                {
                    "getMeterTypeRequestBody": {
                        "agreement": {
                            "customerIDN": account.customer_idn,
                            "accountSequence": account.account_sequence,
                            "agreementSequence": account.agreement_sequence,
                        },
                        "webUserid": self._web_user_id or "",
                    }
                },
            )
            return data.get("getMeterTypeResponseBody", {}).get("isAMIMeter", False)
        except PacificPowerApiError:
            return False

    async def async_get_hourly_usage(
        self,
        account: AccountInfo,
        date: datetime,
    ) -> list[HourlyUsage]:
        """Fetch hourly energy usage for a single day."""
        data = await self._api_call(
            "/api/energy-usage/getIntervalUsageForDate",
            {
                "getIntervalUsageForDateRequestBody": {
                    "request": {
                        "siteIDN": account.site_idn,
                        "registerType": "KWH",
                        "serviceSequence": account.service_sequence,
                        "readDate": date.strftime("%Y-%m-%d"),
                        "agreement": {
                            "customerIDN": account.customer_idn,
                            "accountSequence": account.account_sequence,
                            "agreementSequence": account.agreement_sequence,
                        },
                    }
                }
            },
        )
        resp = data.get("getIntervalUsageForDateResponseBody", {})
        if not resp.get("intervalDataExists"):
            return []
        items = (
            resp.get("response", {}).get("intervalDataResponse", [])
            if resp.get("response")
            else []
        )
        # Untrusted input: a reading that can't be used is skipped rather than
        # failing the whole fetch, and the fields are coerced to the types the
        # coordinator expects.
        readings: list[HourlyUsage] = []
        for item in items:
            if "readDate" not in item or "readTime" not in item:
                continue
            kwh = _optional_float(item.get("usage", 0))
            if kwh is None:
                _LOGGER.debug("Skipping unusable hourly reading: %s", item)
                continue
            readings.append(
                HourlyUsage(
                    date=str(item["readDate"]), time=str(item["readTime"]), kwh=kwh
                )
            )
        return readings

    async def async_get_user_info(self) -> dict:
        """Get the logged-in user's profile."""
        data = await self._api_call("/api/user/me", None)
        self._web_user_id = data.get("webUserId")
        return data

    async def async_get_daily_usage(
        self,
        account: AccountInfo,
        start_date: datetime,
        end_date: datetime,
    ) -> list[DailyUsage]:
        """Fetch daily energy usage for a date range."""
        data = await self._api_call(
            "/api/energy-usage/getUsageForDateRange",
            {
                "getUsageForDateRangeRequestBody": {
                    "agreement": {
                        "customerIDN": account.customer_idn,
                        "accountSequence": account.account_sequence,
                        "agreementSequence": account.agreement_sequence,
                    },
                    "dateRange": {
                        "startDate": start_date.strftime("%Y-%m-%d"),
                        "endDate": end_date.strftime("%Y-%m-%d"),
                    },
                    "graphWindow": "daily",
                    "graphView": "usage",
                }
            },
        )
        items = (
            data.get("getUsageForDateRangeResponseBody", {})
            .get("dailyUsageList", {})
            .get("usgHistoryLineItem", [])
        )
        # Untrusted input, handled as in async_get_hourly_usage.
        readings: list[DailyUsage] = []
        for item in items:
            if "usagePeriodEndDate" not in item:
                continue
            kwh = _optional_float(item.get("kwhUsageQuantity", 0))
            if kwh is None:
                _LOGGER.debug("Skipping unusable daily reading: %s", item)
                continue
            readings.append(
                DailyUsage(
                    date=str(item["usagePeriodEndDate"]),
                    kwh=kwh,
                    returned_kwh=_optional_float(item.get("kwhReverseUsageQuantity")),
                )
            )
        return readings

    # -- Internal: login steps --

    async def _load_idm(self) -> None:
        async with self._session.get(
            f"{self._base_url}/idm/login",
            allow_redirects=True,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as resp:
            _collect_cookies(resp, self._cookies)

    async def _handshake(self) -> None:
        self._sign_key = await asyncio.to_thread(
            rsa.generate_private_key, public_exponent=65537, key_size=4096
        )
        enc_key = await asyncio.to_thread(
            rsa.generate_private_key, public_exponent=65537, key_size=4096
        )
        sign_pub = base64.b64encode(
            self._sign_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode()
        enc_pub = base64.b64encode(
            enc_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode()

        async with self._session.post(
            f"{self._base_url}/idm/handshake",
            data=f"{sign_pub}:{enc_pub}".encode(),
            headers={
                "Cookie": self._cookie_str(),
                "X-XSRF-TOKEN": self._cookies.get("XSRF-TOKEN", ""),
                "Content-Type": "application/octet-stream",
            },
            timeout=aiohttp.ClientTimeout(total=30),
        ) as resp:
            _collect_cookies(resp, self._cookies)
            if resp.status != 200:
                raise PacificPowerConnectionError(f"Key exchange failed: {resp.status}")
            encrypted_aes = await _read_text(resp)

        # The reply is untrusted: a body that isn't valid base64 or OAEP
        # ciphertext must surface as a connection error, not a raw ValueError,
        # and a key of the wrong length would make every later AES call fail
        # in a less obvious place.
        try:
            self._aes_key = enc_key.decrypt(
                base64.b64decode(encrypted_aes),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except ValueError as err:
            raise PacificPowerConnectionError("Key exchange returned garbage") from err
        if len(self._aes_key) not in (16, 24, 32):
            raise PacificPowerConnectionError("Key exchange returned a bad key")

    def _check_url(self, url: str) -> str:
        """Return the URL if it points at one of the utility's hosts over TLS.

        Every URL built from a redirect or from the login page's text passes
        through here before a request is made, because each request sends
        the session cookies and the login step sends the password.
        """
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in self._hosts:
            raise PacificPowerConnectionError(
                f"Refusing to follow a link off the utility's sites: {url[:120]}"
            )
        return url

    def _login_endpoint(self, tenant_path: str, path: str, **params: str) -> str:
        """Build a B2C URL from values the login page supplied.

        The page is served by the login host but is still parsed text, so
        the result must stay on that host, and the tenant must be a plain
        path: no "@" that would turn the host into a username, no query.
        """
        if tenant_path and not _TENANT_PATH_RE.fullmatch(tenant_path):
            raise PacificPowerConnectionError(
                f"Refusing an odd tenant path from the login page: {tenant_path[:80]}"
            )
        query = "&".join(
            f"{key}={quote(value, safe=_B2C_PARAM_SAFE)}"
            for key, value in params.items()
        )
        return self._check_url(f"{self._login_url}{tenant_path}{path}?{query}")

    async def _b2c_login(self) -> None:
        html, final_url = await self._follow_redirects(
            f"{self._base_url}/oauth2/authorization/{self._policy}"
        )

        match = _SETTINGS_RE.search(html)
        if not match:
            raise PacificPowerAuthError("Login page format changed")
        raw = re.sub(r",\s*}", "}", match.group(1))
        raw = re.sub(r",\s*]", "]", raw)
        try:
            settings = json.loads(raw)
        except json.JSONDecodeError as err:
            raise PacificPowerAuthError("Could not parse login page") from err

        trans_id = settings.get("transId", "")
        csrf = settings.get("csrf", "")
        tenant_path = settings.get("hosts", {}).get("tenant", "")
        policy = settings.get("hosts", {}).get("policy", "")
        if not trans_id or not csrf:
            raise PacificPowerAuthError("Missing auth tokens on login page")

        body = (
            f"request_type=RESPONSE"
            f"&signInName={quote(self._username, safe='')}"
            f"&password={quote(self._password, safe='')}"
        )
        async with self._session.post(
            self._login_endpoint(tenant_path, "/SelfAsserted", tx=trans_id, p=policy),
            data=body.encode("utf-8"),
            headers={
                "X-CSRF-TOKEN": csrf,
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": ("application/x-www-form-urlencoded; charset=UTF-8"),
                "Origin": self._login_url,
                "Referer": final_url,
                "Cookie": self._cookie_str(),
            },
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as resp:
            _collect_cookies(resp, self._cookies)
            resp_body = await _read_text(resp)
            if '"status":"200"' not in resp_body:
                raise PacificPowerAuthError("Invalid username or password")

        html, page_url = await self._follow_redirects(
            self._login_endpoint(
                tenant_path,
                "/api/CombinedSigninAndSignup/confirmed",
                csrf_token=csrf,
                tx=trans_id,
                p=policy,
            )
        )
        self._raise_if_mfa(html, page_url)

    async def _follow_redirects(self, url: str) -> tuple[str, str]:
        """GET a URL, following redirects by hand to keep the cookies.

        Every hop carries the session cookies, so a redirect anywhere but
        the utility's own hosts, or over plain HTTP, is refused. Returns the
        final page's body and URL.
        """
        assert self._session is not None
        url = self._check_url(url)
        for _ in range(10):
            async with self._session.get(
                url,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=30),
                headers={"Cookie": self._cookie_str()},
            ) as resp:
                _collect_cookies(resp, self._cookies)
                if resp.status in (301, 302, 303, 307, 308):
                    url = self._check_url(
                        urljoin(str(resp.url), resp.headers.get("Location", ""))
                    )
                    continue
                return await _read_text(resp), str(resp.url)
        raise PacificPowerConnectionError("Too many redirects")

    def _raise_if_mfa(self, html: str, page_url: str) -> None:
        """Pause the login if B2C stopped to ask for a verification code.

        With MFA on, the step after the password serves the verification
        page instead of redirecting back to the portal. Its settings name
        the verification service, and a ``UV_PHONE`` variable lists the
        phones on file.
        """
        match = _SETTINGS_RE.search(html)
        if not match:
            return
        try:
            settings = json.loads(_strip_trailing_commas(match.group(1)))
        except json.JSONDecodeError:
            return
        if settings.get("api") != _MFA_API:
            return

        phone_id, masked = 0, ""
        phone_match = _UV_PHONE_RE.search(html)
        if phone_match:
            try:
                phones = json.loads(phone_match.group(1)).get("PhoneNumbers") or []
            except json.JSONDecodeError:
                phones = []
            if phones:
                phone_id = int(phones[0].get("Id", 0))
                masked = str(phones[0].get("MaskedNumber", ""))
        if not phone_id:
            raise PacificPowerAuthError(
                "The account asks for a verification code but has no phone "
                "number on file to send it to"
            )

        self._mfa = _MfaState(
            trans_id=settings.get("transId", ""),
            csrf=settings.get("csrf", ""),
            tenant_path=settings.get("hosts", {}).get("tenant", ""),
            policy=settings.get("hosts", {}).get("policy", ""),
            referer=page_url,
            phone_id=phone_id,
            masked_number=masked,
        )
        raise PacificPowerMfaRequired("Verification code required")

    # -- Internal: multi-factor verification --

    async def _mfa_verify(self, body: str) -> dict:
        """POST to the verification service and return its JSON answer."""
        assert self._session is not None and self._mfa is not None
        mfa = self._mfa
        try:
            async with self._session.post(
                self._login_endpoint(
                    mfa.tenant_path,
                    f"/{_MFA_API}/verify",
                    tx=mfa.trans_id,
                    p=mfa.policy,
                ),
                data=body.encode("utf-8"),
                headers={
                    "X-CSRF-TOKEN": mfa.csrf,
                    "X-Requested-With": "XMLHttpRequest",
                    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                    "Origin": self._login_url,
                    "Referer": mfa.referer,
                    "Cookie": self._cookie_str(),
                },
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as resp:
                _collect_cookies(resp, self._cookies)
                text = await _read_text(resp)
        except aiohttp.ClientError as err:
            raise PacificPowerConnectionError(
                "Failed to connect to utility portal"
            ) from err
        try:
            answer = json.loads(text)
        except json.JSONDecodeError as err:
            raise PacificPowerAuthError("Unexpected verification response") from err
        return answer if isinstance(answer, dict) else {}

    async def async_request_mfa_code(self) -> None:
        """Have the portal text a verification code to the phone on file.

        Call after ``async_login`` raised ``PacificPowerMfaRequired``. Calling
        it again sends a fresh code.
        """
        if self._mfa is None:
            raise PacificPowerAuthError("No verification is pending")
        answer = await self._mfa_verify(
            f"request_type=VERIFICATION_REQUEST&auth_type={_MFA_SMS}"
            f"&id={self._mfa.phone_id}"
        )
        if str(answer.get("status")) != _MFA_STATUS_OK:
            raise PacificPowerAuthError(
                f"Could not send a verification code: {answer.get('message', '')}"
            )

    async def async_submit_mfa_code(self, code: str) -> None:
        """Check the code and finish the login on this client."""
        if self._mfa is None:
            raise PacificPowerAuthError("No verification is pending")
        mfa = self._mfa
        answer = await self._mfa_verify(
            "request_type=VALIDATION_REQUEST"
            f"&verification_code={quote(code.strip(), safe='')}"
        )
        if str(answer.get("status")) != _MFA_STATUS_OK:
            mfa.attempts_left -= 1
            # B2C answers 449 for a wrong code and for hitting its retry limit.
            raise PacificPowerInvalidCode(
                str(answer.get("message") or "Incorrect verification code"),
                mfa.attempts_left,
            )
        try:
            await self._follow_redirects(
                self._login_endpoint(
                    mfa.tenant_path,
                    f"/api/{_MFA_API}/confirmed",
                    csrf_token=mfa.csrf,
                    tx=mfa.trans_id,
                    p=mfa.policy,
                )
            )
        except aiohttp.ClientError as err:
            raise PacificPowerConnectionError(
                "Failed to connect to utility portal"
            ) from err
        self._mfa = None

    # -- Internal: encrypted API calls --

    async def _api_call(self, path: str, body: dict | None) -> dict:
        assert self._sign_key is not None and self._aes_key is not None
        plaintext = (
            json.dumps(body, separators=(",", ":")).encode("utf-8")
            if body is not None
            else b"null"
        )
        signature = self._sign_key.sign(plaintext, padding.PKCS1v15(), hashes.SHA256())
        iv = os.urandom(12)
        ciphertext = AESGCM(self._aes_key).encrypt(iv, plaintext, None)
        encrypted_body = (
            base64.b64encode(iv).decode() + base64.b64encode(ciphertext).decode()
        )

        async with self._session.post(
            f"{self._base_url}{path}",
            data=encrypted_body.encode("utf-8"),
            headers={
                "Cookie": self._cookie_str(),
                "X-XSRF-TOKEN": self._cookies.get("XSRF-TOKEN", ""),
                "X-WCSSS-Content-Signature": base64.b64encode(signature).decode(),
                "Content-Type": "application/json",
                "Accept": "application/json, text/plain, */*",
                "Origin": self._base_url,
                "Referer": f"{self._base_url}/secure/my-account/energy-usage",
            },
            timeout=aiohttp.ClientTimeout(total=60),
        ) as resp:
            _collect_cookies(resp, self._cookies)
            text = await _read_text(resp)

            if resp.status == 401:
                raise PacificPowerAuthError("Session expired")
            if resp.status == 403:
                raise PacificPowerApiError(f"Access denied: {path}")
            if resp.status == 400 and text:
                try:
                    msg = (
                        json.loads(text)
                        .get("fault", {})
                        .get("faultmessage", text[:200])
                    )
                except (json.JSONDecodeError, ValueError):
                    msg = text[:200]
                raise PacificPowerApiError(f"API error: {msg}")
            if resp.status != 200:
                raise PacificPowerApiError(f"{path}: HTTP {resp.status}")

            try:
                resp_iv = base64.b64decode(text[:16])
                resp_ct = base64.b64decode(text[16:])
                return json.loads(
                    AESGCM(self._aes_key)
                    .decrypt(resp_iv, resp_ct, None)
                    .decode("utf-8")
                )
            except Exception:
                try:
                    return json.loads(text)
                except (json.JSONDecodeError, ValueError) as err:
                    raise PacificPowerApiError(
                        f"Unexpected response from {path}: {text[:200]}"
                    ) from err

    def _cookie_str(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self._cookies.items())
