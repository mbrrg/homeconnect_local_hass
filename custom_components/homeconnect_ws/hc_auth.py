"""
Home Connect appliance profile downloader.

Uses the same Authorization Code + PKCE flow, client ID, and redirect URI as
the bruestel/homeconnect-profile-downloader tool. The user signs in via their
browser and pastes the resulting redirect URL back.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import logging
import os
import zipfile
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlencode, urlparse

import aiohttp

if TYPE_CHECKING:
    from collections.abc import Iterable

_LOGGER = logging.getLogger(__name__)

CLIENT_ID = "9B75AC9EC512F36C84256AC47D813E2C1DD0D6520DF774B020E1E6E2EB29B1F3"
REDIRECT_URI = "hcauth://auth/prod"
SCOPE = (
    "Control DeleteAppliance IdentifyAppliance Images Monitor ReadAccount "
    "ReadOrigApi Settings WriteAppliance WriteOrigApi"
)

REGION_MAP = {
    "EU": ("https://api.home-connect.com", "https://eu.services.home-connect.com"),
    "NA": ("https://api-rna.home-connect.com", "https://na.services.home-connect.com"),
    "CN": ("https://api.home-connect.cn", "https://cn.services.home-connect.cn"),
}

URLENCODED = {"Content-Type": "application/x-www-form-urlencoded"}
REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=30)
HTTP_OK = 200
HTTP_UNAUTHORIZED = 401


class HCAuthError(Exception):
    """Raised on authentication or profile-download failure."""


@dataclass
class HCAppliance:
    """Appliance profile data."""

    ha_id: str
    brand: str
    vib: str
    mac: str
    appliance_type: str
    identifier: str
    connection_type: str
    key: str
    iv: str | None
    feature_mapping_filename: str
    device_description_filename: str
    device_description_xml: bytes = field(default=b"", repr=False)
    feature_mapping_xml: bytes = field(default=b"", repr=False)

    def to_profile_dict(self) -> dict[str, Any]:
        """Return the profile info dict, matching the manual upload format."""
        profile: dict[str, Any] = {
            "haId": self.ha_id,
            "brand": self.brand,
            "vib": self.vib,
            "mac": self.mac,
            "type": self.appliance_type,
            "identifier": self.identifier,
            "connectionType": self.connection_type,
            "key": self.key,
            "featureMappingFileName": self.feature_mapping_filename,
            "deviceDescriptionFileName": self.device_description_filename,
        }
        if self.iv:
            profile["iv"] = self.iv
        return profile


def _b64url_nopad(data: bytes) -> str:
    """Return url-safe base64 of ``data`` without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _generate_code_verifier() -> str:
    """Generate a PKCE code verifier."""
    return _b64url_nopad(os.urandom(32))


def _generate_code_challenge(verifier: str) -> str:
    """Generate a PKCE code challenge from ``verifier``."""
    return _b64url_nopad(hashlib.sha256(verifier.encode()).digest())


def _generate_nonce(length: int = 16) -> str:
    """Generate a random nonce."""
    return _b64url_nopad(os.urandom(length))


def _decode_jwt_sub(access_token: str) -> str:
    """Read the ``sub`` (account ID) claim from a JWT payload without verifying it."""
    parts = access_token.split(".")
    min_jwt_parts = 2
    if len(parts) < min_jwt_parts:
        msg = "Access token is not a valid JWT"
        raise HCAuthError(msg)
    payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
    except (ValueError, binascii.Error) as err:
        msg = "Could not decode access token"
        raise HCAuthError(msg) from err
    sub = payload.get("sub")
    if not sub:
        msg = "Could not extract account ID from token"
        raise HCAuthError(msg)
    return sub


class HCProfileDownloader:
    """Downloads Home Connect appliance profiles via Authorization Code + PKCE."""

    def __init__(self, session: aiohttp.ClientSession, region: str = "EU") -> None:
        self.region = region.upper()
        if self.region not in REGION_MAP:
            msg = f"Invalid region '{region}'. Use EU, NA, or CN."
            raise ValueError(msg)
        self._session = session
        self.api_base, self.asset_base = REGION_MAP[self.region]
        self._code_verifier = _generate_code_verifier()
        self._state = _generate_nonce()

    def get_authorize_url(self) -> str:
        """Build the authorization URL the user must open in their browser."""
        params = {
            "redirect_url": REDIRECT_URI,
            "client_id": CLIENT_ID,
            "response_type": "code",
            "prompt": "login",
            "code_challenge_method": "S256",
            "code_challenge": _generate_code_challenge(self._code_verifier),
            "state": self._state,
            "nonce": _generate_nonce(),
            "scope": SCOPE,
        }
        return f"{self.api_base}/security/oauth/authorize?{urlencode(params)}"

    def extract_code_from_redirect(self, redirect_url: str) -> str:
        """Extract the authorization code from the redirect URL the user pastes back."""
        parsed = urlparse(redirect_url)
        params = parse_qs(parsed.query)
        if "code" not in params:
            params = parse_qs(parsed.fragment)
        if "code" not in params:
            msg = (
                "No authorization code found in the URL. "
                "Make sure you copied the full redirect URL."
            )
            raise HCAuthError(msg)
        if params.get("state", [None])[0] != self._state:
            msg = "State mismatch. Please restart the sign-in process."
            raise HCAuthError(msg)
        return params["code"][0]

    async def async_get_access_token(self, code: str) -> str:
        """Exchange the authorization code for an access token."""
        async with self._session.post(
            f"{self.api_base}/security/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code_verifier": self._code_verifier,
                "code": code,
                "redirect_uri": REDIRECT_URI,
            },
            headers=URLENCODED,
            timeout=REQUEST_TIMEOUT,
        ) as resp:
            text = await resp.text()
            status = resp.status
        if not text.strip():
            msg = "Token endpoint returned empty response."
            raise HCAuthError(msg)
        try:
            data = json.loads(text)
        except json.JSONDecodeError as err:
            msg = f"Token endpoint returned non-JSON ({status})"
            raise HCAuthError(msg) from err
        if status != HTTP_OK:
            msg = f"Token request failed ({status})"
            raise HCAuthError(msg)
        token = data.get("access_token")
        if not token:
            msg = "No access_token in token response"
            raise HCAuthError(msg)
        return token

    async def _async_get_json(self, url: str, headers: dict[str, str]) -> Any:
        """GET ``url`` and return parsed JSON, raising HCAuthError on failure."""
        async with self._session.get(url, headers=headers, timeout=REQUEST_TIMEOUT) as resp:
            if resp.status == HTTP_UNAUTHORIZED:
                msg = "Unauthorized. The selected region may be wrong."
                raise HCAuthError(msg)
            if resp.status != HTTP_OK:
                msg = f"Request failed ({resp.status})"
                raise HCAuthError(msg)
            return await resp.json(content_type=None)

    async def async_get_appliances(self, access_token: str) -> list[HCAppliance]:
        """Fetch and unpack appliance profiles using the access token."""
        hc_id = _decode_jwt_sub(access_token)
        auth_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
        }

        data = await self._async_get_json(
            f"{self.asset_base}/api/account/v2/accounts/{hc_id}/paired-appliances",
            auth_headers,
        )
        all_appliances: Iterable[dict[str, Any]] = data.get("appliances", [])
        appliances = [a for a in all_appliances if not a.get("isDemo")]
        _LOGGER.debug("Found %d paired appliance(s)", len(appliances))
        if not appliances:
            msg = "No appliances found on this account."
            raise HCAuthError(msg)

        results: list[HCAppliance] = []
        for appliance in appliances:
            ha_id: str = appliance.get("haId", "")

            enc_data: dict[str, Any] = {}
            try:
                enc_data = await self._async_get_json(
                    f"{self.asset_base}/api/appliance/v2/appliances/{ha_id}/encryption-information",
                    auth_headers,
                )
            except HCAuthError as err:
                _LOGGER.warning("No encryption data for %s: %s", ha_id, err)

            if enc_data.get("tls", {}).get("key"):
                connection_type, key, iv = "TLS", enc_data["tls"]["key"], None
            elif enc_data.get("aes", {}).get("key"):
                connection_type = "AES"
                key = enc_data["aes"]["key"]
                iv = enc_data["aes"].get("iv")
            else:
                _LOGGER.warning("No encryption key for %s, skipping", ha_id)
                continue
            _LOGGER.debug("Got encryption info for %s (mode=%s)", ha_id, connection_type)

            desc_xml, feat_xml = await self._async_get_iddf(ha_id, access_token)

            results.append(
                HCAppliance(
                    ha_id=ha_id,
                    brand=(appliance.get("brand") or "").upper(),
                    vib=appliance.get("vib", ""),
                    mac=appliance.get("mac", ha_id.rsplit("-", 1)[-1]),
                    appliance_type=appliance.get("haType") or appliance.get("type", ""),
                    identifier=ha_id,
                    connection_type=connection_type,
                    key=key,
                    iv=iv,
                    feature_mapping_filename=f"{ha_id}_FeatureMapping.xml",
                    device_description_filename=f"{ha_id}_DeviceDescription.xml",
                    device_description_xml=desc_xml,
                    feature_mapping_xml=feat_xml,
                )
            )

        return results

    async def _async_get_iddf(self, ha_id: str, access_token: str) -> tuple[bytes, bytes]:
        """Download and unpack the IDDF ZIP (device description + feature mapping)."""
        desc_xml = b""
        feat_xml = b""
        async with self._session.get(
            f"{self.asset_base}/api/iddf/v1/iddf/{ha_id}",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=REQUEST_TIMEOUT,
        ) as resp:
            if resp.status != HTTP_OK:
                _LOGGER.warning("IDDF fetch failed for %s (%s)", ha_id, resp.status)
                return desc_xml, feat_xml
            raw = await resp.read()
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zip_file:
                for name in zip_file.namelist():
                    if name.endswith("_DeviceDescription.xml"):
                        desc_xml = zip_file.read(name)
                    elif name.endswith("_FeatureMapping.xml"):
                        feat_xml = zip_file.read(name)
        except zipfile.BadZipFile:
            _LOGGER.warning("Could not parse IDDF ZIP for %s", ha_id)
        return desc_xml, feat_xml
