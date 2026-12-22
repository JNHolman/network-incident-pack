"""Read-only NetBox-style device inventory lookup."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional
from urllib.parse import parse_qs, urljoin, urlsplit

from incidentpack.integrations.http import ApiError, JsonApiClient
from incidentpack.security import redact_secret_text
from incidentpack.validation import validate_https_endpoint


class NetBoxError(ApiError):
    """Raised when NetBox configuration or lookup data is invalid."""


@dataclass(frozen=True)
class NetBoxSettings:
    url: str
    token: str = field(repr=False)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "NetBoxSettings":
        values = env if env is not None else os.environ
        url = (values.get("NETBOX_URL") or "").strip().rstrip("/")
        token = (values.get("NETBOX_TOKEN") or "").strip()
        missing = [
            name
            for name, value in (("NETBOX_URL", url), ("NETBOX_TOKEN", token))
            if not value
        ]
        if missing:
            raise NetBoxError(f"Missing NetBox environment variable(s): {', '.join(missing)}")
        try:
            url = validate_https_endpoint(url, "NETBOX_URL")
        except ValueError as error:
            raise NetBoxError(str(error)) from error
        return cls(url=url, token=token)


@dataclass(frozen=True)
class NetBoxDevice:
    name: str
    address: str
    dns_name: str = ""
    site: str = ""
    role: str = ""



class NetBoxClient:
    """Minimal read-only client for the NetBox DCIM devices endpoint."""

    def __init__(self, settings: NetBoxSettings, http: Optional[JsonApiClient] = None) -> None:
        self.settings = settings
        self.http = http or JsonApiClient()

    def get_device(self, name: str) -> NetBoxDevice:
        device_name = name.strip()
        if not device_name:
            raise NetBoxError("NetBox device name cannot be empty")

        try:
            payload = self._dcim("devices", name=device_name, limit=2)
        except ApiError as error:
            raise NetBoxError(f"NetBox lookup failed: {error}") from error
        if not isinstance(payload, dict):
            raise NetBoxError("NetBox device response must be a JSON object")
        results = payload.get("results")
        if not isinstance(results, list):
            raise NetBoxError("NetBox device response is missing a results list")
        if not results:
            raise NetBoxError(f"Device '{device_name}' was not found in NetBox")
        if len(results) > 1:
            raise NetBoxError(f"Device lookup for '{device_name}' returned multiple matches")
        count = payload.get("count")
        if (
            type(count) is not int
            or count != 1
            or "next" not in payload
            or payload["next"] is not None
        ):
            raise NetBoxError("Incomplete NetBox device lookup")

        device = results[0]
        if not isinstance(device, dict):
            raise NetBoxError("NetBox device result must be a JSON object")
        if device.get("name") != device_name:
            raise NetBoxError("NetBox lookup did not confirm the requested device name")

        address, dns_name = self._primary_ip(device)
        site = self._named_object(device.get("site"))
        role = self._named_object(device.get("role") or device.get("device_role"))
        return NetBoxDevice(
            name=device_name,
            address=address,
            dns_name=dns_name,
            site=site,
            role=role,
        )

    @staticmethod
    def _named_object(value: object) -> str:
        if isinstance(value, dict):
            return str(value.get("name") or value.get("display") or "").strip()
        if isinstance(value, str):
            return value.strip()
        return ""

    @staticmethod
    def _primary_ip(device: Mapping[str, Any]) -> tuple[str, str]:
        primary = device.get("primary_ip4") or device.get("primary_ip")
        if not isinstance(primary, dict):
            raise NetBoxError("NetBox device has no primary IP address")
        address_value = str(primary.get("address") or "").strip()
        if not address_value:
            raise NetBoxError("NetBox primary IP object has no address")
        try:
            address = str(ipaddress.ip_interface(address_value).ip)
        except ValueError as error:
            raise NetBoxError(f"Invalid NetBox primary IP address: {address_value}") from error
        dns_name = str(primary.get("dns_name") or "").strip()
        return address, dns_name

    def _dcim(self, resource, **params):
        return self.http.request_json(
            "GET",
            f"{self.settings.url}/api/dcim/{resource}/",
            headers={"Authorization": f"Token {self.settings.token}", "Accept": "application/json"},
            params=params,
        )

    @staticmethod
    def _validate_continuation(endpoint, nxt, device_id, offset):
        url = urlsplit(urljoin(endpoint.geturl(), nxt))
        if (
            url.scheme != "https"
            or url.hostname != endpoint.hostname
            or (443 if url.port is None else url.port)
            != (443 if endpoint.port is None else endpoint.port)
            or url.username is not None
            or url.fragment
            or url.path != endpoint.path
            or "\\" in nxt
            or not nxt.isascii()
            or not nxt.isprintable()
            or any(c.isspace() for c in nxt)
        ):
            raise NetBoxError("Unsafe continuation")
        query = parse_qs(url.query, strict_parsing=True, keep_blank_values=True)
        if (
            query.get("offset") != [str(offset)]
            or query.get("device_id") != [str(device_id)]
            or set(query) - {"device_id", "limit", "offset"}
        ):
            raise NetBoxError("Unexpected pagination scope")

    def _device_state(self, device_id):
        page = self._dcim("devices", id=device_id, limit=2)
        if (
            type(page["count"]) is not int
            or not isinstance(page["results"], list)
            or page["next"] is not None
        ):
            return "unavailable"
        if page["count"] == 0 and page["results"] == []:
            return "unmatched"
        if (
            page["count"] != 1
            or len(page["results"]) != 1
            or type(page["results"][0]["id"]) is not int
            or page["results"][0]["id"] != device_id
        ):
            return "unavailable"
        return "partial"

    def _interfaces(self, device_id):
        """NetBox 4.2 offset pagination. Rebuild requests from trusted inputs only."""
        offset = 0
        count = None
        seen = set()
        endpoint = urlsplit(f"{self.settings.url}/api/dcim/interfaces/")
        for _ in range(100):
            page = self._dcim("interfaces", device_id=device_id, limit=100, offset=offset)
            total, rows = page["count"], page["results"]
            if (
                type(total) is not int
                or not 0 <= total <= 10000
                or count not in (None, total)
                or not isinstance(rows, list)
                or len(rows) > 100
            ):
                raise NetBoxError("Invalid interface page")
            count = total
            for row in rows:
                if row["device"]["id"] != device_id or row["id"] in seen or len(seen) >= count:
                    raise NetBoxError("Inconsistent interface page")
                seen.add(row["id"])
                yield row
            nxt = page["next"]
            if nxt is None:
                if len(seen) != count:
                    raise NetBoxError("Incomplete interface pages")
                return
            if not rows or len(seen) >= count or not isinstance(nxt, str):
                raise NetBoxError("Invalid continuation")
            offset = len(seen)
            self._validate_continuation(endpoint, nxt, device_id, offset)
        raise NetBoxError("Page limit reached")

    def topology(self, targets):
        """Read direct interface peers only. Peer records never select SSH destinations."""
        states = {}
        links = {}
        partners = {}
        declared = set()
        # IOS-XE records use names, so numeric reciprocity alone is insufficient.
        bindings = {}
        ambiguous = set()

        def endpoint(row):
            end = endpoint_record(row)
            key = (end["device_id"], end["name"])
            number = end["interface_id"]
            if bindings.setdefault(key, number) != number:
                ambiguous.add(key)
            return end

        for name, device_id in targets.items():
            states[name] = "unmatched"
            if device_id is None:
                continue
            states[name] = "unavailable"
            try:
                states[name] = self._device_state(device_id)
                if states[name] != "partial":
                    continue
                for row in self._interfaces(device_id):
                    local = endpoint(row)
                    peers = row["link_peers"]
                    if not isinstance(peers, list):
                        raise NetBoxError("Invalid peers")
                    if not peers:
                        if row.get("cable") is not None:
                            raise NetBoxError("Missing cable peer")
                        continue
                    if row["link_peers_type"] != "dcim.interface" or len(peers) != 1:
                        raise NetBoxError("Unsupported cable termination")
                    remote = endpoint(peers[0])
                    pair = sorted([local, remote], key=lambda end: end["interface_id"])
                    key = tuple(end["interface_id"] for end in pair)
                    if key[0] == key[1] or any(partners.get(i, key) != key for i in key):
                        raise NetBoxError("Ambiguous link")
                    for i in key:
                        partners[i] = key
                    if links.setdefault(key, pair) != pair:
                        raise NetBoxError("Conflicting link")
                    declared.add(local["interface_id"])
                states[name] = "complete"
            except (ApiError, ValueError, KeyError, IndexError, TypeError):
                # Preserve only validated links and fixed outcomes, never response bodies.
                continue
        # Check reciprocity after all pages, independent of selection order.
        selected = {device_id: name for name, device_id in targets.items()}
        for device_id, _ in ambiguous:
            name = selected.get(device_id)
            if states.get(name) == "complete":
                states[name] = "partial"
        confirmed = []
        for key in sorted(links):
            pair = links[key]
            internal = all(end["device_id"] in selected for end in pair)
            conflict = any((end["device_id"], end["name"]) in ambiguous for end in pair)
            if conflict or (internal and not declared.issuperset(key)):
                for end in pair:
                    name = selected.get(end["device_id"])
                    if states.get(name) == "complete":
                        states[name] = "partial"
                continue
            confirmed.append(pair)
        return states, confirmed


def endpoint_record(row):
    device_id, interface_id, name = row["device"]["id"], row["id"], row["name"]
    if (
        any(type(i) is not int or i <= 0 for i in (device_id, interface_id))
        or not isinstance(name, str)
        or not name.isprintable()
        or not 0 < len(name) <= 128
        or redact_secret_text(name) != name
    ):
        raise NetBoxError("Invalid interface endpoint")
    return {"device_id": device_id, "interface_id": interface_id, "name": name}
