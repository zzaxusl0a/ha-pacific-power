"""Base entity for the Pacific Power integration."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity import EntityDescription
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import (
    CONF_SERVICE_LABEL,
    CONF_UTILITY,
    DOMAIN,
    UTILITY_DOMAINS,
    UTILITY_PACIFIC_POWER,
)
from .coordinator import (
    PacificPowerConfigEntry,
    PacificPowerCoordinator,
    entry_stat_key,
)


def device_name(entry: PacificPowerConfigEntry) -> str:
    """The name of the device all of an entry's entities hang off."""
    data = entry.runtime_data.data
    service = entry.data.get(CONF_SERVICE_LABEL)
    place = f"{data.account.address} {service}" if service else data.account.address
    utility = entry.data.get(CONF_UTILITY, UTILITY_PACIFIC_POWER)
    return f"{UTILITY_DOMAINS[utility]['name']} {place}"


class PacificPowerEntity(CoordinatorEntity[PacificPowerCoordinator]):
    """An entity of one metered service."""

    _attr_has_entity_name = True

    def __init__(
        self,
        entry: PacificPowerConfigEntry,
        description: EntityDescription,
    ) -> None:
        super().__init__(entry.runtime_data)
        self.entity_description = description
        account_key = entry_stat_key(entry)
        self._attr_unique_id = f"{account_key}_{description.key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, account_key)},
            name=device_name(entry),
            manufacturer="PacifiCorp",
            model="Energy Usage",
            entry_type=DeviceEntryType.SERVICE,
        )
