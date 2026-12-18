"""Sensors for the Pacific Power integration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import CONF_MFA
from .coordinator import (
    SYNC_PHASES,
    PacificPowerConfigEntry,
    PacificPowerData,
)
from .entity import PacificPowerEntity

PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class PacificPowerSensorDescription(SensorEntityDescription):
    """Describe a Pacific Power sensor."""

    value_fn: Callable[[PacificPowerData], datetime | str | None]
    attributes_fn: Callable[[PacificPowerData], dict[str, Any]] | None = None
    mfa_only: bool = False


def _sync_attributes(data: PacificPowerData) -> dict[str, Any]:
    attrs: dict[str, Any] = {}
    if data.sync_phone:
        attrs["phone"] = data.sync_phone
    if data.sync_attempts_left is not None:
        attrs["attempts_left"] = data.sync_attempts_left
    if data.sync_error:
        attrs["error"] = data.sync_error
    return attrs


SENSOR_DESCRIPTIONS: tuple[PacificPowerSensorDescription, ...] = (
    PacificPowerSensorDescription(
        key="last_data_received",
        translation_key="last_data_received",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda data: data.last_data_received,
    ),
    PacificPowerSensorDescription(
        key="last_updated",
        translation_key="last_updated",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda data: data.last_updated,
    ),
    # Where a dashboard-driven sync stands; only accounts that sync by hand.
    PacificPowerSensorDescription(
        key="sync_status",
        translation_key="sync_status",
        device_class=SensorDeviceClass.ENUM,
        options=list(SYNC_PHASES),
        value_fn=lambda data: data.sync_phase,
        attributes_fn=_sync_attributes,
        mfa_only=True,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: PacificPowerConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Pacific Power sensors."""
    mfa = bool(entry.data.get(CONF_MFA))
    async_add_entities(
        [
            PacificPowerSensor(entry, description)
            for description in SENSOR_DESCRIPTIONS
            if mfa or not description.mfa_only
        ]
    )


class PacificPowerSensor(PacificPowerEntity, SensorEntity):
    """A sensor for Pacific Power."""

    entity_description: PacificPowerSensorDescription

    @property
    def native_value(self) -> datetime | str | None:
        """Return the sensor value."""
        if self.coordinator.data:
            return self.entity_description.value_fn(self.coordinator.data)
        return None

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return details of the sync, for the status sensor."""
        fn = self.entity_description.attributes_fn
        if fn is None or not self.coordinator.data:
            return None
        return fn(self.coordinator.data)
