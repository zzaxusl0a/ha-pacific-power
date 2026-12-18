"""Text entity for the verification code of a dashboard-driven sync."""

from __future__ import annotations

from homeassistant.components.text import TextEntity, TextEntityDescription, TextMode
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import CONF_MFA
from .coordinator import PacificPowerConfigEntry
from .entity import PacificPowerEntity

PARALLEL_UPDATES = 1

CODE_DESCRIPTION = TextEntityDescription(
    key="verification_code",
    translation_key="verification_code",
    # Write-only: what's typed goes to the coordinator and the state stays
    # empty, so the code is never recorded. The sync status sensor shows
    # "Code entered" instead. Masked too, for the moment it's on screen.
    mode=TextMode.PASSWORD,
    native_min=0,
    native_max=16,
    pattern=r"[0-9]*",
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: PacificPowerConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the code entity for an account that syncs by hand."""
    if not entry.data.get(CONF_MFA):
        return
    async_add_entities([PacificPowerCodeText(entry, CODE_DESCRIPTION)])


class PacificPowerCodeText(PacificPowerEntity, TextEntity):
    """Where the texted code is typed before pressing Sync."""

    @property
    def native_value(self) -> str:
        """Always empty: the code is never exposed as state."""
        return ""

    async def async_set_value(self, value: str) -> None:
        """Hand the code to the coordinator for the Sync button."""
        self.coordinator.set_pending_code(value)
