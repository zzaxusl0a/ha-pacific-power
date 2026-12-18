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
    # Masked on the dashboard. The state is still recorded like any other
    # entity's unless the recorder is told to exclude it; the README says how.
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
        """The code waiting to be submitted, empty once it's used."""
        return self.coordinator.pending_code

    async def async_set_value(self, value: str) -> None:
        """Hold the code for the Sync button."""
        self.coordinator.pending_code = value.strip()
        self.async_write_ha_state()
