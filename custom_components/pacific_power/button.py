"""Buttons that run a sync from a dashboard (accounts with MFA)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from homeassistant.components.button import ButtonEntity, ButtonEntityDescription
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import CONF_MFA, DOMAIN
from .coordinator import PacificPowerConfigEntry, PacificPowerCoordinator
from .entity import PacificPowerEntity

PARALLEL_UPDATES = 1


@dataclass(frozen=True, kw_only=True)
class PacificPowerButtonDescription(ButtonEntityDescription):
    """Describe a Pacific Power button."""

    press_fn: Callable[[PacificPowerCoordinator], Awaitable[str]]


BUTTON_DESCRIPTIONS: tuple[PacificPowerButtonDescription, ...] = (
    PacificPowerButtonDescription(
        key="request_code",
        translation_key="request_code",
        press_fn=lambda coordinator: coordinator.async_request_code(),
    ),
    PacificPowerButtonDescription(
        key="sync",
        translation_key="sync",
        press_fn=lambda coordinator: coordinator.async_submit_code(),
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: PacificPowerConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the sync buttons for an account that syncs by hand."""
    if not entry.data.get(CONF_MFA):
        return
    async_add_entities(
        [PacificPowerButton(entry, description) for description in BUTTON_DESCRIPTIONS]
    )


class PacificPowerButton(PacificPowerEntity, ButtonEntity):
    """A button that moves a dashboard-driven sync along."""

    entity_description: PacificPowerButtonDescription

    async def async_press(self) -> None:
        """Run the step, and surface a failure as an error the UI shows."""
        coordinator = self.coordinator
        phase = await self.entity_description.press_fn(coordinator)
        if coordinator.sync_phase_is_error(phase):
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key=f"sync_{phase}",
                translation_placeholders={"error": coordinator.sync_error_message},
            )
