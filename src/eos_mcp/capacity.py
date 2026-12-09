"""Shared per-device eAPI capacity and diagnostic reservation lifecycle."""

import asyncio
from collections import Counter
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from .config import Config
from .models import CapacitySnapshot, DeviceCapacity, Operation, ReservationView, SlotCounts


class Reservation(BaseModel):
    """Loop-local state for a queued or admitted eAPI operation."""

    model_config = ConfigDict(arbitrary_types_allowed=True)
    host: str
    kind: Operation
    future: asyncio.Future[None] = Field(exclude=True, repr=False)
    identifier: str = Field(default_factory=lambda: str(uuid4()))
    reserved_at: str = ""
    uncertain_since: str | None = None
    releases_at: str | None = None
    reason: str | None = None
    timer: asyncio.TimerHandle | None = Field(default=None, exclude=True, repr=False)

    def snapshot(self) -> ReservationView:
        """Return the public fields for an admitted diagnostic."""
        if self.kind == "read":
            raise ValueError("Read operations have no diagnostic reservation")
        return ReservationView(
            reservation_id=self.identifier,
            inventory_hostname=self.host,
            diagnostic=self.kind,
            reserved_at=self.reserved_at,
            state="uncertain" if self.reason else "active",
            uncertain_since=self.uncertain_since,
            releases_at=self.releases_at,
            reason_code=self.reason,
        )


class Capacity:
    def __init__(self, config: Config):
        """Initialize the configured limits and loop-local slot state."""
        self.shared_limit = config.device_concurrency
        self.host_limit = config.diagnostics.device_concurrency
        self.global_limit = config.diagnostics.max_concurrent_diagnostics
        self.capture_limit = config.diagnostics.capture_device_concurrency
        self.running: dict[str, Reservation] = {}
        self.waiting: list[Reservation] = []
        self.reads: Counter[str] = Counter()
        self.diagnostics: Counter[str] = Counter()
        self.captures: Counter[str] = Counter()
        self.total_diagnostics = 0

    async def acquire(self, host: str, kind: Operation) -> Reservation:
        """Wait for a slot and clean up if the waiter is cancelled."""
        reservation = Reservation(
            host=host, kind=kind, future=asyncio.get_running_loop().create_future()
        )
        self.waiting.append(reservation)
        self._grant()
        try:
            await reservation.future
        except asyncio.CancelledError:
            if reservation.identifier in self.running:
                self.release(reservation)
            elif reservation in self.waiting:
                self.waiting.remove(reservation)
            raise
        return reservation

    def _headroom(self, host: str) -> int:
        """Calculate available diagnostic slots for one host."""
        return max(
            0,
            min(
                self.shared_limit - self.reads[host] - self.diagnostics[host],
                self.host_limit - self.diagnostics[host],
                self.global_limit - self.total_diagnostics,
            ),
        )

    def _grant(self) -> None:
        """Admit queued operations in order when their limits permit it."""
        pending = []
        for slot in self.waiting:
            if slot.future.cancelled():
                continue
            host = slot.host
            if slot.kind == "read":
                allowed = self.reads[host] + self.diagnostics[host] < self.shared_limit
            else:
                allowed = self._headroom(host) > 0 and (
                    slot.kind != "packet_capture" or self.captures[host] < self.capture_limit
                )
            if not allowed:
                pending.append(slot)
                continue
            self.running[slot.identifier] = slot
            if slot.kind == "read":
                self.reads[host] += 1
            else:
                self.diagnostics[host] += 1
                self.total_diagnostics += 1
                if slot.kind == "packet_capture":
                    self.captures[host] += 1
                slot.reserved_at = datetime.now(UTC).isoformat()
            slot.future.set_result(None)
        self.waiting = pending

    def release(self, slot: Reservation) -> None:
        """Free a reservation and admit queued operations."""
        if slot.identifier not in self.running:
            return
        del self.running[slot.identifier]
        if slot.timer:
            slot.timer.cancel()
        if slot.kind == "read":
            self.reads[slot.host] -= 1
        else:
            self.total_diagnostics -= 1
            self.diagnostics[slot.host] -= 1
            if slot.kind == "packet_capture":
                self.captures[slot.host] -= 1
        self._grant()

    def mark_uncertain(self, slot: Reservation, reason: str, hold_ms: int) -> None:
        """Retain a slot temporarily when remote completion is unknown."""
        if slot.identifier not in self.running or slot.reason is not None:
            return
        now = datetime.now(UTC)
        slot.reason = reason
        slot.uncertain_since = now.isoformat()
        slot.releases_at = (now + timedelta(milliseconds=hold_ms)).isoformat()
        slot.timer = asyncio.get_running_loop().call_later(hold_ms / 1000, self.release, slot)

    def close(self) -> None:
        """Cancel queued work and release held reservations."""
        for slot in self.waiting:
            slot.future.cancel()
        self.waiting.clear()
        for slot in list(self.running.values()):
            self.release(slot)

    def snapshot(self) -> CapacitySnapshot:
        """Report sanitized capacity counters and active diagnostic reservations."""
        devices: dict[str, DeviceCapacity] = {}

        def count(slot: Reservation, *, queued: bool) -> None:
            """Accumulate one slot into the host and diagnostic counts."""
            if slot.host not in devices:
                devices[slot.host] = DeviceCapacity(inventory_hostname=slot.host)
            device = devices[slot.host]
            if slot.kind == "read":
                if queued:
                    device.read_queued_count += 1
                else:
                    device.read_active_count += 1
                return
            if slot.kind not in device.kinds:
                device.kinds[slot.kind] = SlotCounts()
            kind = device.kinds[slot.kind]
            if queued:
                device.queued_count += 1
                kind.queued_count += 1
            elif slot.reason:
                device.uncertain_count += 1
                kind.uncertain_count += 1
            else:
                device.active_count += 1
                kind.active_count += 1

        diagnostics = [slot for slot in self.running.values() if slot.kind != "read"]
        for slot in self.running.values():
            count(slot, queued=False)
        for slot in self.waiting:
            if not slot.future.cancelled():
                count(slot, queued=True)
        for host, device in devices.items():
            device.available_count = self._headroom(host)
        uncertain = sum(slot.reason is not None for slot in diagnostics)
        return CapacitySnapshot(
            limit=self.global_limit,
            device_limit=self.host_limit,
            eapi_device_limit=self.shared_limit,
            available_count=self.global_limit - self.total_diagnostics,
            active_count=len(diagnostics) - uncertain,
            uncertain_count=uncertain,
            queued_count=sum(device.queued_count for device in devices.values()),
            devices=[devices[name] for name in sorted(devices)],
            reservations=[slot.snapshot() for slot in diagnostics],
        )
