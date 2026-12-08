"""Shared per-device eAPI capacity and diagnostic reservation lifecycle."""

import asyncio
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import uuid4

from .config import Config

Kind = Literal["read", "ping", "packet_capture"]


@dataclass(eq=False)
class Reservation:
    host: str
    kind: Kind
    future: asyncio.Future[None]
    identifier: str = ""
    reserved_at: str = ""
    uncertain_since: str | None = None
    releases_at: str | None = None
    reason: str | None = None
    timer: asyncio.TimerHandle | None = None

    def snapshot(self) -> dict[str, Any]:
        result = {
            "reservation_id": self.identifier,
            "inventory_hostname": self.host,
            "diagnostic": self.kind,
            "reserved_at": self.reserved_at,
            "state": "uncertain" if self.reason else "active",
        }
        if self.reason:
            result.update(
                uncertain_since=self.uncertain_since,
                releases_at=self.releases_at,
                reason_code=self.reason,
            )
        return result


class Capacity:
    def __init__(self, config: Config):
        self.shared_limit = config.device_concurrency
        self.host_limit = config.diagnostics.device_concurrency
        self.global_limit = config.diagnostics.max_concurrent_diagnostics
        self.capture_limit = config.diagnostics.capture_device_concurrency
        self.running: dict[Reservation, None] = {}
        self.waiting: list[Reservation] = []
        self.reads: Counter[str] = Counter()
        self.diagnostics: Counter[str] = Counter()
        self.captures: Counter[str] = Counter()
        self.total_diagnostics = 0

    async def acquire(self, host: str, kind: Kind) -> Reservation:
        reservation = Reservation(host, kind, asyncio.get_running_loop().create_future())
        self.waiting.append(reservation)
        self._grant()
        try:
            await reservation.future
        except asyncio.CancelledError:
            if reservation in self.running:
                self.release(reservation)
            elif reservation in self.waiting:
                self.waiting.remove(reservation)
            raise
        return reservation

    def _headroom(self, host: str) -> int:
        return max(
            0,
            min(
                self.shared_limit - self.reads[host] - self.diagnostics[host],
                self.host_limit - self.diagnostics[host],
                self.global_limit - self.total_diagnostics,
            ),
        )

    def _grant(self) -> None:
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
            self.running[slot] = None
            if slot.kind == "read":
                self.reads[host] += 1
            else:
                self.diagnostics[host] += 1
                self.total_diagnostics += 1
                if slot.kind == "packet_capture":
                    self.captures[host] += 1
                slot.identifier = str(uuid4())
                slot.reserved_at = datetime.now(UTC).isoformat()
            slot.future.set_result(None)
        self.waiting = pending

    def release(self, slot: Reservation) -> None:
        if slot not in self.running:
            return
        del self.running[slot]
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
        if slot not in self.running or slot.reason is not None:
            return
        now = datetime.now(UTC)
        slot.reason = reason
        slot.uncertain_since = now.isoformat()
        slot.releases_at = (now + timedelta(milliseconds=hold_ms)).isoformat()
        slot.timer = asyncio.get_running_loop().call_later(hold_ms / 1000, self.release, slot)

    def close(self) -> None:
        for slot in self.waiting:
            slot.future.cancel()
        self.waiting.clear()
        for slot in list(self.running):
            self.release(slot)

    def snapshot(self) -> dict[str, Any]:
        devices: dict[str, dict[str, Any]] = {}

        def counts() -> dict[str, int]:
            return {"active_count": 0, "queued_count": 0, "uncertain_count": 0}

        def count(slot: Reservation, *, queued: bool) -> None:
            device = devices.setdefault(
                slot.host,
                {
                    "inventory_hostname": slot.host,
                    **counts(),
                    "read_active_count": 0,
                    "read_queued_count": 0,
                    "kinds": {},
                },
            )
            if slot.kind == "read":
                device["read_queued_count" if queued else "read_active_count"] += 1
                return
            field = (
                "queued_count" if queued else "uncertain_count" if slot.reason else "active_count"
            )
            device[field] += 1
            device["kinds"].setdefault(slot.kind, counts())[field] += 1

        diagnostics = [slot for slot in self.running if slot.kind != "read"]
        for slot in self.running:
            count(slot, queued=False)
        for slot in self.waiting:
            if not slot.future.cancelled():
                count(slot, queued=True)
        for host, device in devices.items():
            device["available_count"] = self._headroom(host)
        uncertain = sum(slot.reason is not None for slot in diagnostics)
        return {
            "limit": self.global_limit,
            "device_limit": self.host_limit,
            "eapi_device_limit": self.shared_limit,
            "available_count": self.global_limit - self.total_diagnostics,
            "active_count": len(diagnostics) - uncertain,
            "uncertain_count": uncertain,
            "queued_count": sum(device["queued_count"] for device in devices.values()),
            "devices": [devices[name] for name in sorted(devices)],
            "reservations": [slot.snapshot() for slot in diagnostics],
        }
