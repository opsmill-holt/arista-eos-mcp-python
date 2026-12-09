import asyncio

from eos_mcp.capacity import Capacity
from eos_mcp.config import Config


def test_capacity_skips_blocked_waiters_and_recovers_expired_reservations() -> None:
    """Check admission fairness and expiry of an uncertain slot."""
    config = Config.model_validate(
        {
            "deviceConcurrency": 2,
            "diagnostics": {"deviceConcurrency": 1, "maxConcurrentDiagnostics": 2},
        }
    )

    async def run() -> None:
        """Exercise simultaneous reads and diagnostics at different limits."""
        capacity = Capacity(config)
        first = await capacity.acquire("eos1", "packet_capture")
        queued = asyncio.create_task(capacity.acquire("eos1", "ping"))
        await asyncio.sleep(0)
        read = await capacity.acquire("eos1", "read")
        other = await capacity.acquire("eos2", "ping")

        view = capacity.snapshot()
        assert view.active_count == 2
        assert view.queued_count == 1
        assert view.devices[0].read_active_count == 1
        assert view.devices[0].kinds["ping"].queued_count == 1

        capacity.release(other)
        capacity.mark_uncertain(first, "operation_aborted", 10)
        assert not queued.done()
        assert capacity.snapshot().uncertain_count == 1

        next_slot = await asyncio.wait_for(queued, 1)
        assert next_slot.kind == "ping"
        assert capacity.snapshot().uncertain_count == 0
        capacity.release(next_slot)
        capacity.release(read)
        assert capacity.snapshot().devices == []

    asyncio.run(run())


def test_cancelling_a_queued_read_does_not_consume_a_slot() -> None:
    """Verify that a cancelled waiter never blocks the next read."""

    async def run() -> None:
        """Fill the device's read slots and cancel a queued request."""
        capacity = Capacity(Config())
        active = [await capacity.acquire("eos1", "read") for _ in range(3)]
        cancelled = asyncio.create_task(capacity.acquire("eos1", "read"))
        next_read = asyncio.create_task(capacity.acquire("eos1", "read"))
        await asyncio.sleep(0)
        assert capacity.snapshot().devices[0].read_queued_count == 2
        cancelled.cancel()
        await asyncio.gather(cancelled, return_exceptions=True)
        capacity.release(active.pop())

        active.append(await asyncio.wait_for(next_read, 1))
        assert capacity.snapshot().devices[0].read_active_count == 3
        assert capacity.snapshot().devices[0].read_queued_count == 0
        for slot in active:
            capacity.release(slot)
        assert capacity.snapshot().devices == []

    asyncio.run(run())
