"""In-process event bus that pushes live updates to browsers over Server-Sent Events."""

from __future__ import annotations

import json
import queue
import threading

_subscribers: set[queue.Queue] = set()
_lock = threading.Lock()


def publish(event: str, data: dict) -> None:
    message = f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
    with _lock:
        subscribers = list(_subscribers)
    for q in subscribers:
        try:
            q.put_nowait(message)
        except queue.Full:
            pass  # a stalled client simply misses updates


def stream(initial: list[tuple[str, dict]] | None = None):
    """Generator for a text/event-stream response."""
    q: queue.Queue = queue.Queue(maxsize=200)
    with _lock:
        _subscribers.add(q)
    try:
        yield "retry: 3000\n\n"
        for event, data in initial or []:
            yield f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
        while True:
            try:
                yield q.get(timeout=15)
            except queue.Empty:
                yield ": keep-alive\n\n"
    finally:
        with _lock:
            _subscribers.discard(q)


def client_count() -> int:
    with _lock:
        return len(_subscribers)
