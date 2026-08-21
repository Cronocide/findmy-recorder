"""Topic name ↔ SHA-1 hash.

APNs packets identify their topic only by hash, so every hash we might receive has to be
registered before it arrives or the packet is unattributable.

The set to subscribe is the six Find My subservices, the SearchParty container topic,
**and** ``com.apple.private.ids``. That last one is SPEC's critical gotcha: the parent
topic is the courier gate for peer delivery. Without it, Find My packets never arrive
even though the concrete subservices are registered — and there is no error, just
silence.
"""

from __future__ import annotations

from hashlib import sha1

from ..ids._const import (
    ALLOY_MULTIPLEX,
    FIND_MY_SUBSERVICES,
    TOPIC_PARENT,
    TOPIC_SEARCHPARTY,
)


def topic_hash(topic: str) -> bytes:
    """The 20-byte SHA-1 APNs identifies a topic by."""
    return sha1(topic.encode()).digest()  # noqa: S324 - the protocol's choice, not ours


def subscription_topics() -> tuple[str, ...]:
    """Everything the receiver must declare interest in.

    Dropping ``TOPIC_PARENT`` from this tuple is the single easiest way to make the whole
    pipeline hang with no error; see the module docstring.
    """
    return (*FIND_MY_SUBSERVICES, TOPIC_SEARCHPARTY, TOPIC_PARENT, ALLOY_MULTIPLEX)


class TopicMap:
    """Two-way map between topic names and their hashes."""

    def __init__(self, topics: tuple[str, ...] | list[str] | None = None) -> None:
        self._by_hash: dict[bytes, str] = {}
        for topic in topics if topics is not None else subscription_topics():
            self.add(topic)

    def add(self, topic: str) -> bytes:
        digest = topic_hash(topic)
        self._by_hash[digest] = topic
        return digest

    def name(self, digest: bytes | None) -> str | None:
        """The topic name for a hash, or ``None`` if we never registered it."""
        if digest is None:
            return None
        return self._by_hash.get(digest)

    def hashes(self) -> list[bytes]:
        return list(self._by_hash)

    def names(self) -> list[str]:
        return list(self._by_hash.values())

    def __contains__(self, digest: object) -> bool:
        return digest in self._by_hash

    def __len__(self) -> int:
        return len(self._by_hash)
