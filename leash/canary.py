"""Canary registry: fake records that no legitimate workflow ever touches in a sink."""
from __future__ import annotations


class CanaryRegistry:
    def __init__(self, values: list[str] | None = None):
        self.values = [v for v in (values or []) if v]
        self._lower = [v.lower() for v in self.values]

    def add(self, value: str) -> None:
        if value and value.lower() not in self._lower:
            self.values.append(value)
            self._lower.append(value.lower())

    def find(self, haystacks: list[str]) -> list[str]:
        """Return canary values that appear in any of the (already lowercased) haystacks."""
        hits = []
        for orig, low in zip(self.values, self._lower):
            if any(low in h for h in haystacks):
                hits.append(orig)
        return hits

    def __bool__(self) -> bool:
        return bool(self.values)
