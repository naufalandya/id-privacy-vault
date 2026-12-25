"""In-memory per-route privacy policy repository."""

from __future__ import annotations

from typing import Iterable

from id_privacy_vault.domain.entities import RoutePolicy, default_route_policies
from id_privacy_vault.domain.exceptions import UnknownRoutePolicyError
from id_privacy_vault.domain.ports import PolicyRepositoryPort


class InMemoryPolicyRepository(PolicyRepositoryPort):
    """Stores built-in and custom per-route privacy policies."""

    def __init__(self, policies: Iterable[RoutePolicy] | None = None) -> None:
        self._policies: dict[str, RoutePolicy] = default_route_policies()
        if policies is not None:
            for policy in policies:
                self._policies[policy.route_name] = policy

    def register(self, policy: RoutePolicy) -> None:
        self._policies[policy.route_name] = policy

    def get_policy(self, route_name: str) -> RoutePolicy:
        try:
            return self._policies[route_name]
        except KeyError as exc:
            available = ", ".join(sorted(self._policies))
            raise UnknownRoutePolicyError(
                f"Unknown route policy '{route_name}'. Available: {available}"
            ) from exc

    def list_policies(self) -> list[RoutePolicy]:
        return [self._policies[name] for name in sorted(self._policies)]
