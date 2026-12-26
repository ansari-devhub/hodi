"""DRF authentication and permission classes for Hodi scanning agents."""

from django.contrib.auth.models import AnonymousUser
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import BasePermission

from monitoring.models import Agent


class AgentApiKeyAuthentication(BaseAuthentication):
    """Authenticate an agent via `Authorization: Bearer hodi_<prefix>_<secret>`."""

    keyword = "Bearer"

    def authenticate(self, request):
        header = request.META.get("HTTP_AUTHORIZATION")
        if not header:
            return None

        parts = header.split()
        if len(parts) != 2 or parts[0].lower() != self.keyword.lower():
            raise AuthenticationFailed("Invalid authorization header.")

        agent = Agent.objects.authenticate(parts[1])
        if agent is None:
            raise AuthenticationFailed("Invalid or inactive agent API key.")

        return (AnonymousUser(), agent)

    def authenticate_header(self, request) -> str:
        return f'{self.keyword} realm="hodi-agent"'


class IsAuthenticatedAgent(BasePermission):
    """Allow access only to requests authenticated with an active Agent API key."""

    def has_permission(self, request, view) -> bool:
        return isinstance(request.auth, Agent)
