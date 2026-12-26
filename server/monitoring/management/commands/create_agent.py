"""Create a new Hodi scanning agent and print its API key once."""

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError

from monitoring.models import Agent


class Command(BaseCommand):
    help = "Create a new Hodi scanning agent and display its raw API key once."

    def add_arguments(self, parser) -> None:
        parser.add_argument("name", type=str, help="Unique name for the agent (e.g. home-laptop).")

    def handle(self, *args, **options) -> None:
        name: str = options["name"]
        try:
            agent, raw_key = Agent.objects.create_with_api_key(name)
        except ValidationError as exc:
            raise CommandError(exc.messages[0]) from exc
        except IntegrityError as exc:
            raise CommandError(f"An agent named {name.strip()!r} already exists.") from exc

        self.stdout.write(self.style.SUCCESS(f"Created agent {agent.name!r} (id={agent.id})."))
        self.stdout.write(f"Key prefix: {agent.key_prefix}")
        self.stdout.write(f"API key: {raw_key}")
        self.stdout.write(
            self.style.WARNING(
                "Store this API key now — it is stored hashed and will not be shown again."
            )
        )
