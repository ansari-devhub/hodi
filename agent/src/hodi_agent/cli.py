"""Command-line entrypoint for the Hodi Windows scanning agent."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from hodi_agent.client import AgentAuthError, AgentDeliveryError, AgentRequestError
from hodi_agent.config import AgentConfigError, load_agent_config
from hodi_agent.runner import run_forever, run_once


def _default_env_file() -> Path:
    # agent/src/hodi_agent/cli.py -> agent/.env
    return Path(__file__).resolve().parents[2] / ".env"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hodi-agent",
        description="Scan the local Wi-Fi subnet and report devices to Hodi.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scan cycle and exit.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=_default_env_file(),
        help="Optional .env file path (OS environment variables take precedence).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        config = load_agent_config(env_file=args.env_file)
    except AgentConfigError as exc:
        logging.error("Configuration error: %s", exc)
        return 2

    try:
        if args.once:
            run_once(config)
        else:
            run_forever(config)
    except KeyboardInterrupt:
        logging.info("Hodi agent stopped by user.")
        return 0
    except (AgentAuthError, AgentDeliveryError, AgentRequestError) as exc:
        logging.error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
