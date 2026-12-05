"""Main CLI entry point for RDRS."""

from __future__ import annotations

import argparse
import sys
import time

from app.core.config import ConfigurationError, RDRSConfig, load_config
from app.core.logging_config import configure_logging, shutdown_logging, system_logger
from app.service import RDRSService


def build_parser() -> argparse.ArgumentParser:
    """Create the RDRS command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="rdrs",
        description="Ransomware Detection and Response System (Defensive Simulation Mode)",
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to YAML configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate configuration, initialize logging, and exit",
    )
    parser.add_argument(
        "--watch",
        nargs="*",
        default=None,
        help="Start full monitoring and detection pipeline on configured or supplied sandbox paths",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Optional seconds to run watch mode before exiting cleanly",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start FastAPI REST API and live dashboard under Uvicorn",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for --serve")
    parser.add_argument("--port", type=int, default=8000, help="Bind port for --serve")
    return parser


def _override_watch_paths(config: RDRSConfig, paths: list[str]) -> RDRSConfig:
    if not paths:
        return config
    updated = config.model_copy(deep=True)
    updated.monitoring = updated.monitoring.model_validate(
        {
            **updated.monitoring.model_dump(),
            "watch_paths": paths,
        }
    )
    return updated


def run_watch_cli(config: RDRSConfig, duration: float | None = None) -> int:
    """Run full RDRS monitoring, scoring, and response service in CLI mode."""
    service = RDRSService(config)
    try:
        service.start()
    except FileNotFoundError as exc:
        print(f"Monitor startup failed: {exc}", file=sys.stderr)
        service.db.dispose()
        return 1

    print(
        f"RDRS active (simulation_mode={config.app.simulation_mode}). "
        f"Watching: {[str(p) for p in service.file_monitor.watched_paths]}"
    )
    start_time = time.monotonic()
    last_printed_count = -1
    try:
        while True:
            if duration is not None and (time.monotonic() - start_time) >= duration:
                break
            count = service.file_monitor.event_count
            if count != last_printed_count:
                score_obj = service.latest_score
                score_info = (
                    f"{score_obj.score}/100 ({score_obj.severity.value})"
                    if score_obj is not None
                    else "0/100 (Normal)"
                )
                print(f"[RDRS] events={count} latest_threat={score_info}")
                last_printed_count = count
            time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        service.stop()
        system_logger.info(
            f"Watch session ended. Total events: {service.file_monitor.event_count}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the RDRS CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
        if args.watch is not None and len(args.watch) > 0:
            config = _override_watch_paths(config, args.watch)
    except (ConfigurationError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    log_dir = configure_logging(config.logging)
    system_logger.info(
        f"Loaded {config.app.name} v{config.app.version} "
        f"(env={config.app.environment}, simulation_mode={config.app.simulation_mode}, "
        f"logs={log_dir})"
    )

    try:
        if args.check_config:
            print(
                f"Configuration valid: {config.app.name} v{config.app.version} | "
                f"simulation_mode={config.app.simulation_mode} | "
                f"watch_paths={config.monitoring.watch_paths}"
            )
            return 0

        if args.watch is not None:
            return run_watch_cli(config, duration=args.duration)

        if args.serve:
            import uvicorn

            from app.api.main import create_app

            fastapi_app = create_app(config=config, start_monitors=True)
            uvicorn.run(fastapi_app, host=args.host, port=args.port, log_level="info")
            return 0

        return 0
    finally:
        shutdown_logging()


if __name__ == "__main__":
    raise SystemExit(main())
