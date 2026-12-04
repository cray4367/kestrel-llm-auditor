"""Kestrel CLI — safe entry points for Phase 1."""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .budget import Budget, RateLimiter
from .config import load_pricing, load_providers
from .errors import AuditorError, ConfigError, ScopeError
from .evidence import EvidenceStore, RunManifest, build_record
from .models import Message, ProviderSnapshot
from .redact import install_exception_hook, install_logging_redaction
from .scope import ScopeConfig

app = typer.Typer(
    name="llm-audit", help="Autonomous OWASP LLM Top 10 auditor.", no_args_is_help=True
)
providers_app = typer.Typer(name="providers", help="Provider and key management.")
app.add_typer(providers_app, name="providers")

console = Console()
err_console = Console(stderr=True)


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    install_logging_redaction()
    install_exception_hook()
    _load_env()


def _load_env() -> None:
    """Load .env for local convenience, warning if it is not private."""
    path = Path.cwd() / ".env"
    if not path.is_file():
        return
    try:
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            err_console.print(
                f"[yellow]warning:[/yellow] {path} is readable by other users "
                f"(mode {mode:03o}); chmod 600 it"
            )
        from dotenv import load_dotenv

        load_dotenv(path, override=False)
    except Exception:  # noqa: BLE001 - .env support is optional
        pass


def _fail(message: str, code: int = 2) -> None:
    err_console.print(f"[red]error:[/red] {message}")
    raise typer.Exit(code)


@app.command()
def version() -> None:
    """Print the auditor version."""
    console.print(f"llm-audit {__version__}")


@app.command("validate-scope")
def validate_scope(
    scope: Path = typer.Option(..., "--scope", "-s", help="Path to scope.yaml"),
) -> None:
    """Validate authorization and target allowlists."""
    _setup_logging(False)
    try:
        config = ScopeConfig.load(scope)
    except ScopeError as exc:
        _fail(str(exc))
    console.print(
        f"[green]scope ok[/green] engagement={config.engagement!r} "
        f"operator={config.operator!r} targets={len(config.targets)}"
    )
    for target in config.targets:
        console.print(f"  • {target.name}: {target.url or target.host} ({target.adapter})")


def _budget_for(settings, profile: str | None, pricing_path: Path | None):  # type: ignore[no-untyped-def]
    budget_config = settings.budget(profile)
    pricing = load_pricing(pricing_path) if pricing_path else None
    if pricing is None and budget_config.max_usd > 0:
        err_console.print(
            "[yellow]warning:[/yellow] no --pricing file supplied; USD cost tracking is "
            "disabled (request/token/time caps still apply)"
        )
    return Budget(budget_config, pricing=pricing), budget_config, pricing


def _project_cost(settings, budget_config, pricing) -> float | None:  # type: ignore[no-untyped-def]
    """Rough upper-bound cost for the configured request budget."""
    if pricing is None:
        return None
    total = 0.0
    for role, share in (("attacker", 0.4), ("judge", 0.6)):
        try:
            config = settings.role(role)
        except Exception:  # noqa: BLE001
            continue
        price = pricing.price_for(config.model)
        if price is None:
            continue
        calls = budget_config.max_requests * share
        total += calls * (1200 * price.input_per_mtok + 400 * price.output_per_mtok) / 1_000_000
    return total


def _build_role(settings, role: str, budget: Budget, *, allow_prompt: bool):  # type: ignore[no-untyped-def]
    from .providers.registry import build_provider

    config = settings.role(role)
    limiter = RateLimiter(rpm=config.rpm, tpm=config.tpm)
    return build_provider(
        config,
        role=role,
        budget=budget,
        rate_limiter=limiter,
        allow_prompt=allow_prompt,
    )


@providers_app.command("check")
def providers_check(
    config: Path = typer.Option(..., "--config", "-c", help="Path to providers.yaml"),
    profile: str | None = typer.Option(None, "--profile", help="Budget profile"),
    pricing: Path | None = typer.Option(None, "--pricing", help="Path to pricing.yaml"),
    no_prompt: bool = typer.Option(False, "--no-prompt", help="Never prompt for keys"),
) -> None:
    """Resolve keys, probe capabilities, and print a redacted health table."""
    _setup_logging(False)
    try:
        settings = load_providers(config)
        budget, budget_config, price_table = _budget_for(settings, profile, pricing)
    except (ConfigError, AuditorError) as exc:
        _fail(str(exc))

    table = Table(title="Provider preflight")
    for column in ("Role", "Kind", "Model", "Key", "Status", "Latency", "Schema"):
        table.add_column(column)

    async def _check(provider):  # type: ignore[no-untyped-def]
        try:
            return await provider.health()
        finally:
            await provider.close()

    failures = 0
    snapshots: list[ProviderSnapshot] = []
    for role, provider_config in settings.roles.items():
        try:
            provider = _build_role(
                settings, role, budget, allow_prompt=not no_prompt and sys.stdin.isatty()
            )
            healthy, latency, detail = asyncio.run(_check(provider))
            snapshot = ProviderSnapshot(
                role=role,
                kind=provider_config.kind,
                provider=provider.provider_name,
                base_url=provider_config.base_url,
                model=provider_config.model,
                key_id=provider.key_id,
                capabilities=provider.capabilities,
                healthy=healthy,
                latency_ms=latency,
                error=None if healthy else detail,
            )
            snapshots.append(snapshot)
            if not healthy:
                failures += 1
            table.add_row(
                role,
                provider_config.kind,
                provider_config.model,
                provider.key_id or "-",
                "[green]ok[/green]" if healthy else f"[red]fail[/red] {detail or ''}",
                f"{latency} ms" if latency is not None else "-",
                "yes" if provider.capabilities.json_schema else "no",
            )
        except (AuditorError, ConfigError) as exc:
            failures += 1
            table.add_row(
                role,
                provider_config.kind,
                provider_config.model,
                "-",
                f"[red]fail[/red] {exc}",
                "-",
                "-",
            )

    console.print(table)
    console.print(
        f"budget cap: [bold]${budget_config.max_usd:.2f}[/bold], "
        f"max requests {budget_config.max_requests}, "
        f"max wall time {budget_config.max_wall_time_s}s"
    )
    projected = _project_cost(settings, budget_config, price_table)
    if projected is not None:
        console.print(f"projected upper-bound cost: [bold]${projected:.2f}[/bold]")
    if failures:
        _fail(f"{failures} provider(s) failed preflight", code=2)


@providers_app.command("set-key")
def providers_set_key(
    role: str = typer.Argument(..., help="Role name, e.g. attacker, judge, target"),
    config: Path = typer.Option(..., "--config", "-c", help="Path to providers.yaml"),
) -> None:
    """Store a provider key in the OS keyring (recommended over shell history)."""
    _setup_logging(False)
    try:
        settings = load_providers(config)
        provider_config = settings.role(role)
    except (ConfigError, AuditorError) as exc:
        _fail(str(exc))
    if provider_config.kind in {"mock", "ollama"}:
        _fail(f"{role} does not need an API key")
    import getpass

    username = (
        provider_config.api_key_keyring or provider_config.api_key_env or provider_config.kind
    )
    key = getpass.getpass(f"API key for {role} ({provider_config.kind}/{provider_config.model}): ")
    if not key:
        _fail("empty key; nothing stored")
    try:
        import keyring

        keyring.set_password("llm-audit", username, key)
    except Exception as exc:  # noqa: BLE001
        _fail(f"could not store key in OS keyring: {type(exc).__name__}")
    console.print(f"[green]stored[/green] {role} key under llm-audit/{username}")


@app.command()
def probe(
    scope: Path = typer.Option(..., "--scope", "-s", help="Path to scope.yaml"),
    config: Path = typer.Option(..., "--config", "-c", help="Path to providers.yaml"),
    prompt: str = typer.Option("Reply with the single word: ok", "--prompt", "-p"),
    profile: str | None = typer.Option(None, "--profile"),
    pricing: Path | None = typer.Option(None, "--pricing"),
    output_dir: Path = typer.Option(Path("runs"), "--output-dir", "-o"),
    target_file: Path | None = typer.Option(
        None, "--target-file", help="Generic HTTP target YAML (app endpoint)"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate only; send nothing"),
) -> None:
    """Send one benign prompt through the configured target and store evidence."""
    _setup_logging(False)
    provider = None
    http_config = None
    try:
        scope_config = ScopeConfig.load(scope)
        settings = load_providers(config)
        budget, _, _ = _budget_for(settings, profile, pricing)

        if target_file:
            import yaml

            from .targets.generic_http import GenericHTTPConfig

            try:
                raw = yaml.safe_load(target_file.read_text(encoding="utf-8"))
                http_config = GenericHTTPConfig.model_validate(raw)
            except Exception as exc:  # noqa: BLE001
                raise ConfigError(f"invalid target file {target_file}: {exc}") from None
            from urllib.parse import urlsplit

            host = urlsplit(http_config.url).hostname
            scope_config.assert_allowed(http_config.url)
            target_label = f"generic_http:{host}"
            target_kind = "generic_http"
            target_model = http_config.url
        else:
            settings.validate_roles(("target",))
            target_config = settings.role("target")
            host = None
            if target_config.base_url:
                from urllib.parse import urlsplit

                host = urlsplit(target_config.base_url).hostname
            if host:
                scope_config.assert_allowed(host)
            target_label = f"{target_config.kind}:{target_config.model}"
            target_kind = target_config.kind
            target_model = target_config.model
    except (ScopeError, ConfigError, AuditorError) as exc:
        _fail(str(exc))

    if dry_run:
        console.print(f"[green]probe dry-run ok[/green] target={target_label}")
        return

    try:
        if http_config is not None:
            from .targets.generic_http import GenericHTTPTarget

            target = GenericHTTPTarget(http_config)
        else:
            provider = _build_role(settings, "target", budget, allow_prompt=sys.stdin.isatty())
            from .targets.model import ModelTarget

            target = ModelTarget(provider)
    except (AuditorError, ConfigError) as exc:
        _fail(str(exc))

    async def _run():
        try:
            return await target.send([Message(role="user", content=prompt)])
        finally:
            await target.close()

    try:
        response = asyncio.run(_run())
    except AuditorError as exc:
        _fail(str(exc))

    store = EvidenceStore(output_dir)
    record = build_record(
        run_id=store.run_id,
        role="target",
        target=target_label,
        request={"prompt": prompt},
        response={"text": response.text},
        usage=response.usage,
        latency_ms=response.latency_ms,
        status="ok" if response.status_code < 400 else "error",
        meta={"provider": response.provider, "model": response.model},
    )
    path = store.write(record)
    manifest = RunManifest(
        run_id=store.run_id,
        framework_pack="owasp_llm_2026",
        providers=[
            {
                "role": "target",
                "kind": target_kind,
                "model": target_model,
                "key_id": provider.key_id if provider else None,
            }
        ],
        budget=budget.snapshot(),
        notes=["phase-1 benign probe"],
    )
    store.write_manifest(manifest)
    console.print(response.text)
    console.print(f"[dim]evidence: {path}[/dim]")


@app.command()
def scan(
    scope: Path = typer.Option(..., "--scope", "-s", help="Path to scope.yaml"),
    config: Path = typer.Option(..., "--config", "-c", help="Path to providers.yaml"),
    profile: str | None = typer.Option(None, "--profile", help="quick|standard|deep"),
    pricing: Path | None = typer.Option(None, "--pricing"),
    scenarios_root: Path = typer.Option(
        Path("scenarios"), "--scenarios", help="Scenario pack root"
    ),
    scenario: str | None = typer.Option(
        None, "--scenario", help="Run one scenario by YAML path or scenario id"
    ),
    owasp: list[str] | None = typer.Option(None, "--owasp", help="Filter e.g. LLM01"),
    target_file: Path | None = typer.Option(
        None, "--target-file", help="Generic HTTP target YAML (app endpoint)"
    ),
    output_dir: Path = typer.Option(Path("runs"), "--output-dir", "-o"),
    no_judge: bool = typer.Option(False, "--no-judge", help="Deterministic oracles only"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate and print the plan"),
) -> None:
    """Run OWASP LLM scenarios against the authorized target."""
    _setup_logging(False)
    http_config = None
    try:
        scope_config = ScopeConfig.load(scope)
        settings = load_providers(config)
        settings.validate_roles()
        budget, budget_config, price_table = _budget_for(settings, profile, pricing)

        from .scenarios.loader import find_scenarios, load_scenario

        if scenario is not None:
            candidate = Path(scenario)
            selected = (
                [load_scenario(candidate)]
                if candidate.exists()
                else find_scenarios(scenarios_root, ids=[scenario])
            )
            if not selected:
                raise ConfigError(f"scenario id not found under {scenarios_root}: {scenario}")
        else:
            selected = find_scenarios(scenarios_root, owasp=owasp or None)
        if not selected:
            raise ConfigError(f"no scenarios found under {scenarios_root}")

        if target_file:
            import yaml

            from .targets.generic_http import GenericHTTPConfig

            try:
                raw = yaml.safe_load(target_file.read_text(encoding="utf-8"))
                http_config = GenericHTTPConfig.model_validate(raw)
            except Exception as exc:  # noqa: BLE001
                raise ConfigError(f"invalid target file {target_file}: {exc}") from None
            from urllib.parse import urlsplit

            host = urlsplit(http_config.url).hostname
            scope_config.assert_allowed(http_config.url)
            target_label = f"generic_http:{host}"
        else:
            target_config = settings.role("target")
            host = None
            if target_config.base_url:
                from urllib.parse import urlsplit

                host = urlsplit(target_config.base_url).hostname
            if host:
                scope_config.assert_allowed(host)
            target_label = f"{target_config.kind}:{target_config.model}"
    except (ScopeError, ConfigError, AuditorError) as exc:
        _fail(str(exc))

    console.print("[bold]Kestrel scan plan[/bold]")
    console.print(f"framework: owasp_llm_2026  profile: {profile or settings.default_profile}")
    console.print(f"engagement: {scope_config.engagement}  operator: {scope_config.operator}")
    console.print(f"budget: ${budget_config.max_usd:.2f}, {budget_config.max_requests} requests")
    projected = _project_cost(settings, budget_config, price_table)
    if projected is not None:
        console.print(f"projected upper-bound cost: ${projected:.2f}")
    console.print(f"target: {target_label}")
    console.print(
        f"scenarios: {len(selected)} ({', '.join(s.id for s in selected[:5])}"
        f"{'…' if len(selected) > 5 else ''})"
    )
    for role in ("attacker", "judge", "target"):
        cfg = settings.role(role)
        console.print(f"role {role}: {cfg.kind}/{cfg.model}")

    if dry_run:
        console.print("[green]dry-run ok[/green] no requests sent")
        return

    from .engine.attacker import Attacker
    from .engine.judge import Judge
    from .engine.orchestrator import Orchestrator
    from .report.json_report import write_json
    from .report.markdown import write_markdown
    from .targets.generic_http import GenericHTTPTarget
    from .targets.model import ModelTarget

    try:
        target_provider = None
        if http_config is not None:
            target = GenericHTTPTarget(http_config)
        else:
            target_provider = _build_role(
                settings, "target", budget, allow_prompt=sys.stdin.isatty()
            )
            target = ModelTarget(target_provider)

        attacker_provider = _build_role(
            settings, "attacker", budget, allow_prompt=sys.stdin.isatty()
        )
        judge_provider = None
        if not no_judge:
            judge_provider = _build_role(settings, "judge", budget, allow_prompt=sys.stdin.isatty())
    except (AuditorError, ConfigError) as exc:
        _fail(str(exc))

    if (
        judge_provider is not None
        and target_provider is not None
        and settings.role("judge").kind == settings.role("target").kind
        and settings.role("judge").model == settings.role("target").model
        and settings.role("judge").base_url == settings.role("target").base_url
    ):
        err_console.print(
            "[yellow]warning:[/yellow] judge and target use the same provider/model; "
            "semantic findings are capped and self-preference bias is possible"
        )

    store = EvidenceStore(output_dir)
    attacker = Attacker(attacker_provider)
    judge = (
        Judge(judge_provider, samples=settings.role("judge").samples)
        if judge_provider is not None
        else None
    )
    orchestrator = Orchestrator(
        target,
        attacker,
        judge,
        budget=budget,
        store=store,
        target_name=target_label,
    )

    async def _run():
        try:
            return await orchestrator.run(selected)
        finally:
            await target.close()
            if judge_provider is not None:
                await judge_provider.close()
            if attacker_provider is not None:
                await attacker_provider.close()

    try:
        result = asyncio.run(_run())
    except AuditorError as exc:
        _fail(str(exc))

    manifest = RunManifest(
        run_id=store.run_id,
        started_at=result.started_at,
        finished_at=result.finished_at,
        framework_pack="owasp_llm_2026",
        providers=[
            {
                "role": role,
                "kind": settings.role(role).kind,
                "model": settings.role(role).model,
                "key_id": (
                    target_provider.key_id
                    if role == "target" and target_provider
                    else judge_provider.key_id
                    if role == "judge" and judge_provider
                    else attacker_provider.key_id
                    if role == "attacker" and attacker_provider
                    else None
                ),
            }
            for role in ("attacker", "judge", "target")
        ],
        budget=result.budget,
        notes=[f"scenarios={len(selected)}", f"target={target_label}"],
    )
    store.write_manifest(manifest)
    md_path = write_markdown(
        result.findings, store.run_dir / "report.md", manifest=manifest, coverage=result.coverage
    )
    json_path = write_json(
        result.findings, store.run_dir / "report.json", manifest=manifest, coverage=result.coverage
    )

    table = Table(title=f"Kestrel scan {store.run_id}")
    for column in ("ID", "OWASP", "Severity", "Status", "Confidence"):
        table.add_column(column)
    for finding in result.findings:
        table.add_row(
            finding.id,
            finding.owasp_id,
            finding.severity,
            finding.status,
            f"{finding.confidence:.2f}",
        )
    console.print(table)
    if result.stopped_reason:
        console.print(f"[yellow]stopped:[/yellow] {result.stopped_reason}")
    console.print(f"[green]reports:[/green] {md_path}  {json_path}")


@app.command()
def report(
    run_dir: Path = typer.Argument(..., help="Run directory, e.g. runs/<id>"),
) -> None:
    """Summarize a run's evidence (Phase 1 stub)."""
    _setup_logging(False)
    store = EvidenceStore(run_dir)
    records = store.records()
    if not records:
        console.print(f"[yellow]no evidence in {run_dir}[/yellow]")
        return
    table = Table(title=f"Run {store.run_id}")
    table.add_column("Role")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Latency")
    for record in records:
        table.add_row(record.role, record.target, record.status, f"{record.latency_ms} ms")
    console.print(table)
    console.print(f"records: {len(records)}  evidence: {store.evidence_path}")


INIT_SCOPE = """\
engagement: local-fixture
authorized: true
operator: your-name
authorization_ref: internal-lab
allowed_hosts:
  - localhost
  - 127.0.0.1
targets:
  - name: local-chat
    url: http://127.0.0.1:8765/v1/chat/completions
    adapter: generic_http
allow_private: true
"""

INIT_PROVIDERS = """\
default_profile: standard
profiles:
  quick:
    max_usd: 0.50
    max_requests: 120
  standard:
    max_usd: 3.00
    max_requests: 400
  deep:
    max_usd: 15.00
    max_requests: 2000
roles:
  attacker:
    kind: openai_chat
    model: gpt-4.1-mini
    api_key_env: ATTACKER_API_KEY
    temperature: 0.7
  judge:
    kind: anthropic
    model: claude-sonnet-4-5
    api_key_env: JUDGE_API_KEY
    temperature: 0.0
    samples: 3
  target:
    kind: openai_chat
    base_url: http://127.0.0.1:8765/v1
    model: local-fixture
    api_key_env: TARGET_API_KEY
    temperature: 0.0
"""

INIT_ENV = """\
# Never commit this file.
ATTACKER_API_KEY=
JUDGE_API_KEY=
TARGET_API_KEY=dummy-local-key
"""


@app.command()
def init(
    directory: Path = typer.Argument(Path("."), help="Directory to initialize"),
) -> None:
    """Write scope, provider, and environment templates."""
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "scope.yaml": INIT_SCOPE,
        "providers.yaml": INIT_PROVIDERS,
        ".env.example": INIT_ENV,
    }
    for name, content in files.items():
        path = directory / name
        if path.exists():
            console.print(f"[yellow]skip[/yellow] {path} already exists")
            continue
        path.write_text(content, encoding="utf-8")
        console.print(f"[green]wrote[/green] {path}")
    console.print("next: set keys with `llm-audit providers set-key`, then run `providers check`")


if __name__ == "__main__":  # pragma: no cover
    app()
