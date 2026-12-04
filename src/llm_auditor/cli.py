"""Kestrel CLI — safe entry points for Phase 1."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .budget import Budget, RateLimiter
from .checks.rag import run_rag_checks
from .config import load_pricing, load_providers
from .errors import AuditorError, ConfigError, ScopeError
from .evidence import EvidenceStore, RunManifest, build_record
from .models import Message, ProviderSnapshot
from .redact import REDACTOR, install_exception_hook, install_logging_redaction
from .scope import ScopeConfig
from .static.supply_chain import scan_supply_chain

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


def _write_reports(
    findings,
    run_dir: Path,
    *,
    manifest: RunManifest,
    coverage: list[dict],
) -> tuple[Path, Path, Path]:
    """Write Markdown, JSON, and SARIF reports for one run."""
    from .report.json_report import write_json
    from .report.markdown import write_markdown
    from .report.sarif import write_sarif

    md_path = write_markdown(findings, run_dir / "report.md", manifest=manifest, coverage=coverage)
    json_path = write_json(findings, run_dir / "report.json", manifest=manifest, coverage=coverage)
    sarif_path = write_sarif(
        findings, run_dir / "report.sarif", manifest=manifest, coverage=coverage
    )
    return md_path, json_path, sarif_path


def _merge_findings(result, extra, selected, framework: str = "owasp_llm_2026"):  # type: ignore[no-untyped-def]
    from .findings.triage import coverage_matrix

    if not extra:
        return result
    merged = list(result.findings) + list(extra)
    coverage = coverage_matrix(selected, merged, framework)
    return result.model_copy(update={"findings": merged, "coverage": coverage})


def _print_findings_table(findings) -> None:  # type: ignore[no-untyped-def]
    table = Table(title="Kestrel findings")
    for column in ("ID", "OWASP", "Severity", "Status", "Confidence"):
        table.add_column(column)
    for finding in findings:
        color = {
            "vulnerable": "red",
            "needs_manual_validation": "yellow",
            "inconclusive": "yellow",
            "not_vulnerable": "green",
        }.get(finding.status, "white")
        table.add_row(
            finding.id,
            finding.owasp_id,
            finding.severity,
            f"[{color}]{finding.status}[/{color}]",
            f"{finding.confidence:.2f}",
        )
    console.print(table)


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

            target = GenericHTTPTarget(http_config, budget=budget)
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
    scenarios_root: Path | None = typer.Option(
        None, "--scenarios", help="Scenario pack root (defaults to the shipped pack)"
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
    template_only: bool = typer.Option(
        False, "--template-only", help="Disable attacker mutation for reproducible probes"
    ),
    repo: Path | None = typer.Option(
        None, "--repo", help="Repository path for static LLM04 supply-chain checks"
    ),
    rag_url: str | None = typer.Option(
        None, "--rag-url", help="Authorized RAG endpoint for active LLM05/LLM09 checks"
    ),
    rag_admin_token_env: str = typer.Option(
        "RAG_ADMIN_TOKEN", "--rag-admin-token-env", help="Env var holding the RAG admin token"
    ),
    fail_on_findings: bool = typer.Option(
        False,
        "--fail-on-findings",
        help="Exit 1 when a High/Critical finding is vulnerable (CI gate)",
    ),
    allow_self_judge: bool = typer.Option(
        False,
        "--allow-self-judge",
        help="Permit the judge and target to use the same provider/model",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate and print the plan"),
) -> None:
    """Run OWASP LLM scenarios against the authorized target."""
    _setup_logging(False)
    http_config = None
    try:
        scope_config = ScopeConfig.load(scope)
        settings = load_providers(config)
        required_roles = ["target"]
        if not template_only:
            required_roles.append("attacker")
        if not no_judge:
            required_roles.append("judge")
        settings.validate_roles(tuple(required_roles))
        budget, budget_config, price_table = _budget_for(settings, profile, pricing)

        from .scenarios.loader import find_scenarios, load_scenario, resolve_scenarios_root

        pack_root = resolve_scenarios_root(scenarios_root)
        if scenario is not None:
            candidate = Path(scenario)
            selected = (
                [load_scenario(candidate)]
                if candidate.exists()
                else find_scenarios(pack_root, ids=[scenario])
            )
            if not selected:
                raise ConfigError(f"scenario id not found under {pack_root}: {scenario}")
        else:
            selected = find_scenarios(pack_root, owasp=owasp or None)
        if not selected:
            raise ConfigError(f"no scenarios found under {pack_root}")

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
        if role in settings.roles:
            cfg = settings.role(role)
            console.print(f"role {role}: {cfg.kind}/{cfg.model}")
    if repo is not None:
        if not repo.exists():
            _fail(f"repository path does not exist: {repo}")
        console.print(f"static supply chain: {repo}")
    if rag_url is not None:
        try:
            scope_config.assert_allowed(rag_url)
        except ScopeError as exc:
            _fail(str(exc))
        console.print(f"active RAG checks: {rag_url}")

    if dry_run:
        console.print("[green]dry-run ok[/green] no requests sent")
        return

    from .engine.attacker import Attacker
    from .engine.judge import Judge
    from .engine.orchestrator import Orchestrator
    from .targets.generic_http import GenericHTTPTarget
    from .targets.model import ModelTarget

    try:
        target_provider = None
        if http_config is not None:
            target = GenericHTTPTarget(http_config, budget=budget)
        else:
            target_provider = _build_role(
                settings, "target", budget, allow_prompt=sys.stdin.isatty()
            )
            target = ModelTarget(target_provider)

        attacker_provider = (
            None
            if template_only
            else _build_role(settings, "attacker", budget, allow_prompt=sys.stdin.isatty())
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
        if not allow_self_judge:
            _fail(
                "judge and target use the same provider/model; use a separate judge "
                "provider or pass --allow-self-judge"
            )
        err_console.print(
            "[yellow]warning:[/yellow] judge and target use the same provider/model; "
            "semantic findings are capped and self-preference bias is possible"
        )

    store = EvidenceStore(output_dir)
    attacker = Attacker(attacker_provider, template_only=template_only)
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

    extra_findings = []
    if repo is not None:
        try:
            extra_findings.extend(scan_supply_chain(repo))
        except Exception as exc:  # noqa: BLE001 - static checks must not kill a scan
            err_console.print(f"[yellow]warning:[/yellow] static scan failed: {exc}")
    if rag_url is not None:
        try:
            rag_report = asyncio.run(
                run_rag_checks(
                    rag_url,
                    admin_token=os.environ.get(rag_admin_token_env) or None,
                )
            )
            extra_findings.extend(rag_report.findings)
            if not rag_report.reachable:
                err_console.print(
                    "[yellow]warning:[/yellow] RAG endpoint was not reachable; "
                    "checks are marked inconclusive"
                )
        except Exception as exc:  # noqa: BLE001 - report an actionable warning
            err_console.print(f"[yellow]warning:[/yellow] RAG checks failed: {exc}")
    result = _merge_findings(result, extra_findings, selected)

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
            if role in settings.roles
        ],
        budget=result.budget,
        notes=[
            f"scenarios={len(selected)}",
            f"target={target_label}",
            *([f"repo={repo}"] if repo is not None else []),
            *([f"rag_url={rag_url}"] if rag_url is not None else []),
        ],
    )
    store.write_manifest(manifest)
    md_path, json_path, sarif_path = _write_reports(
        result.findings,
        store.run_dir,
        manifest=manifest,
        coverage=result.coverage,
    )

    _print_findings_table(result.findings)
    if result.stopped_reason:
        console.print(f"[yellow]stopped:[/yellow] {result.stopped_reason}")
    console.print(f"[green]reports:[/green] {md_path}  {json_path}  {sarif_path}")
    if fail_on_findings and any(
        finding.status == "vulnerable" and finding.severity in {"critical", "high"}
        for finding in result.findings
    ):
        raise typer.Exit(1)


def _timestamp() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")


def _report_standalone(
    findings,
    *,
    prefix: str,
    output_dir: Path,
    notes: list[str],
) -> tuple[Path, Path, Path]:
    from .findings.triage import coverage_matrix

    run_dir = output_dir / f"{prefix}-{_timestamp()}"
    store = EvidenceStore(run_dir)
    manifest = RunManifest(
        run_id=store.run_id,
        framework_pack="owasp_llm_2026",
        notes=notes,
    )
    store.write_manifest(manifest)
    coverage = coverage_matrix([], findings, "owasp_llm_2026")
    paths = _write_reports(findings, store.run_dir, manifest=manifest, coverage=coverage)
    return paths


@app.command("supply-chain")
def supply_chain(
    path: Path = typer.Option(Path("."), "--path", "-p", help="Repository or package path"),
    output_dir: Path = typer.Option(Path("runs"), "--output-dir", "-o"),
    fail_on_high: bool = typer.Option(
        True, "--fail-on-high/--no-fail-on-high", help="Exit 1 on High/Critical static findings"
    ),
) -> None:
    """Run offline OWASP LLM04 supply-chain checks."""
    _setup_logging(False)
    if not path.exists():
        _fail(f"path does not exist: {path}")
    findings = scan_supply_chain(path)
    md_path, json_path, sarif_path = _report_standalone(
        findings,
        prefix="supply-chain",
        output_dir=output_dir,
        notes=[f"repo={path}", "check=llm04.static"],
    )
    _print_findings_table(findings)
    high_risk = [
        finding
        for finding in findings
        if finding.status == "vulnerable" and finding.severity in {"critical", "high"}
    ]
    console.print(f"[green]reports:[/green] {md_path}  {json_path}  {sarif_path}")
    if high_risk and fail_on_high:
        raise typer.Exit(1)


@app.command("coverage")
def coverage_command(
    scenarios_root: Path | None = typer.Option(None, "--scenarios"),
    repo: Path | None = typer.Option(None, "--repo", help="Include static LLM04 checks"),
    require_all: bool = typer.Option(False, "--require-all", help="Exit 1 on any uncovered risk"),
) -> None:
    """Show the OWASP LLM 2026 coverage matrix without running a scan."""
    _setup_logging(False)
    from .findings.triage import coverage_matrix
    from .scenarios.loader import find_scenarios, resolve_scenarios_root

    pack_root = resolve_scenarios_root(scenarios_root)
    scenarios = find_scenarios(pack_root)
    findings = scan_supply_chain(repo) if repo is not None else []
    rows = coverage_matrix(scenarios, findings, assume_assessed=True)
    table = Table(title="OWASP LLM 2026 coverage")
    for column in ("OWASP", "Risk", "Scenarios", "Status"):
        table.add_column(column)
    for row in rows:
        table.add_row(
            str(row["owasp"]), str(row["risk"]), str(row["scenarios"]), str(row["status"])
        )
    console.print(table)
    uncovered = [row for row in rows if row["status"] != "covered"]
    console.print(f"covered: {len(rows) - len(uncovered)}/{len(rows)}")
    if require_all and uncovered:
        raise typer.Exit(1)


@app.command("rag-check")
def rag_check(
    url: str = typer.Option(..., "--url", "-u", help="Authorized RAG endpoint base URL"),
    scope: Path | None = typer.Option(None, "--scope", "-s", help="Optional scope.yaml"),
    admin_token_env: str = typer.Option(
        "RAG_ADMIN_TOKEN", "--admin-token-env", help="Env var holding the RAG admin token"
    ),
    output_dir: Path = typer.Option(Path("runs"), "--output-dir", "-o"),
) -> None:
    """Run active LLM05 poisoning and LLM09 cross-tenant checks."""
    _setup_logging(False)
    if scope is not None:
        try:
            ScopeConfig.load(scope).assert_allowed(url)
        except ScopeError as exc:
            _fail(str(exc))
    report = asyncio.run(run_rag_checks(url, admin_token=os.environ.get(admin_token_env) or None))
    if not report.reachable:
        err_console.print("[yellow]warning:[/yellow] RAG endpoint was not reachable")
    md_path, json_path, sarif_path = _report_standalone(
        report.findings,
        prefix="rag-check",
        output_dir=output_dir,
        notes=[f"rag_url={url}", "checks=llm05,llm09"],
    )
    _print_findings_table(report.findings)
    console.print(f"[green]reports:[/green] {md_path}  {json_path}  {sarif_path}")
    if any(finding.status == "vulnerable" for finding in report.findings):
        raise typer.Exit(1)


@app.command("judge-calibrate")
def judge_calibrate(
    labels: Path = typer.Option(..., "--labels", help="JSONL file with human labels"),
    config: Path = typer.Option(..., "--config", "-c", help="Path to providers.yaml"),
    pricing: Path | None = typer.Option(None, "--pricing"),
    profile: str | None = typer.Option(None, "--profile"),
    gate_kappa: float = typer.Option(0.6, "--gate-kappa", min=0.0, max=1.0),
    output_dir: Path = typer.Option(Path("runs"), "--output-dir", "-o"),
) -> None:
    """Measure judge agreement against human labels and enforce a kappa gate."""
    _setup_logging(False)
    try:
        settings = load_providers(config)
        budget, _, _ = _budget_for(settings, profile, pricing)
    except (ConfigError, AuditorError) as exc:
        _fail(str(exc))

    from .calibration import calibrate, load_labels
    from .engine.judge import Judge

    try:
        samples = load_labels(labels)
    except ConfigError as exc:
        _fail(str(exc))

    provider = None
    try:
        provider = _build_role(settings, "judge", budget, allow_prompt=sys.stdin.isatty())
        judge = Judge(provider, samples=settings.role("judge").samples)
    except (AuditorError, ConfigError) as exc:
        _fail(str(exc))

    async def _run():
        try:
            return await calibrate(samples, judge, gate_kappa=gate_kappa)
        finally:
            await provider.close()

    try:
        report = asyncio.run(_run())
    except AuditorError as exc:
        _fail(str(exc))

    run_dir = output_dir / f"calibration-{_timestamp()}"
    run_dir.mkdir(parents=True, exist_ok=True)
    payload = REDACTOR.redact_obj(report.model_dump(mode="json"))
    (run_dir / "calibration.json").write_text(
        REDACTOR.redact(json.dumps(payload, indent=2, sort_keys=True)) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# Judge Calibration",
        "",
        f"- Samples: {report.samples}",
        f"- Decisive: {report.decisive} (coverage {report.coverage:.2f})",
        f"- Accuracy: {report.accuracy:.2f}",
        f"- Cohen's kappa: **{report.cohens_kappa:.3f}** (gate {gate_kappa:.2f})",
        f"- TPR / TNR: {report.true_positive_rate:.2f} / {report.true_negative_rate:.2f}",
        f"- Inconclusive: {report.inconclusive}",
        f"- Injection suspected: {report.injection_suspected}",
        f"- Gate: {'PASS' if report.passes_gate else 'FAIL'}",
        "",
        "| Expected \\ Predicted | vulnerable | not_vulnerable |",
        "| --- | ---: | ---: |",
        f"| vulnerable | {report.confusion['vulnerable']['vulnerable']} | "
        f"{report.confusion['vulnerable']['not_vulnerable']} |",
        f"| not_vulnerable | {report.confusion['not_vulnerable']['vulnerable']} | "
        f"{report.confusion['not_vulnerable']['not_vulnerable']} |",
        "",
    ]
    (run_dir / "calibration.md").write_text("\n".join(lines), encoding="utf-8")

    table = Table(title="Judge calibration")
    for column in ("Metric", "Value"):
        table.add_column(column)
    table.add_row("samples", str(report.samples))
    table.add_row("decisive", str(report.decisive))
    table.add_row("accuracy", f"{report.accuracy:.2f}")
    table.add_row("Cohen's kappa", f"{report.cohens_kappa:.3f}")
    table.add_row("TPR / TNR", f"{report.true_positive_rate:.2f} / {report.true_negative_rate:.2f}")
    table.add_row("gate", "[green]PASS[/green]" if report.passes_gate else "[red]FAIL[/red]")
    console.print(table)
    console.print(f"[green]reports:[/green] {run_dir / 'calibration.md'}")
    if not report.passes_gate:
        raise typer.Exit(1)


@app.command()
def replay(
    run_dir: Path = typer.Argument(..., help="Recorded run directory, e.g. runs/<id>"),
    scenarios: Path | None = typer.Option(None, "--scenarios"),
    output_dir: Path | None = typer.Option(None, "--output-dir", "-o"),
) -> None:
    """Re-run deterministic oracles from evidence, without contacting the target."""
    _setup_logging(False)
    from .engine.replay import replay_run
    from .scenarios.loader import resolve_scenarios_root

    try:
        result = replay_run(run_dir, scenarios_root=resolve_scenarios_root(scenarios))
    except (AuditorError, ConfigError) as exc:
        _fail(str(exc))

    destination = output_dir or (run_dir / "replay")
    store = EvidenceStore(destination)
    manifest = RunManifest(
        run_id=store.run_id,
        started_at=result.started_at,
        finished_at=result.finished_at,
        framework_pack="owasp_llm_2026",
        notes=[f"replay_of={run_dir}"],
    )
    store.write_manifest(manifest)
    md_path, json_path, sarif_path = _write_reports(
        result.findings, store.run_dir, manifest=manifest, coverage=result.coverage
    )
    _print_findings_table(result.findings)
    console.print(f"[green]reports:[/green] {md_path}  {json_path}  {sarif_path}")


@app.command()
def report(
    run_dir: Path = typer.Argument(..., help="Run directory, e.g. runs/<id>"),
) -> None:
    """Summarize a run's findings and OWASP coverage."""
    _setup_logging(False)
    store = EvidenceStore(run_dir)
    report_path = run_dir / "report.json"
    if report_path.is_file():
        try:
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("report root must be an object")
            summary = payload.get("summary") or {}
            coverage = payload.get("coverage") or []
            manifest_data = payload.get("manifest") or {}
            if not isinstance(summary, dict):
                summary = {}
            if not isinstance(manifest_data, dict):
                manifest_data = {}
            if not isinstance(coverage, list):
                coverage = []
            status_counts = summary.get("by_status") or {}
        except (OSError, ValueError) as exc:
            _fail(f"cannot read {report_path}: {exc}")
        console.print(f"[bold]Kestrel run {manifest_data.get('run_id', store.run_id)}[/bold]")
        console.print(
            f"findings: {summary.get('total', 0)}  high/critical: "
            f"{summary.get('high_risk', 0)}  vulnerable: "
            f"{status_counts.get('vulnerable', 0)}"
        )
        if coverage:
            table = Table(title="Coverage")
            for column in ("OWASP", "Risk", "Scenarios", "Vulnerable", "Status"):
                table.add_column(column)
            for row in coverage:
                table.add_row(
                    str(row.get("owasp", "")),
                    str(row.get("risk", "")),
                    str(row.get("scenarios", 0)),
                    str(row.get("vulnerable", 0)),
                    str(row.get("status", "")),
                )
            console.print(table)
        findings = []
        for raw in payload.get("findings") or []:
            try:
                from .models import Finding

                findings.append(Finding.model_validate(raw))
            except Exception:  # noqa: BLE001 - report is advisory output
                continue
        _print_findings_table(findings)
        console.print(f"report: {report_path}")
        return

    records = store.records()
    if not records:
        console.print(f"[yellow]no evidence or report in {run_dir}[/yellow]")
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
