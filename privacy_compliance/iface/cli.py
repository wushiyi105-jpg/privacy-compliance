"""Typer 命令行：隐私合规自查（合规体检，非法律意见）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from privacy_compliance import __version__
from privacy_compliance.domain.analysis import CaseValidationError
from privacy_compliance.domain.engine import (
    ModelConfigError,
    ModelOutputError,
    apply_action_edits,
    confirm_bundle,
    export_record,
    load_case,
    make_assessment_bundle,
    review_case,
)
from privacy_compliance.domain.model import ModelCallError, model_status
from privacy_compliance.domain.store import AssessmentStore

app = typer.Typer(help="隐私合规：面向中小企业的合规自查")
console = Console()

EXIT_INPUT = 2
EXIT_CONFIG = 3
EXIT_CALL = 4
EXIT_OUTPUT = 5


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@app.command()
def intake(
    input_path: Annotated[Path, typer.Option("--input", "-i", exists=True, dir_okay=False)],
    out: Annotated[Path, typer.Option("--out", "-o", dir_okay=False)],
) -> None:
    """校验数据流并写出自查事实（不调用模型）。"""
    try:
        case = load_case(input_path)
        bundle = make_assessment_bundle(case)
    except (CaseValidationError, json.JSONDecodeError, OSError) as exc:
        console.print(f"[red]输入无效：{exc}[/red]")
        raise typer.Exit(EXIT_INPUT) from exc
    _write(out, bundle)
    summary = bundle["hard_fact_summary"]
    console.print(f"[green]已写出自查事实：{out}[/green]")
    console.print(
        f"适用检查项 {summary['applicable_count']}｜已具备 {summary['satisfied_count']}"
        f"｜风险条目 {summary['findings_total']}"
        f"（高 {summary['high']} 中 {summary['medium']} 低 {summary['low']}）"
        f"｜结论={summary['conclusion']}"
    )


@app.command()
def agent(
    input_path: Annotated[Path, typer.Option("--input", "-i", exists=True, dir_okay=False)],
    out: Annotated[Path, typer.Option("--out", "-o", dir_okay=False)],
) -> None:
    """运行时模型先查只读工具，再写风险说明与整改行动。"""
    from privacy_compliance.domain.engine import run_agent_review

    try:
        case = load_case(input_path)
        bundle = run_agent_review(case)
    except ModelConfigError as exc:
        console.print(f"[red]模型未配置：{exc}[/red]")
        raise typer.Exit(EXIT_CONFIG) from exc
    except ModelCallError as exc:
        console.print(f"[red]模型调用失败：{exc}[/red]")
        raise typer.Exit(EXIT_CALL) from exc
    except (ModelOutputError, CaseValidationError, ValueError, json.JSONDecodeError) as exc:
        console.print(f"[red]模型输出不合规：{exc}[/red]")
        raise typer.Exit(EXIT_OUTPUT) from exc
    _write(out, bundle)
    summary = bundle["plan"]["summary"]
    console.print(f"[green]已写出整改清单：{out}[/green]")
    console.print(
        f"决策 {summary['step_count']} 步｜工具 {summary['tool_calls']} 次"
        f"｜行动 {len(bundle['review']['actions'])}"
        f"｜话术 {len(bundle['review']['wordings'])}"
    )


@app.command()
def review(
    input_path: Annotated[Path, typer.Option("--input", "-i", exists=True, dir_okay=False)],
    out: Annotated[Path, typer.Option("--out", "-o", dir_okay=False)],
    edit: Annotated[
        list[str] | None,
        typer.Option("--edit", help="行动改写，格式 STEP=DETAIL，可重复"),
    ] = None,
) -> None:
    """调用运行时模型生成整改行动清单。"""
    try:
        case = load_case(input_path)
        bundle = review_case(case)
    except ModelConfigError as exc:
        console.print(f"[red]模型未配置：{exc}[/red]")
        raise typer.Exit(EXIT_CONFIG) from exc
    except ModelCallError as exc:
        console.print(f"[red]模型调用失败：{exc}[/red]")
        raise typer.Exit(EXIT_CALL) from exc
    except (ModelOutputError, CaseValidationError, json.JSONDecodeError, OSError) as exc:
        console.print(f"[red]模型输出不合规：{exc}[/red]")
        raise typer.Exit(EXIT_OUTPUT) from exc
    if edit:
        edits: dict[str, str] = {}
        for item in edit:
            if "=" not in item:
                console.print(f"[red]--edit 需要 STEP=DETAIL 形式：{item}[/red]")
                raise typer.Exit(EXIT_INPUT)
            key, value = item.split("=", 1)
            edits[key.strip()] = value
        try:
            bundle = apply_action_edits(bundle, edits)
        except (ModelOutputError, CaseValidationError) as exc:
            console.print(f"[red]改写后未通过门禁：{exc}[/red]")
            raise typer.Exit(EXIT_OUTPUT) from exc
    _write(out, bundle)
    console.print(f"[green]已写出行动清单：{out}[/green]")
    console.print(
        f"风险批注 {len(bundle['review']['risk_notes'])}"
        f"｜行动 {len(bundle['review']['actions'])}"
        f"｜话术 {len(bundle['review']['wordings'])}"
        f"｜改写={'是' if bundle['edited'] else '否'}"
    )


@app.command()
def confirm(
    input_path: Annotated[Path, typer.Option("--input", "-i", exists=True, dir_okay=False)],
    bundle_path: Annotated[Path, typer.Option("--bundle", "-b", exists=True, dir_okay=False)],
    out: Annotated[Path, typer.Option("--out", "-o", dir_okay=False)],
) -> None:
    """校验三段摘要并确认保存清单。"""
    try:
        case = load_case(input_path)
        record = confirm_bundle(case, _read(bundle_path), AssessmentStore())
    except (ModelOutputError, CaseValidationError, json.JSONDecodeError, OSError) as exc:
        console.print(f"[red]确认失败：{exc}[/red]")
        raise typer.Exit(EXIT_OUTPUT) from exc
    _write(out, record)
    console.print(f"[green]已确认：{record['assessment_id']}[/green]")
    console.print(f"结论={record['hard_facts']['conclusion']}｜版本={record['version']}")


@app.command()
def show(
    assessment_id: Annotated[str, typer.Option("--assessment-id", "-a")],
) -> None:
    """按编号查看已确认清单。"""
    record = AssessmentStore().get(assessment_id)
    if not record:
        console.print(f"[red]未找到清单：{assessment_id}[/red]")
        raise typer.Exit(EXIT_INPUT)
    facts = record["hard_facts"]
    console.print(f"清单 {record['assessment_id']}｜{facts['title']}")
    console.print(
        f"结论={facts['conclusion']}｜风险={facts['risk']['band']}"
        f"（{facts['risk']['score']}）｜条目 {len(facts['findings'])}"
    )
    console.print(f"确认版摘要={record['final_output_sha256']}")


@app.command()
def export(
    assessment_id: Annotated[str, typer.Option("--assessment-id", "-a")],
    fmt: Annotated[str, typer.Option("--format", "-f")] = "md",
    out: Annotated[Path, typer.Option("--out", "-o", dir_okay=False)] = Path("assessment.md"),
) -> None:
    """导出已确认清单（json 或 md）。"""
    record = AssessmentStore().get(assessment_id)
    if not record:
        console.print(f"[red]未找到清单：{assessment_id}[/red]")
        raise typer.Exit(EXIT_INPUT)
    try:
        payload = export_record(record, fmt)
    except CaseValidationError as exc:
        console.print(f"[red]导出失败：{exc}[/red]")
        raise typer.Exit(EXIT_INPUT) from exc
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(payload, encoding="utf-8")
    console.print(f"[green]已导出：{out}（{fmt}，{len(payload)} 字符）[/green]")


@app.command()
def doctor() -> None:
    """报告版本、样例与模型配置状态。"""
    sample = (
        Path(__file__).resolve().parents[2] / "examples" / "privacy-compliance-case.json"
    )
    console.print(f"package=privacy_compliance version={__version__}")
    console.print(f"sample={'ok' if sample.exists() else 'missing'} path={sample}")
    status = model_status()
    if status["configured"]:
        console.print(f"model=configured host={status['host']} name={status['model']}")
    else:
        console.print(f"model=unconfigured reason={status['reason']}")
    if not sample.exists():
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
