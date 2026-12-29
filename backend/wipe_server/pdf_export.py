"""PRD F08 & §7.1: Per-disk PDF Certificate, CSV (UTF-8 BOM), and JSON report exporters."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from wipe_server.models import DiskReport

_FONT_REGISTERED = False
_FONT_NAME = "Helvetica"


def _ensure_font() -> str:
    """Register CJK font if available (STSong-Light CID or local TrueType), fallback cleanly."""
    global _FONT_REGISTERED, _FONT_NAME
    if _FONT_REGISTERED:
        return _FONT_NAME

    # 1. Try system/reused TrueType CJK font first if present
    candidates = [
        Path("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc"),
        Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
        Path("/home/antigravity/HLJL001/shredos-pro-platform/server/assets/pxe/DroidSansFallbackFull.ttf"),
    ]
    for path in candidates:
        if path.is_file() and path.suffix.lower() == ".ttf":
            try:
                pdfmetrics.registerFont(TTFont("WipeCJK", str(path)))
                _FONT_NAME = "WipeCJK"
                _FONT_REGISTERED = True
                return _FONT_NAME
            except Exception:
                pass

    # 2. Built-in ReportLab CID Simplified Chinese font (works universally without external TTF!)
    try:
        pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
        _FONT_NAME = "STSong-Light"
        _FONT_REGISTERED = True
        return _FONT_NAME
    except Exception:
        _FONT_NAME = "Helvetica"
        _FONT_REGISTERED = True
        return _FONT_NAME


def _fmt_size(size_bytes: int) -> str:
    if size_bytes <= 0:
        return "0 B"
    gb = size_bytes / (1000**3)
    return f"{gb:.1f} GB ({size_bytes:,} B)"


def render_report_pdf_bytes(report: DiskReport) -> bytes:
    """Render an audit-grade single-disk erasure certificate PDF containing all PRD §7.1 fields."""
    font = _ensure_font()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"Erasure Certificate {report.id}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("WipeTitle", parent=styles["Title"], fontName=font, fontSize=16, leading=20)
    sub_style = ParagraphStyle("WipeSub", parent=styles["Normal"], fontName=font, fontSize=9.5, textColor=colors.HexColor("#475569"))
    section_style = ParagraphStyle("WipeSec", parent=styles["Heading3"], fontName=font, fontSize=11, spaceBefore=8, spaceAfter=4, textColor=colors.HexColor("#0f172a"))
    cell_style = ParagraphStyle("WipeCell", parent=styles["Normal"], fontName=font, fontSize=8.5, leading=11)

    def p(text: str) -> Paragraph:
        safe = str(text or "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return Paragraph(safe, cell_style)

    story = [
        Paragraph("网启批量数据擦除平台 — 逐盘数据擦除审计报告 (PRD V0.3)", title_style),
        Paragraph(
            f"报告编号: {report.id}  |  归档时间(UTC): {report.server_archived_at_utc.isoformat()}  |  状态: {report.execution_result}",
            sub_style,
        ),
        Spacer(1, 6),
    ]

    def make_kv_table(rows: list[tuple[str, str]]) -> Table:
        data = [[p(k), p(v)] for k, v in rows]
        tbl = Table(data, colWidths=[48 * mm, 130 * mm])
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        return tbl

    story.append(Paragraph("1. 资产与物理设备信息", section_style))
    story.append(
        make_kv_table(
            [
                ("整机任务号 / 硬盘子任务号", f"{report.task_id} / {report.subtask_id}"),
                ("资产编号", report.asset_tag or "-"),
                ("整机序列号 / 整机型号", f"{report.machine_serial} / {report.machine_model or '-'}"),
                ("硬盘序列号 / 硬盘型号", f"{report.disk_serial} / {report.disk_model or '-'}"),
                ("容量 / 接口 / 介质类型", f"{_fmt_size(report.disk_size_bytes)} | {report.disk_transport or '-'} | {report.media_type}"),
            ]
        )
    )

    story.append(Paragraph("2. 擦除执行与结果验证", section_style))
    story.append(
        make_kv_table(
            [
                ("擦除方法与参数", f"{report.wipe_method} | {report.wipe_parameters_json}"),
                ("起止时间 (UTC) 与耗时", f"{report.started_at_utc.isoformat()} -> {report.finished_at_utc.isoformat()} ({report.duration_seconds:.1f}s)"),
                ("执行结果 / 验证结果", f"{report.execution_result} / {'通过 (VERIFIED)' if report.verification_passed else '未通过 (FAILED)'}"),
                ("失败原因", report.failure_reason or "无"),
                ("后续物理处置结论", report.disposition),
                ("验证明细", report.verification_json),
            ]
        )
    )

    story.append(Paragraph("3. 授权责任链与软件版本", section_style))
    story.append(
        make_kv_table(
            [
                ("操作员 / 复核人 / 授权人", f"{report.operator_username or '-'} / {report.reviewer_username or '-'} / {report.approver_username or '-'}"),
                ("ShredOS / Agent / 擦除工具版本", f"{report.shredos_version} | {report.agent_version} | {report.tool_version}"),
                ("客户端时间 / 服务端归档时间", f"{report.client_time_utc.isoformat()} | {report.server_archived_at_utc.isoformat()}"),
            ]
        )
    )

    story.append(Paragraph("4. 完整性校验与数字签名 (F21)", section_style))
    story.append(
        make_kv_table(
            [
                ("原始日志文件标识", report.raw_log_id),
                ("原始日志 SHA-256", report.raw_log_sha256),
                ("报告内容 SHA-256", report.report_sha256),
                ("Ed25519 数字签名", report.signature or "未签名"),
                ("签名验证状态", "已通过 (VALID)" if report.signature_verified else "未通过/隔离"),
            ]
        )
    )

    doc.build(story)
    return buf.getvalue()


def render_reports_csv_bytes(reports: Iterable[DiskReport]) -> bytes:
    """Export reports ledger as UTF-8 BOM CSV (Excel friendly, PRD F08)."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        [
            "report_id",
            "task_id",
            "subtask_id",
            "asset_tag",
            "machine_serial",
            "machine_model",
            "disk_model",
            "disk_serial",
            "disk_size_bytes",
            "media_type",
            "wipe_method",
            "started_at_utc",
            "finished_at_utc",
            "duration_seconds",
            "execution_result",
            "verification_passed",
            "failure_reason",
            "disposition",
            "operator_username",
            "reviewer_username",
            "approver_username",
            "shredos_version",
            "agent_version",
            "tool_version",
            "raw_log_id",
            "raw_log_sha256",
            "report_sha256",
            "signature_verified",
            "quarantined",
        ]
    )
    for r in reports:
        writer.writerow(
            [
                r.id,
                r.task_id,
                r.subtask_id,
                r.asset_tag,
                r.machine_serial,
                r.machine_model,
                r.disk_model,
                r.disk_serial,
                r.disk_size_bytes,
                r.media_type,
                r.wipe_method,
                r.started_at_utc.isoformat(),
                r.finished_at_utc.isoformat(),
                f"{r.duration_seconds:.2f}",
                r.execution_result,
                str(r.verification_passed),
                r.failure_reason,
                r.disposition,
                r.operator_username,
                r.reviewer_username,
                r.approver_username,
                r.shredos_version,
                r.agent_version,
                r.tool_version,
                r.raw_log_id,
                r.raw_log_sha256,
                r.report_sha256,
                str(r.signature_verified),
                str(r.quarantined),
            ]
        )
    return ("\ufeff" + out.getvalue()).encode("utf-8")


def render_report_json_bytes(report: DiskReport) -> bytes:
    """Export structured canonical JSON report including signature envelope."""
    envelope = {
        "report": json.loads(report.canonical_report_json),
        "integrity": {
            "report_sha256": report.report_sha256,
            "raw_log_id": report.raw_log_id,
            "raw_log_sha256": report.raw_log_sha256,
            "algorithm": "Ed25519",
            "signature": report.signature,
            "signature_verified": report.signature_verified,
            "quarantined": report.quarantined,
        },
    }
    return json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8")
