"""Pure-Python minimal PDF 1.4 generator for ScamShield scan reports."""

import textwrap


def _escape_pdf_text(text: str) -> str:
    """Escape characters special to PDF string literals and keep ASCII-safe output."""
    ascii_text = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_scan_pdf(scan_data: dict) -> bytes:
    """Generate a single- or multi-page valid PDF report for a scan result."""
    lines: list[tuple[str, int]] = [
        ("ScamShield - Message Risk Analysis Report", 16),
        ("", 10),
        (f"Classification: {scan_data.get('classification', 'N/A')}", 11),
        (
            f"Risk Score: {scan_data.get('risk_score', 0)}/100 "
            f"({scan_data.get('risk_level', 'N/A')} Risk)",
            11,
        ),
        (
            f"Model Confidence: {float(scan_data.get('model_confidence', 0.0)) * 100:.1f}% "
            f"(separate from Risk Score)",
            10,
        ),
        (f"Category: {scan_data.get('category', 'N/A')}", 10),
        (f"Message Type: {scan_data.get('message_type', 'SMS')}", 10),
        ("", 10),
        ("Analysed Message:", 12),
    ]

    for wrapped in textwrap.wrap(scan_data.get("message_text", ""), width=88) or ["(empty)"]:
        lines.append((wrapped, 10))

    lines.append(("", 10))
    lines.append(("Why ScamShield Flagged This Message:", 12))
    for wrapped in textwrap.wrap(scan_data.get("explanation_simple", ""), width=88):
        lines.append((wrapped, 10))

    lines.append(("", 10))
    lines.append(("Suspicious Indicators:", 12))
    indicators = scan_data.get("indicators", [])
    if indicators:
        for ind in indicators:
            line = f"- [{ind.get('category')}] {ind.get('phrase')}: {ind.get('explanation')}"
            for wrapped in textwrap.wrap(line, width=88):
                lines.append((wrapped, 10))
    else:
        lines.append(("- None detected.", 10))

    lines.append(("", 10))
    lines.append(("URL Security Analysis:", 12))
    urls = scan_data.get("url_analysis", [])
    if urls:
        for item in urls:
            line = (
                f"- {item.get('url')} | HTTPS: {'Yes' if item.get('https') else 'No'} | "
                f"IP Host: {'Yes' if item.get('ip_hostname') else 'No'} | "
                f"Shortener: {'Yes' if item.get('shortener') else 'No'} | "
                f"Impersonation: {item.get('impersonation_indicators')}"
            )
            for wrapped in textwrap.wrap(line, width=88):
                lines.append((wrapped, 10))
    else:
        lines.append(("- No URLs found in message.", 10))

    lines.append(("", 10))
    lines.append(("Recommended Safety Actions:", 12))
    for rec in scan_data.get("recommendations", []):
        for wrapped in textwrap.wrap(f"- {rec}", width=88):
            lines.append((wrapped, 10))

    lines.append(("", 10))
    lines.append(("Technical Summary:", 12))
    for wrapped in textwrap.wrap(scan_data.get("explanation_technical", ""), width=88):
        lines.append((wrapped, 9))

    # Paginate lines at ~46 lines per page (792pt Letter height).
    pages_lines: list[list[tuple[str, int]]] = []
    current_page: list[tuple[str, int]] = []
    y = 748
    for text, size in lines:
        step = size + 5
        if y - step < 48:
            pages_lines.append(current_page)
            current_page = []
            y = 748
        current_page.append((text, size))
        y -= step
    if current_page:
        pages_lines.append(current_page)

    # Assemble PDF objects: 1=Catalog, 2=Pages, 3=Font, then pairs of (Page, Content).
    objects: list[bytes] = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")

    page_obj_ids = [4 + idx * 2 for idx in range(len(pages_lines))]
    kids_ref = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(
        f"<< /Type /Pages /Kids [ {kids_ref} ] /Count {len(page_obj_ids)} >>".encode("latin-1")
    )
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    for idx, page_items in enumerate(pages_lines):
        page_id = 4 + idx * 2
        content_id = page_id + 1
        stream_cmds = ["BT"]
        y_pos = 748
        for text, size in page_items:
            if text:
                escaped = _escape_pdf_text(text)
                stream_cmds.append(f"/F1 {size} Tf")
                stream_cmds.append(f"1 0 0 1 48 {y_pos} Tm ({escaped}) Tj")
            y_pos -= size + 5
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")

        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
        ).encode("latin-1")
        content_obj = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream"
        )
        objects.append(page_dict)
        objects.append(content_obj)

    pdf_parts = [b"%PDF-1.4\n"]
    offsets = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(sum(len(p) for p in pdf_parts))
        pdf_parts.append(f"{obj_num} 0 obj\n".encode("latin-1"))
        pdf_parts.append(obj_body)
        pdf_parts.append(b"\nendobj\n")

    xref_offset = sum(len(p) for p in pdf_parts)
    xref_lines = [f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("latin-1")]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("latin-1"))

    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("latin-1")

    return b"".join(pdf_parts + xref_lines + [trailer])
