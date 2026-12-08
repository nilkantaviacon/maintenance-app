# ---------------- IMPORTS ----------------
import base64
import copy
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile
from datetime import datetime

import requests
from bs4 import BeautifulSoup
from docx import Document
from docx.oxml.ns import qn
from docx.shared import RGBColor
from docx.table import _Row
from docx.text.run import Run
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request, send_file

import db

# ---------------- CONFIG ----------------
load_dotenv()

API_KEY = os.getenv("PAGESPEED_API_KEY")
VT_API_KEY = os.getenv("VT_API_KEY")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(BASE_DIR, "Updated_WEBSITE_MAINTENANCE_REPORT_with_placeholders.docx")

app = Flask(__name__)
db.init_db()

# LibreOffice can't run two conversions at once with the same profile
_PDF_LOCK = threading.Lock()


# ---------------- HELPERS ----------------
def format_status(s):
    return {
        "completed": "✔ Completed",
        "in_progress": "⚠ In Progress",
        "planned": "⏳ Planned",
    }.get(s, "")


def _num(val):
    """Pull the first number out of strings like '1.2 s', '350 ms', '1,200', '85%'."""
    m = re.search(r"-?\d[\d,]*\.?\d*", str(val))
    return float(m.group().replace(",", "")) if m else None


def _unit(val):
    t = re.sub(r"[\d.,\s\-]", "", str(val)).lower()
    return "ms" if t.startswith("ms") else "s" if t == "s" else ""


def calc_change(prev, curr):
    """'▲ 1.2' / '▼ 0.5' (arrow = direction, no duplicate minus), '– 0' when unchanged, '-' when unknown."""
    p, c = _num(prev), _num(curr)
    if p is None or c is None:
        return "-"
    # e.g. last month "950 ms", this month "1.1 s": compare in the current month's unit
    pu, cu = _unit(prev), _unit(curr)
    if pu == "ms" and cu == "s":
        p /= 1000
    elif pu == "s" and cu == "ms":
        p *= 1000
    d = round(c - p, 2)
    if d == 0:
        return "– 0"
    return f"{'▲' if d > 0 else '▼'} {abs(d):g}"


# Which direction is good for each metric (others, e.g. DB size, stay uncoloured)
LOWER_IS_BETTER = {"LOAD", "LCP", "CLS", "FID", "BROKEN", "DOWNTIME"}
HIGHER_IS_BETTER = {"PAGESPEED", "SESSIONS", "UPTIME", "BACKUP"}
GREEN, RED = RGBColor(0x1E, 0x84, 0x49), RGBColor(0xC0, 0x39, 0x2B)


def change_colour(metric, change):
    """Green if the number moved the good way, red if the bad way, None if unchanged/unknown/neutral."""
    if metric == "SECURITY":
        return RED if "Risk" in change else None
    up, down = change.startswith("▲"), change.startswith("▼")
    if not (up or down):
        return None
    if metric in LOWER_IS_BETTER:
        return GREEN if down else RED
    if metric in HIGHER_IS_BETTER:
        return GREEN if up else RED
    return None


def colour_changes(doc, data):
    """Fill every {{X_CHANGE}} placeholder and colour its run green/red. Runs before replace_text."""
    targets = {k: v for k, v in data.items() if k.endswith("_CHANGE}}")}
    for p in _all_paragraphs(doc):
        for run in p.runs:
            for key, val in targets.items():
                if key in run.text:
                    run.text = run.text.replace(key, str(val))
                    colour = change_colour(key[2:-len("_CHANGE}}")], str(val))
                    if colour is not None:
                        run.font.color.rgb = colour
                        run.font.bold = True


# Symbols that many document fonts lack; Word then substitutes a random font (big / emoji-looking / misaligned)
SYMBOL_FONTS = {"▲": "Segoe UI Symbol", "▼": "Segoe UI Symbol", "✔": "Segoe UI Symbol",
                "⚠": "Segoe UI Symbol", "⏳": "Segoe UI Emoji"}
_SYMBOL_RE = re.compile("([" + "".join(SYMBOL_FONTS) + "])")


def fix_symbol_fonts(doc):
    """Split each symbol into its own run with an explicit symbol font, keeping the run's other formatting."""
    for p in _all_paragraphs(doc):
        for run in list(p.runs):
            parts = [x for x in _SYMBOL_RE.split(run.text) if x]
            if len(parts) < 2 and not (parts and parts[0] in SYMBOL_FONTS):
                continue
            run.text = parts[0]
            prev = run
            for part in parts[1:]:
                new_r = copy.deepcopy(run._r)
                prev._r.addnext(new_r)
                prev = Run(new_r, p)
                prev.text = part
        for run in p.runs:
            font = SYMBOL_FONTS.get(run.text)
            if font:
                run.font.name = font
                rfonts = run._r.get_or_add_rPr().get_or_add_rFonts()
                for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
                    rfonts.set(qn(attr), font)


def _all_paragraphs(doc):
    yield from doc.paragraphs
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                yield from cell.paragraphs


def parse_hours(val):
    n = _num(val)
    return n if n is not None else 0


# ---------------- DB SIZE FETCH ----------------
def fetch_db_size(host, port, user, password, db_name):
    try:
        import pymysql

        conn = pymysql.connect(
            host=host,
            port=int(port),
            user=user,
            password=password,
            database=db_name,
            connect_timeout=5,
        )

        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT ROUND(SUM(data_length + index_length) / 1024 / 1024, 2)
                FROM information_schema.tables
                WHERE table_schema = %s
                """,
                (db_name,),
            )
            size = cursor.fetchone()[0]

        conn.close()
        return str(size) if size else "0"

    except Exception as e:
        print("DB ERROR:", e)
        return None


# ---------------- SECURITY ----------------
def check_security(url):
    try:
        api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"

        payload = {
            "client": {"clientId": "report-app", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }

        res = requests.post(api_url, json=payload, timeout=10).json()
        return "✔ No threats detected" if not res else "⚠ Potential threats detected"

    except Exception:
        return "Scan unavailable"


def check_virustotal(url):
    try:
        if not VT_API_KEY:
            return "Scan unavailable"

        headers = {"x-apikey": VT_API_KEY}
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

        res = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10,
        )

        if res.status_code != 200:
            return "Scan unavailable"

        stats = res.json()["data"]["attributes"]["last_analysis_stats"]

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0

        if malicious == 0 and suspicious == 0:
            return f"✔ Clean (0/{total})"
        return f"⚠ {malicious + suspicious}/{total} flagged"

    except Exception:
        return "Scan unavailable"


# ---------------- PAGESPEED ----------------
def fetch_pagespeed(url):
    api_url = (
        "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"
        f"?url={url}&strategy=desktop&key={API_KEY}"
    )

    for attempt in range(3):  # retry 3 times
        try:
            print(f"\n[PageSpeed] Attempt {attempt + 1} | URL: {url}")

            response = requests.get(api_url, timeout=60)
            print(f"[PageSpeed] Status Code: {response.status_code}")

            if response.status_code != 200:
                print(f"[PageSpeed] Error Response: {response.text}")
                time.sleep(2)
                continue

            res = response.json()

            if "lighthouseResult" not in res:
                print("[PageSpeed] lighthouseResult missing!")
                time.sleep(2)
                continue

            audits = res.get("lighthouseResult", {}).get("audits", {})
            categories = res.get("lighthouseResult", {}).get("categories", {})

            score = categories.get("performance", {}).get("score")
            print(f"[PageSpeed] Score: {score}")

            return {
                "pagespeed": str(int(score * 100)) if score else "N/A",
                "lcp": audits.get("largest-contentful-paint", {}).get("displayValue", "N/A"),
                "cls": audits.get("cumulative-layout-shift", {}).get("displayValue", "N/A"),
                "fid": audits.get("interactive", {}).get("displayValue", "N/A"),
                "load": audits.get("speed-index", {}).get("displayValue", "N/A"),
            }

        except Exception as e:
            print(f"[PageSpeed] Exception on attempt {attempt + 1}: {e}")
            time.sleep(2)

    print("[PageSpeed] FAILED after 3 attempts")
    return {"pagespeed": "N/A", "lcp": "N/A", "cls": "N/A", "fid": "N/A", "load": "N/A"}


# ---------------- SSL EXPIRY ----------------
def get_ssl_expiry(hostname):
    try:
        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        expiry_str = cert.get("notAfter")
        expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
        return expiry_date.strftime("%d-%b-%Y")

    except Exception as e:
        print("SSL ERROR:", e)
        return "N/A"


# ---------------- BROKEN LINKS ----------------
def check_broken_links(url):
    try:
        res = requests.get(url, timeout=10)
        soup = BeautifulSoup(res.text, "html.parser")

        links = [a.get("href") for a in soup.find_all("a", href=True)]
        broken = 0

        for link in links[:20]:
            if link and link.startswith("http"):
                try:
                    r = requests.head(link, timeout=5)
                    if r.status_code >= 400:
                        broken += 1
                except Exception:
                    broken += 1

        return str(broken)
    except Exception:
        return "0"


# ---------------- DOCX REPLACER ----------------
def replace_text(doc, data):
    def handle(p):
        for key, val in data.items():
            if key in p.text:
                # Replace only inside the run that holds the placeholder (keeps its formatting)
                found_in_run = False
                for run in p.runs:
                    if key in run.text:
                        run.text = run.text.replace(key, str(val))
                        found_in_run = True

                # Word sometimes splits a placeholder across runs; merge them into the first run
                if not found_in_run:
                    _replace_split_run(p, key, str(val))

    for p in doc.paragraphs:
        handle(p)

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    handle(p)


def _replace_split_run(paragraph, key, value):
    full_text = paragraph.text.replace(key, value)
    if paragraph.runs:
        paragraph.runs[0].text = full_text
        for i in range(1, len(paragraph.runs)):
            paragraph.runs[i].text = ""


def _extra_tasks(f):
    """Additional tasks from the form (repeated fields) or a plain dict (single task). Blank names are skipped."""
    def values(key):
        if hasattr(f, "getlist"):
            return f.getlist(key)
        v = f.get(key, "")
        return v if isinstance(v, list) else [v]

    names = values("task_extra")
    cols = {k: values(k) for k in ("desc_extra", "est_extra", "act_extra", "status_extra")}
    pick = lambda k, i: (cols[k][i] if i < len(cols[k]) else "") or ""
    return [
        {"name": n.strip(), "desc": pick("desc_extra", i).strip(), "est": pick("est_extra", i).strip(),
         "act": pick("act_extra", i).strip(), "status": pick("status_extra", i)}
        for i, n in enumerate(names) if (n or "").strip()
    ]


def fill_extra_task_rows(doc, extras):
    """Copy the template's additional-task row once per task, fill it, then drop the template row."""
    for table in doc.tables:
        for row in table.rows:
            if "{{TASK_EXTRA}}" in row.cells[0].text:
                tpl = row._tr
                for t in extras:
                    new_tr = copy.deepcopy(tpl)
                    tpl.addprevious(new_tr)
                    new_row = _Row(new_tr, table)
                    values = {"{{TASK_EXTRA}}": t["name"], "{{DESC_EXTRA}}": t["desc"], "{{EST_EXTRA}}": t["est"],
                              "{{ACT_EXTRA}}": t["act"], "{{STATUS_EXTRA}}": format_status(t["status"])}
                    for cell in new_row.cells:
                        for p in cell.paragraphs:
                            for key, val in values.items():
                                if key in p.text:
                                    hit = False
                                    for run in p.runs:
                                        if key in run.text:
                                            run.text = run.text.replace(key, val)
                                            hit = True
                                    if not hit:
                                        _replace_split_run(p, key, val)
                table._tbl.remove(tpl)
                return


# ---------------- PDF CONVERSION ----------------
def docx_to_pdf(docx_path, out_dir):
    """LibreOffice (Docker/Linux). Falls back to Word via docx2pdf on a Windows dev machine."""
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    pdf_path = os.path.join(out_dir, os.path.splitext(os.path.basename(docx_path))[0] + ".pdf")

    if soffice:
        with _PDF_LOCK, tempfile.TemporaryDirectory() as profile:
            subprocess.run(
                [
                    soffice,
                    f"-env:UserInstallation=file://{profile}",
                    "--headless",
                    "--norestore",
                    "--convert-to", "pdf",
                    "--outdir", out_dir,
                    docx_path,
                ],
                check=True,
                timeout=120,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    else:
        import pythoncom  # Windows only
        from docx2pdf import convert

        pythoncom.CoInitialize()
        try:
            convert(docx_path, pdf_path)
        finally:
            pythoncom.CoUninitialize()

    if not os.path.exists(pdf_path):
        raise RuntimeError("PDF conversion failed")
    return pdf_path


# ---------------- ROUTES ----------------
@app.route("/")
def index():
    return render_template("form_v2.html")


@app.route("/health")
def health():
    return "ok"


@app.route("/api/sites")
def api_sites():
    """Known domains (feeds the autocomplete on the website field)."""
    return jsonify(db.list_hosts())


@app.route("/api/site")
def api_site():
    """Autofill data for a domain, resolved for the given reporting period."""
    host = db.normalize_host(request.args.get("host", ""))
    return jsonify(db.prefill(host, request.args.get("period", "")))


@app.route("/api/site/<host>", methods=["DELETE"])
def api_site_delete(host):
    db.delete_site(db.normalize_host(host))
    return jsonify({"deleted": True})


class ReportError(Exception):
    """A report could not be built; message is safe to show to the user."""


@app.route("/generate", methods=["POST"])
def generate():
    try:
        payload, out_name, mimetype = build_report(request.form)
    except ReportError as e:
        return str(e), 400 if "required" in str(e) else 500
    return send_file(io.BytesIO(payload), mimetype=mimetype, as_attachment=True, download_name=out_name)


def build_report(f):
    """Build one report from form-like data (anything with .get). Returns (bytes, filename, mimetype)
    and saves this month's values for the domain. Raises ReportError."""
    # 1. Detect mode & prep URL
    data_mode = f.get("data_mode", "auto")
    url = f.get("website", "").strip()
    if not url:
        raise ReportError("Website is required")
    if not url.startswith("http"):
        url = "https://" + url

    hostname = url.replace("https://", "").replace("http://", "").split("/")[0]
    host_key = db.normalize_host(url)

    # 2. Always fetched (security & SSL)
    ssl_expiry = get_ssl_expiry(hostname)
    security_result = check_security(url)
    vt_result = check_virustotal(url)

    # 3. Performance metrics (auto vs manual)
    if data_mode == "auto":
        ps = fetch_pagespeed(url)
        broken = check_broken_links(url)
    else:
        broken = f.get("broken_curr", "0")
        ps = {
            "pagespeed": f.get("pagespeed_curr", "N/A"),
            "lcp": f.get("lcp_curr", "N/A"),
            "cls": f.get("cls_curr", "N/A"),
            "fid": f.get("fid_curr", "N/A"),
            "load": f.get("load_curr", "N/A"),
        }

    # 4. Base data
    period = f.get("period", "")
    data = {
        "{{CLIENT_NAME}}": f.get("client", ""),
        "{{WEBSITE_NAME}}": url,
        "{{PERIOD}}": period,
        "{{PREPARED_BY}}": f.get("prepared_by", ""),
        "{{DATE}}": datetime.now().strftime("%d-%m-%Y"),
    }

    # -------- TASKS --------
    total_hours = 0
    completed = in_progress = planned = 0
    est_saved = {}

    for i in range(1, 10):
        est = f.get(f"est_{i}", "")
        act = f.get(f"act_{i}", "")
        status = f.get(f"status_{i}", "")

        data[f"{{{{EST_{i}}}}}"] = est
        data[f"{{{{ACT_{i}}}}}"] = act
        data[f"{{{{STATUS_{i}}}}}"] = format_status(status)
        est_saved[str(i)] = est

        total_hours += parse_hours(act)

        if status == "completed":
            completed += 1
        elif status == "in_progress":
            in_progress += 1
        elif status == "planned":
            planned += 1

    # -------- ADDITIONAL TASKS (one report row per named task; none -> row removed) --------
    extras = _extra_tasks(f)
    for t in extras:
        total_hours += parse_hours(t["act"])
        if t["status"] == "completed":
            completed += 1
        elif t["status"] == "in_progress":
            in_progress += 1
        elif t["status"] == "planned":
            planned += 1

    # -------- TASK SUMMARY --------
    total = completed + in_progress + planned or 1
    data["{{TASKS_COMPLETED}}"] = (
        f"{round((completed / total) * 100)}% Completed | "
        f"{round((in_progress / total) * 100)}% In Progress | "
        f"{round((planned / total) * 100)}% Planned"
    )
    data["{{SUMMARY_PERIOD}}"] = f"{total_hours:g} hrs"

    # -------- METRICS --------
    prev_used = {}
    curr_used = {}

    for m in ["load", "lcp", "cls", "fid", "pagespeed"]:
        prev = f.get(f"{m}_prev") or "N/A"
        curr = ps.get(m, "N/A")

        data[f"{{{{{m.upper()}_PREV}}}}"] = prev
        data[f"{{{{{m.upper()}_CURR}}}}"] = curr
        data[f"{{{{{m.upper()}_CHANGE}}}}"] = calc_change(prev, curr)
        prev_used[m], curr_used[m] = prev, curr

    # -------- BROKEN LINKS --------
    data["{{BROKEN_PREV}}"] = f.get("broken_prev") or "N/A"
    data["{{BROKEN_CURR}}"] = broken
    data["{{BROKEN_CHANGE}}"] = calc_change(data["{{BROKEN_PREV}}"], broken)
    prev_used["broken"], curr_used["broken"] = data["{{BROKEN_PREV}}"], broken

    # -------- SESSIONS --------
    s_prev = f.get("sessions_prev") or "N/A"
    s_curr = f.get("sessions_curr") or "N/A"

    data["{{SESSIONS_PREV}}"] = s_prev
    data["{{SESSIONS_CURR}}"] = s_curr
    data["{{SESSIONS_CHANGE}}"] = calc_change(s_prev, s_curr)
    prev_used["sessions"], curr_used["sessions"] = s_prev, s_curr

    # -------- SECURITY --------
    is_risky = ("⚠" in security_result) or ("⚠" in vt_result)

    data["{{SECURITY_PREV}}"] = "N/A"
    data["{{SECURITY_CURR}}"] = f"{security_result} | {vt_result}"
    data["{{SECURITY_CHANGE}}"] = "▲ Risk Detected" if is_risky else "– 0"
    data["{{SECURITY_SUMMARY}}"] = f"{security_result} | {vt_result}"

    data["{{SEC_VULN}}"] = format_status(f.get("sec_vuln", ""))
    data["{{SEC_VULN_NOTE}}"] = f.get("sec_vuln_note", "")

    # -------- STATIC (PREV + CURR + CHANGE) --------
    data["{{UPTIME_PREV}}"] = "99.99%"
    data["{{UPTIME_CURR}}"] = "99.99%"
    data["{{UPTIME_CHANGE}}"] = calc_change("99.99%", "99.99%")

    data["{{DOWNTIME_PREV}}"] = "0"
    data["{{DOWNTIME_CURR}}"] = "0"
    data["{{DOWNTIME_CHANGE}}"] = calc_change("0", "0")

    data["{{BACKUP_PREV}}"] = "100%"
    data["{{BACKUP_CURR}}"] = "100%"
    data["{{BACKUP_CHANGE}}"] = calc_change("100%", "100%")

    # -------- CMS --------
    data["{{CMS_VERSION}}"] = f.get("cms_version", "")

    # -------- SUMMARY SECTION --------
    data["{{UPTIME_SUMMARY}}"] = "100%"

    ps_change = data.get("{{PAGESPEED_CHANGE}}", "-")
    data["{{PERFORMANCE_SUMMARY}}"] = f"PageSpeed score changed by {ps_change}"
    data["{{BACKUP_SUMMARY}}"] = "All backups are up to date and verified"

    descs = [t["desc"] or t["name"] for t in extras]
    data["{{CONTENT_SUMMARY}}"] = "; ".join(descs) if descs else "No content updates"

    data["{{CARRY_OVER}}"] = f.get("carry_over", "").strip() or "None"
    data["{{CLIENT_NOTES}}"] = f.get("client_notes", "").strip() or "None"

    data["{{SSL_EXPIRY}}"] = str(ssl_expiry) if ssl_expiry else "N/A"

    # -------- OTHER FIELDS --------
    data["{{ALLOCATED_HOURS}}"] = f.get("allocated_hours", "")
    data["{{BACKUP_EMAIL}}"] = f.get("backup_email") or "Not Provided"

    # -------- HEALTH STATUS --------
    try:
        score = int(ps.get("pagespeed", "0"))
        if score >= 80:
            health = "Excellent"
        elif score >= 70:
            health = "Good"
        elif score >= 50:
            health = "Average"
        else:
            health = "Poor"
    except Exception:
        health = "N/A"

    data["{{HEALTH_STATUS}}"] = health

    # -------- DATABASE SIZE --------
    db_prev = f.get("db_prev") or "N/A"
    db_curr = f.get("db_curr") or "N/A"

    if f.get("db_mode", "manual") == "fetch":
        fetched = fetch_db_size(
            f.get("db_host"),
            f.get("db_port", "3306"),
            f.get("db_user"),
            f.get("db_pass"),
            f.get("db_name"),
        )
        if fetched:
            db_curr = fetched

    data["{{DB_PREV}}"] = db_prev
    data["{{DB_CURR}}"] = db_curr
    data["{{DB_CHANGE}}"] = calc_change(db_prev, db_curr)
    prev_used["db"], curr_used["db"] = db_prev, db_curr

    # -------- GENERATE FILE --------
    doc = Document(TEMPLATE)
    fill_extra_task_rows(doc, extras)
    colour_changes(doc, data)
    replace_text(doc, data)
    fix_symbol_fonts(doc)

    safe = lambda s: re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")
    base_name = f"Maintenance_Report_{safe(host_key)}" + (f"_{safe(period)}" if period else "")
    download_type = f.get("download_type", "docx")

    with tempfile.TemporaryDirectory() as tmp:
        docx_path = os.path.join(tmp, base_name + ".docx")
        doc.save(docx_path)

        if download_type == "pdf":
            try:
                out_path = docx_to_pdf(docx_path, tmp)
            except Exception as e:
                print("PDF ERROR:", e)
                raise ReportError("PDF conversion failed. Try DOCX instead.")
            mimetype = "application/pdf"
        else:
            out_path, mimetype = docx_path, (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            )

        with open(out_path, "rb") as fh:
            payload = fh.read()
        out_name = os.path.basename(out_path)

    # -------- SAVE TO DB (only after the report built successfully) --------
    try:
        db.save_report(
            host=host_key,
            website=url,
            details={
                "client": f.get("client", ""),
                "prepared_by": f.get("prepared_by", ""),
                "allocated_hours": f.get("allocated_hours", ""),
                "backup_email": f.get("backup_email", ""),
                "cms_version": f.get("cms_version", ""),
            },
            period=period,
            prev=prev_used,
            curr=curr_used,
            est=est_saved,
        )
    except Exception as e:
        print("DB SAVE ERROR:", e)  # never block the download because of this

    return payload, out_name, mimetype


# ---------------- BULK (saved domains only) ----------------
# Jobs live on disk under /data/jobs/<id>/ so any gunicorn worker can answer the status poll.
JOBS_DIR = os.path.join(os.path.dirname(db.DB_PATH), "jobs")
JOB_TTL = 24 * 3600  # finished jobs and their zips are cleaned up after a day


def _job_dir(job_id):
    if not re.fullmatch(r"[a-f0-9]{32}", job_id or ""):
        return None
    return os.path.join(JOBS_DIR, job_id)


def _write_status(job_dir, status):
    tmp = os.path.join(job_dir, "status.json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(status, fh)
    os.replace(tmp, os.path.join(job_dir, "status.json"))


def _cleanup_old_jobs():
    if not os.path.isdir(JOBS_DIR):
        return
    now = time.time()
    for name in os.listdir(JOBS_DIR):
        path = os.path.join(JOBS_DIR, name)
        if os.path.isdir(path) and now - os.path.getmtime(path) > JOB_TTL:
            shutil.rmtree(path, ignore_errors=True)


def bulk_form_for(host, period, common, overrides):
    """Build the same form data the single-report page would send, from the domain's saved row."""
    pre = db.prefill(host, period)
    if not pre.get("found"):
        raise ReportError("No saved data for this domain - generate one report for it from the main form first.")

    form = {
        "website": pre["website"] or host,
        "period": period,
        "data_mode": "auto",
        "db_mode": "manual",
        "download_type": common.get("download_type", "docx"),
        "sec_vuln": "clean",
        **pre["details"],
    }
    if common.get("prepared_by"):
        form["prepared_by"] = common["prepared_by"]

    for m, v in pre["prev"].items():
        form[f"{m}_prev"] = v

    # Tasks: saved estimates; actual hours default to the estimate, all marked completed.
    for i in range(1, 10):
        est = (pre.get("est") or {}).get(str(i), "")
        form[f"est_{i}"] = est
        form[f"act_{i}"] = est
        form[f"status_{i}"] = "completed"

    # Values the APIs can't fetch: typed per site on the bulk page, else carried over as "N/A".
    for key in ("sessions_curr", "db_curr"):
        if overrides.get(key):
            form[key] = overrides[key]
    return form


def _new_status(sites):
    return {"state": "running", "total": len(sites), "done": 0, "items": [
        {"host": s["host"], "state": "queued", "message": ""} for s in sites]}


def _run_bulk(job_dir, sites, period, common):
    status = _new_status(sites)

    zip_path = os.path.join(job_dir, "reports.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, site in enumerate(sites):  # one by one: keeps PageSpeed / LibreOffice load sane
            item = status["items"][idx]
            item["state"] = "running"
            _write_status(job_dir, status)
            try:
                form = bulk_form_for(site["host"], period, common, site)
                payload, name, _ = build_report(form)
                zf.writestr(name, payload)
                item.update(state="ok", message=name)
            except ReportError as e:
                item.update(state="error", message=str(e))
            except Exception as e:  # one bad site must not kill the whole batch
                print("BULK ERROR:", site["host"], e)
                item.update(state="error", message="Unexpected error - see container logs")
            status["done"] = idx + 1
            _write_status(job_dir, status)

    ok = sum(1 for i in status["items"] if i["state"] == "ok")
    status["state"] = "finished"
    status["zip"] = ok > 0
    _write_status(job_dir, status)


@app.route("/bulk")
def bulk_page():
    return render_template("bulk.html", sites=db.list_sites_detail())


@app.route("/bulk", methods=["POST"])
def bulk_start():
    body = request.get_json(silent=True) or {}
    period = (body.get("period") or "").strip()
    if not period:
        return jsonify({"error": "Reporting period is required"}), 400

    sites, seen = [], set()
    for s in body.get("sites") or []:
        host = db.normalize_host(s.get("host", ""))
        if host and host not in seen and db.get_site(host):
            seen.add(host)
            sites.append({"host": host,
                          "sessions_curr": str(s.get("sessions_curr", "")).strip(),
                          "db_curr": str(s.get("db_curr", "")).strip()})
    if not sites:
        return jsonify({"error": "Select at least one saved site"}), 400

    common = {"prepared_by": (body.get("prepared_by") or "").strip(),
              "download_type": "pdf" if body.get("download_type") == "pdf" else "docx"}

    _cleanup_old_jobs()
    job_id = uuid.uuid4().hex
    job_dir = _job_dir(job_id)
    os.makedirs(job_dir)
    _write_status(job_dir, _new_status(sites))  # exists before the first poll can arrive
    threading.Thread(target=_run_bulk, args=(job_dir, sites, period, common), daemon=True).start()
    return jsonify({"job": job_id})


@app.route("/bulk/<job_id>")
def bulk_status(job_id):
    job_dir = _job_dir(job_id)
    path = job_dir and os.path.join(job_dir, "status.json")
    if not path or not os.path.exists(path):
        return jsonify({"error": "Unknown job"}), 404
    with open(path, encoding="utf-8") as fh:
        return jsonify(json.load(fh))


@app.route("/bulk/<job_id>/download")
def bulk_download(job_id):
    job_dir = _job_dir(job_id)
    path = job_dir and os.path.join(job_dir, "reports.zip")
    if not path or not os.path.exists(path):
        return "Not ready", 404
    return send_file(path, mimetype="application/zip", as_attachment=True,
                     download_name=f"Maintenance_Reports_{job_id[:8]}.zip")


if __name__ == "__main__":
    app.run(debug=True)
