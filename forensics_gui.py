# forensics_gui.py
# Single-file app: Authenticate -> Scan Trash -> Detect Restored / Permanently Deleted -> Export PDF
# GUI: CustomTkinter (modern dark). Clean DF look.

import os
import threading
import sqlite3
import traceback
from datetime import datetime
import customtkinter as ctk
from tkinter import messagebox, ttk

# Google Drive imports
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from google_auth_oauthlib.flow import InstalledAppFlow
from google.oauth2.credentials import Credentials

# PDF
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle

# ---------------- CONFIG ----------------
# IMPORTANT: use drive.readonly so trashed file metadata is available
SCOPES = ['https://www.googleapis.com/auth/drive.readonly']
CREDENTIALS_FILE = "credentials.json"
TOKEN_FILE = "token.json"
DB_FILE = "db.sqlite3"

# ---------------- DB ----------------
def init_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS deleted_files (
            id TEXT PRIMARY KEY,
            file_name TEXT,
            owner TEXT,
            deleted_time TEXT,
            status TEXT,
            recorded_at TEXT,
            last_checked TEXT
        )
    """)
    conn.commit()
    return conn

# ---------------- Google Auth ----------------
def authenticate_drive():
    """
    Returns a googleapiclient service instance after OAuth.
    Raises exceptions up for UI to handle.
    """
    creds = None
    if os.path.exists(TOKEN_FILE):
        creds = Credentials.from_authorized_user_file(TOKEN_FILE, SCOPES)
    else:
        if not os.path.exists(CREDENTIALS_FILE):
            raise FileNotFoundError("credentials.json not found. Put your OAuth client JSON in the same folder.")
        flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_FILE, SCOPES)
        creds = flow.run_local_server(port=0)
        with open(TOKEN_FILE, "w") as fh:
            fh.write(creds.to_json())
    service = build('drive', 'v3', credentials=creds)
    return service

# ---------------- Drive helpers ----------------
def fetch_trashed_files(service):
    """Return list of trashed files (full pages)."""
    files = []
    page_token = None
    while True:
        res = service.files().list(
            q="trashed=true",
            fields="nextPageToken, files(id, name, owners, modifiedTime)",
            pageToken=page_token,
            pageSize=1000
        ).execute()
        files.extend(res.get('files', []))
        page_token = res.get('nextPageToken')
        if not page_token:
            break
    return files

def try_get_file_meta(service, file_id):
    """
    Return metadata dict if file exists (in any state), else None.
    If file exists: contains 'id', 'name', 'trashed' boolean (if available).
    """
    try:
        return service.files().get(fileId=file_id, fields="id, name, trashed").execute()
    except HttpError as e:
        # 404 or permission errors -> return None
        return None
    except Exception:
        return None

# ---------------- DB operations ----------------
def upsert_trash_records(conn, files):
    """
    Insert or update DB entries for current trash items.
    Set status = 'trashed' and recorded_at if new.
    """
    c = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for f in files:
        fid = f.get('id')
        name = f.get('name', '<no-name>')
        owner = (f.get('owners') and f.get('owners')[0].get('emailAddress')) or 'unknown'
        deleted_time = f.get('modifiedTime')
        # Insert only if not exists, else update last_checked and fields
        c.execute("""
            INSERT OR REPLACE INTO deleted_files (id, file_name, owner, deleted_time, status, recorded_at, last_checked)
            VALUES (?, ?, ?, ?, ?, COALESCE((SELECT recorded_at FROM deleted_files WHERE id=?), ?), ?)
        """, (fid, name, owner, deleted_time, 'trashed', fid, now, now))
    conn.commit()

def mark_restored(conn, file_id):
    c = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("UPDATE deleted_files SET status=?, last_checked=? WHERE id=?", ('restored', now, file_id))
    conn.commit()

def mark_permanently_deleted(conn, file_id):
    c = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("UPDATE deleted_files SET status=?, last_checked=? WHERE id=?", ('permanently_deleted', now, file_id))
    conn.commit()

def fetch_by_status(conn, status):
    c = conn.cursor()
    c.execute("SELECT id, file_name, owner, deleted_time, status, recorded_at FROM deleted_files WHERE status=? ORDER BY recorded_at DESC", (status,))
    return c.fetchall()

# ---------------- Scan logic ----------------
def scan_trash_and_detect(conn, service, progress_callback=None):
    """
    1) Fetch trashed files and upsert them into DB as 'trashed'
    2) For each known file in DB, test via API:
       - if file exists and trashed=False => restored
       - if file not found via API and previous DB status was 'trashed' => permanently_deleted
    """
    try:
        if progress_callback:
            progress_callback("Fetching trashed files from Drive...")
        trash = fetch_trashed_files(service)
        upsert_trash_records(conn, trash)
        if progress_callback:
            progress_callback(f"Found {len(trash)} trashed files. DB updated.")

        # build set of trashed ids (current)
        current_trashed_ids = set([f['id'] for f in trash])

        # examine every known record
        c = conn.cursor()
        c.execute("SELECT id, status FROM deleted_files")
        rows = c.fetchall()
        total = len(rows)
        i = 0
        for fid, status in rows:
            i += 1
            if progress_callback:
                progress_callback(f"Checking {i}/{total} ...")
            meta = try_get_file_meta(service, fid)
            if meta:
                # file exists on drive (maybe restored or still trashed)
                trashed_flag = meta.get('trashed', False)
                if trashed_flag:
                    # still trashed — keep as trashed (DB already handled)
                    pass
                else:
                    # exists and not trashed => restored
                    if status != 'restored':
                        mark_restored(conn, fid)
                        if progress_callback:
                            progress_callback(f"Restored detected: {meta.get('name')}")
            else:
                # API can't find the file => likely permanently deleted
                # If previously was trashed, mark permanently deleted
                if status == 'trashed':
                    mark_permanently_deleted(conn, fid)
                    if progress_callback:
                        progress_callback(f"Permanently deleted deduced: {fid}")
                else:
                    # Defensive: mark permanently_deleted if missing
                    mark_permanently_deleted(conn, fid)
                    if progress_callback:
                        progress_callback(f"Permanently deleted (defensive): {fid}")

        if progress_callback:
            progress_callback("Scan complete.")
    except Exception as e:
        if progress_callback:
            progress_callback("Error during scan: " + str(e))
        raise

# ---------------- PDF report ----------------
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

def generate_pdf(conn, filename="ForensicsReport.pdf"):
    cursor = conn.cursor()
    cursor.execute("SELECT file_name, owner, deleted_time, status FROM deleted_files")
    rows = cursor.fetchall()

    # PDF setup
    pdf = SimpleDocTemplate(
        filename,
        pagesize=A4,
        rightMargin=25,
        leftMargin=25,
        topMargin=30,
        bottomMargin=20
    )

    styles = getSampleStyleSheet()
    wrap = styles["BodyText"]

    data = [["File Name", "Owner", "Deleted Time", "Status"]]

    # Wrap text to avoid cutting
    for r in rows:
        data.append([
            Paragraph(str(r[0]), wrap),
            Paragraph(str(r[1]), wrap),
            Paragraph(str(r[2]), wrap),
            Paragraph(str(r[3]).upper(), wrap)
        ])

    # Table styling
    table = Table(data, colWidths=[150, 150, 120, 80])

    style = TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#1e1e1e")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.whitesmoke),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,0), 12),
        ("BOTTOMPADDING", (0,0), (-1,0), 12),

        ("GRID", (0,0), (-1,-1), 0.4, colors.grey),

        ("VALIGN", (0,0), (-1,-1), "TOP"),
    ])

    # Alternating row colors
    for i in range(1, len(data)):
        if i % 2 == 0:
            style.add("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f0f0f0"))
        else:
            style.add("BACKGROUND", (0, i), (-1, i), colors.HexColor("#ffffff"))

    table.setStyle(style)

    pdf.build([table])
    print("✅ Clean PDF generated successfully:", filename)


# ---------------- GUI ----------------
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class ForensicsGUI(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Cloud Forensics — Trash / Restore Detector")
        self.geometry("1050x650")
        self.conn = init_db()
        self.service = None

        # Left sidebar
        sidebar = ctk.CTkFrame(self, width=220, corner_radius=12, fg_color="#0b1220")
        sidebar.pack(side="left", fill="y", padx=12, pady=12)

        title = ctk.CTkLabel(sidebar, text="CYBER FORENSICS", font=("Consolas", 20, "bold"), text_color="#39ff14")
        title.pack(pady=(10,6))

        self.auth_btn = ctk.CTkButton(sidebar, text="Authenticate", command=self.thread_authenticate, width=180)
        self.auth_btn.pack(pady=6)

        self.scan_btn = ctk.CTkButton(sidebar, text="Scan Trash & Detect", command=self.thread_scan, width=180)
        self.scan_btn.pack(pady=6)

        self.export_btn = ctk.CTkButton(sidebar, text="Export PDF Report", command=self.export_pdf, width=180)
        self.export_btn.pack(pady=6)

        self.reset_btn = ctk.CTkButton(sidebar, text="Reset token.json", command=self.reset_token, width=180)
        self.reset_btn.pack(pady=6)

        note = ctk.CTkLabel(sidebar, text="Note: Use your own credentials.json\n(Desktop OAuth).", fg_color=None, wraplength=200, justify="left")
        note.pack(pady=(8,4))

        # Right: tabs for Trashed / Restored / Permanently Deleted
        right = ctk.CTkFrame(self, corner_radius=12)
        right.pack(side="right", fill="both", expand=True, padx=12, pady=12)

        self.status_var = ctk.StringVar(value="Ready")
        status_label = ctk.CTkLabel(self, textvariable=self.status_var, anchor="w")
        status_label.pack(side="bottom", fill="x")

        tab_view = ttk.Notebook(right)
        tab_view.pack(fill="both", expand=True, padx=8, pady=8)

        # Trashed tab
        self.tab_trashed = ttk.Frame(tab_view)
        self.tree_trashed = self._create_table(self.tab_trashed)
        tab_view.add(self.tab_trashed, text="Trashed")

        # Restored tab
        self.tab_restored = ttk.Frame(tab_view)
        self.tree_restored = self._create_table(self.tab_restored)
        tab_view.add(self.tab_restored, text="Restored")

        # Permanently deleted tab
        self.tab_deleted = ttk.Frame(tab_view)
        self.tree_deleted = self._create_table(self.tab_deleted)
        tab_view.add(self.tab_deleted, text="Permanently Deleted")

        # load initial
        self.refresh_tables()

    def _create_table(self, parent):
        cols = ("File Name", "Owner", "Deleted Time", "Status")
        tree = ttk.Treeview(parent, columns=cols, show="headings")
        for c in cols:
            tree.heading(c, text=c)
            tree.column(c, width=200 if c!="Owner" else 180, anchor="w")
        vsb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscroll=vsb.set)
        tree.pack(side="left", fill="both", expand=True, padx=(6,0), pady=6)
        vsb.pack(side="right", fill="y", padx=(0,6), pady=6)
        return tree

    # ---------- threaded actions ----------
    def thread_authenticate(self):
        t = threading.Thread(target=self.authenticate, daemon=True)
        t.start()

    def authenticate(self):
        self.set_status("Authenticating...")
        try:
            self.service = authenticate_drive()
            self.set_status("Authenticated ✓")
            messagebox.showinfo("Auth", "Authenticated successfully. Now click 'Scan Trash & Detect'.")
        except Exception as e:
            self.set_status("Auth failed.")
            messagebox.showerror("Auth Error", str(e))

    def thread_scan(self):
        if not self.service:
            messagebox.showwarning("Not Authenticated", "Please click Authenticate first.")
            return
        t = threading.Thread(target=self.scan_action, daemon=True)
        t.start()

    def scan_action(self):
        try:
            self.set_status("Scanning Drive & updating DB...")
            scan_trash_and_detect(self.conn, self.service, progress_callback=self.set_status)
            self.set_status("Scan finished.")
            self.refresh_tables()
            messagebox.showinfo("Scan", "Scan complete. Tables updated.")
        except Exception as e:
            traceback.print_exc()
            self.set_status("Scan error.")
            messagebox.showerror("Scan Error", str(e))

    def export_pdf(self):
        try:
            path = "ForensicsReport.pdf"
            generate_pdf(self.conn, path)
            messagebox.showinfo("PDF", f"Report generated: {path}")
        except Exception as e:
            messagebox.showerror("PDF Error", str(e))

    def reset_token(self):
        if os.path.exists(TOKEN_FILE):
            os.remove(TOKEN_FILE)
            messagebox.showinfo("Reset", "token.json removed. Re-authenticate to refresh permissions.")
        else:
            messagebox.showinfo("Reset", "No token.json present.")
        self.set_status("Token reset (if it existed).")

    # ---------- UI helpers ----------
    def set_status(self, txt):
        def upd():
            self.status_var.set(txt)
        self.after(1, upd)

    def refresh_tables(self):
        # Trashed
        for t in self.tree_trashed.get_children():
            self.tree_trashed.delete(t)
        for rec in fetch_by_status(self.conn, 'trashed'):
            self.tree_trashed.insert("", "end", values=(rec[1], rec[2], rec[3], rec[4]))
        # Restored
        for t in self.tree_restored.get_children():
            self.tree_restored.delete(t)
        for rec in fetch_by_status(self.conn, 'restored'):
            self.tree_restored.insert("", "end", values=(rec[1], rec[2], rec[3], rec[4]))
        # Permanently deleted
        for t in self.tree_deleted.get_children():
            self.tree_deleted.delete(t)
        for rec in fetch_by_status(self.conn, 'permanently_deleted'):
            self.tree_deleted.insert("", "end", values=(rec[1], rec[2], rec[3], rec[4]))

# ---------------- run ----------------
if __name__ == "__main__":
    app = ForensicsGUI()
    app.mainloop()
