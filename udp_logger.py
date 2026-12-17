#!/usr/bin/env python3
"""
Loxone Debug Server V1.02
  - UDP Port 7777: schreibt Miniserver-Debug-Streams in logs/<IP_DATUM_UHRZEIT>/
  - HTTP Port 8080: Browse, ZIP-Download, Loeschen, Benutzerverwaltung
  - Standard-Login: admin / admin  (bitte sofort aendern)
"""

import html, io, json, os, re, socket, struct, sys, threading, hashlib, secrets, time, shutil, zipfile, subprocess
from datetime import datetime, timedelta
from pathlib import Path
from flask import (Flask, Response, request, send_file, redirect, url_for,
                   session, flash, abort, get_flashed_messages, jsonify)
from functools import wraps

# ── Konfiguration ──────────────────────────────────────────────────────────
LOG_BASE_DIR   = Path("logs")
USERS_FILE       = Path("users.json")
AUDIT_FILE       = Path("audit.json")
SETTINGS_FILE    = Path("settings.json")
ASSIGNMENTS_FILE = Path("assignments.json")
STREAM_TIMEOUT = 30
VERSION        = "V1.11"

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# ── Shared State ───────────────────────────────────────────────────────────
active_streams:    dict = {}
completed_streams: list = []
_lock = threading.Lock()

# ── Audit Log ──────────────────────────────────────────────────────────────
_audit_lock = threading.Lock()

def add_audit(action: str, detail: str = "", user: str = None):
    if user is None:
        try:
            user = session.get("user", "System")
        except RuntimeError:
            user = "System"
    entry = {
        "ts":     datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user":   user,
        "action": action,
        "detail": detail,
    }
    with _audit_lock:
        try:
            log = json.loads(AUDIT_FILE.read_text(encoding="utf-8")) if AUDIT_FILE.exists() else []
        except Exception:
            log = []
        log.insert(0, entry)
        log = log[:2000]
        AUDIT_FILE.write_text(json.dumps(log, indent=2), encoding="utf-8")

# ── Einstellungen ─────────────────────────────────────────────────────────
_SETTINGS_DEFAULTS = {"http_port": 8080, "udp_port": 7777, "stream_timeout": 30, "auto_delete_days": 0, "max_storage_gb": 0, "max_log_size_mb": 10}

def load_settings() -> dict:
    if not SETTINGS_FILE.exists():
        return dict(_SETTINGS_DEFAULTS)
    try:
        saved = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        return {**_SETTINGS_DEFAULTS, **saved}
    except Exception:
        return dict(_SETTINGS_DEFAULTS)

def save_settings(s: dict):
    SETTINGS_FILE.write_text(json.dumps(s, indent=2), encoding="utf-8")

def api_key() -> str:
    """API-Schlüssel aus settings.json; wird beim ersten Zugriff erzeugt."""
    cfg = load_settings()
    if not cfg.get("api_key"):
        cfg["api_key"] = secrets.token_hex(24)
        save_settings(cfg)
    return cfg["api_key"]

def load_assignments() -> dict:
    if not ASSIGNMENTS_FILE.exists():
        return {}
    try:
        return json.loads(ASSIGNMENTS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}

def save_assignment(folder: str, user: str):
    a = load_assignments()
    if user:
        a[folder] = user
    else:
        a.pop(folder, None)
    ASSIGNMENTS_FILE.write_text(json.dumps(a, indent=2), encoding="utf-8")

# ── Übersetzungen ──────────────────────────────────────────────────────────
TRANSLATIONS = {
    "de": {
        "nav_dashboard": "Dashboard", "nav_users": "Benutzer",
        "nav_settings": "Einstellungen", "nav_history": "Verlauf", "nav_logout": "Abmelden",
        "login_title": "Anmelden", "login_subtitle": "Bitte melden Sie sich mit Ihren Zugangsdaten an.",
        "login_user": "Benutzername", "login_pw": "Passwort", "login_btn": "Anmelden",
        "login_error": "Falscher Benutzername oder Passwort.",
        "dash_title": "Dashboard", "dash_subtitle": "Echtzeit-Übersicht aller Miniserver Debug-Streams",
        "dash_active_streams": "Aktive Datenstreams", "dash_completed": "Beendete Sessions",
        "dash_stat_active": "Aktive Streams", "dash_stat_completed": "Beendete Sessions",
        "dash_stat_servers": "Bekannte Miniserver", "dash_stat_volume": "Gesamtvolumen",
        "dash_no_active": "Keine aktiven Streams — warte auf Miniserver-Verbindung auf Port {port}",
        "dash_no_completed": "Noch keine beendeten Sessions.",
        "dash_refresh": "Seite aktualisiert automatisch alle 10 Sekunden",
        "tbl_status": "Status", "tbl_ip": "IP-Adresse", "tbl_start": "Start",
        "tbl_runtime": "Laufzeit", "tbl_last_pkt": "Letztes Paket", "tbl_volume": "Volumen",
        "tbl_actions": "Aktionen", "tbl_end": "Ende", "tbl_duration": "Dauer",
        "badge_active": "Aktiv", "badge_ended": "Beendet",
        "badge_active_count": "{n} aktiv", "badge_total": "{n} gesamt",
        "btn_folder": "Ordner", "btn_zip": "ZIP", "btn_live": "&#9654; Live",
        "btn_delete": "Löschen", "btn_open": "Öffnen", "btn_zip_dl": "ZIP Download",
        "btn_download": "Download", "btn_save": "Speichern", "btn_cancel": "Abbrechen",
        "btn_create": "Anlegen", "btn_edit": "Bearbeiten", "btn_restart": "Server neu starten",
        "confirm_delete_folder": "Ordner {name} und alle Dateien löschen?",
        "confirm_delete_file": "Datei «{name}» löschen?",
        "confirm_restart": "Server wirklich neu starten?",
        "confirm_delete_user": "Benutzer «{name}» wirklich löschen?",
        "files_title": "Dateien", "files_subtitle": "Log-Archive – jede Session erhält einen eigenen Ordner (IP + Startzeit)",
        "files_col_ip": "Miniserver IP", "files_col_start": "Startzeit",
        "files_col_logs": "Log-Dateien", "files_col_size": "Gesamtgröße", "files_col_action": "Aktionen",
        "files_no_logs": "Noch keine Logs vorhanden. Warte auf eingehende UDP-Pakete auf Port {port}.",
        "files_no_logs_folder": "Keine Log-Dateien in diesem Ordner.",
        "files_miniserver_logs": "Debug-Logs dieses Miniserver",
        "files_log_files": "Log-Dateien", "files_folders": "Miniserver Ordner",
        "files_col_filename": "Dateiname", "files_col_created": "Erstellt",
        "files_zip_download": "ZIP-Archiv herunterladen ({size})",
        "files_delete_folder": "Ordner löschen",
        "files_confirm_folder": "Gesamten Ordner «{name}» löschen?",
        "files_count": "{n} Datei(en) · {size} gesamt",
        "files_not_found": "Ordner nicht gefunden.",
        "files_no_dl": "Keine Dateien zum Herunterladen.",
        "files_invalid_path": "Ungültiger Pfad.",
        "files_deleted": "Datei gelöscht.", "files_not_found_file": "Datei nicht gefunden.",
        "folder_deleted": "Ordner gelöscht.", "folder_not_found": "Ordner nicht gefunden.",
        "users_title": "Benutzerverwaltung", "users_subtitle": "Zugangsdaten und Berechtigungen verwalten",
        "users_col_name": "Benutzername", "users_col_role": "Rolle", "users_you": "(Sie)",
        "users_admin": "Administrator", "users_user": "Benutzer",
        "users_new": "Neuen Benutzer anlegen",
        "users_edit_title": "Benutzer bearbeiten: {name}",
        "users_edit_pw": "Neues Passwort", "users_edit_pw_hint": "(leer = nicht ändern)",
        "users_edit_role": "Rolle", "users_edit_role_disabled": "Eigene Rolle kann nicht geändert werden",
        "users_err_empty": "Benutzername und Passwort dürfen nicht leer sein.",
        "users_err_exists": "Benutzer bereits vorhanden.",
        "users_err_role": "Ungültige Rolle.",
        "users_created": "Benutzer '{name}' wurde angelegt.",
        "users_updated": "Benutzer '{name}' aktualisiert.",
        "users_deleted": "Benutzer '{name}' gelöscht.",
        "users_err_self": "Eigenen Account nicht löschbar.",
        "users_err_not_found": "Benutzer nicht gefunden.",
        "users_err_last_admin_del": "Letzten Administrator nicht löschbar.",
        "users_err_last_admin_role": "Letzten Administrator nicht degradierbar.",
        "users_page": "Benutzer: {name}",
        "settings_title": "Einstellungen", "settings_subtitle": "Server-Konfiguration – Port-Änderungen erfordern einen Neustart",
        "settings_params": "Server-Parameter",
        "settings_http_port": "HTTP Port", "settings_http_port_hint": "(Web-Interface, Neustart erforderlich)",
        "settings_udp_port": "UDP Port", "settings_udp_port_hint": "(Miniserver Debug-Stream, Neustart erforderlich)",
        "settings_timeout": "Stream Timeout", "settings_timeout_hint": "(Sekunden ohne Daten → Stream gilt als beendet, sofort aktiv)",
        "settings_auto_delete": "Automatisch löschen nach", "settings_auto_delete_hint": "(Tage nach Stream-Ende, 0 = deaktiviert, sofort aktiv)",
        "settings_max_storage": "Maximaler Speicherbedarf", "settings_max_storage_hint": "(GB, 0 = deaktiviert — älteste Ordner werden automatisch gelöscht, sofort aktiv)",
        "settings_log_size": "Max. Log-Dateigröße", "settings_log_size_hint": "(MB pro Datei — bei Erreichen wird automatisch eine neue Datei angelegt, sofort aktiv)",
        "settings_log_size_lbl": "Log-Größe",
        "settings_current": "Aktuelle Werte", "settings_timeout_lbl": "Timeout",
        "settings_auto_delete_lbl": "Auto-Löschen", "settings_auto_delete_off": "Aus",
        "settings_max_storage_lbl": "Max. Speicher", "settings_max_storage_off": "Aus",
        "settings_restart_title": "Server-Neustart",
        "settings_restart_desc": "Startet den Server-Prozess neu. Alle aktiven Streams werden kurz unterbrochen. Port-Änderungen werden erst nach einem Neustart wirksam.",
        "settings_err": "Ungültige Eingabe. Ports: 1–65535, Timeout: 1–3600 s, Auto-Löschen: ≥ 0, Max. Speicher: ≥ 0 GB.",
        "settings_saved": "Einstellungen gespeichert.",
        "settings_saved_restart": "Einstellungen gespeichert. Port-Änderungen werden erst nach Neustart des Servers wirksam.",
        "settings_no_change": "Keine Änderungen.",
        "history_title": "Verlauf", "history_subtitle": "Protokoll aller Aktionen: Benutzer, Downloads, Löschungen, Streams, Neustart",
        "history_log": "Aktivitätsprotokoll", "history_entries": "{n} Einträge",
        "history_empty": "Noch keine Einträge vorhanden.",
        "history_col_ts": "Zeitstempel", "history_col_user": "Benutzer",
        "history_col_action": "Aktion", "history_col_detail": "Detail",
        "restart_title": "Server wird neu gestartet…",
        "restart_subtitle": "Bitte warten — die Seite lädt automatisch neu sobald der Server bereit ist.",
        "restart_connecting": "Verbinde neu…",
        "live_subtitle": "Debug-Stream Liveansicht", "live_lines": "Letzte", "live_lines2": "Zeilen",
        "live_autoscroll": "Auto-Scroll", "live_connecting": "Verbinde...",
        "live_ended": "— Stream beendet —",
        "live_no_log": "Kein Log für diese IP gefunden.",
        "logs_bc": "Logs", "before_n_s": "vor {n} s", "lang_label": "Sprache",
        "audit_login_ok": "Login", "audit_login_fail": "Login fehlgeschlagen",
        "audit_stream_start": "Stream gestartet", "audit_stream_end": "Stream beendet",
        "audit_dl_file": "Download Datei", "audit_dl_zip": "Download ZIP",
        "audit_del_file": "Datei gelöscht", "audit_del_folder": "Ordner gelöscht",
        "audit_auto_del": "Automatisch gelöscht", "audit_storage_del": "Speicherlimit: gelöscht", "audit_user_add": "Benutzer angelegt",
        "audit_user_edit": "Benutzer bearbeitet", "audit_user_del": "Benutzer gelöscht",
        "audit_settings": "Einstellungen geändert", "audit_restart": "Server-Neustart",
        "audit_pw_changed": "Passwort geändert", "audit_role": "Rolle",
        "audit_no_change": "keine Änderung",
        "footer": f"Loxone Debug Server {VERSION}",
        "update_title": "Software-Update",
        "update_status_ok": "Aktuell", "update_status_available": "Update verfügbar",
        "update_btn_check": "Auf Update prüfen", "update_btn_pull": "Update installieren",
        "update_checking": "Prüfe…", "update_pulling": "Wird geladen…",
        "update_pull_ok": "Update installiert – bitte Server neu starten.", "update_pull_fail": "Update fehlgeschlagen",
        "audit_update_check": "Update geprüft", "audit_git_pull": "Update installiert",
        "weekdays": "Mo,Di,Mi,Do,Fr,Sa,So", "date_fmt": "%d.%m.%Y",
        "tbl_day": "Tag", "tbl_days": "Tage", "tbl_files": "Dateien", "n_days": "{n} Tag(e)",
        "installation": "Anlage", "session_one": "Session", "btn_session_folder": "Ganze Session",
        "pick_title": "Logs herunterladen", "pick_month": "Ganzer Monat", "pick_format": "Format",
        "confirm_delete_day": "Alle Log-Dateien vom {day} löschen?\n{ms}",
        "day_deleted": "{n} Datei(en) gelöscht.",
        "day_kept": "{n} Datei(en) behalten: noch aktiv oder mit Daten eines anderen Tages.",
        "tbl_role": "Rolle", "tbl_period": "Zeitraum", "tbl_sessions": "Sessions", "tbl_devices": "Geräte",
        "period_now": "jetzt",
        "months": "Januar,Februar,März,April,Mai,Juni,Juli,August,September,Oktober,November,Dezember",
        "group_subtitle": "Alle Miniserver dieser Anlage, laufende und vergangene Aufzeichnungen",
        "group_members": "Miniserver", "ms_subtitle": "Aufzeichnungen nach Tagen, neueste zuerst",
        "api_title": "API-Zugriff",
        "api_desc": "Liefert die aktiven Sessions als JSON. Mit ?status=all auch die beendeten.",
        "api_btn_new": "Neuen Schlüssel erzeugen", "api_new_ok": "Neuer API-Schlüssel erzeugt.",
        "api_confirm_new": "Neuen Schlüssel erzeugen? Der bisherige funktioniert danach nicht mehr.",
        "tbl_serials": "Seriennummer (MAC)", "tbl_assigned_user": "Zuständig",
        "assign_none": "— niemand —",
        "dash_stat_of": "von", "dash_stat_unlimited": "unbegrenzt",
        "err_delete_active": "Aktive Streams können nicht gelöscht werden — bitte warte bis der Stream beendet ist.",
    },
    "en": {
        "nav_dashboard": "Dashboard", "nav_users": "Users",
        "nav_settings": "Settings", "nav_history": "History", "nav_logout": "Sign out",
        "login_title": "Sign in", "login_subtitle": "Please sign in with your credentials.",
        "login_user": "Username", "login_pw": "Password", "login_btn": "Sign in",
        "login_error": "Invalid username or password.",
        "dash_title": "Dashboard", "dash_subtitle": "Real-time overview of all Miniserver debug streams",
        "dash_active_streams": "Active Data Streams", "dash_completed": "Ended Sessions",
        "dash_stat_active": "Active Streams", "dash_stat_completed": "Ended Sessions",
        "dash_stat_servers": "Known Miniservers", "dash_stat_volume": "Total Volume",
        "dash_no_active": "No active streams — waiting for Miniserver connection on port {port}",
        "dash_no_completed": "No ended sessions yet.",
        "dash_refresh": "Page refreshes automatically every 10 seconds",
        "tbl_status": "Status", "tbl_ip": "IP Address", "tbl_start": "Start",
        "tbl_runtime": "Runtime", "tbl_last_pkt": "Last Packet", "tbl_volume": "Volume",
        "tbl_actions": "Actions", "tbl_end": "End", "tbl_duration": "Duration",
        "badge_active": "Active", "badge_ended": "Ended",
        "badge_active_count": "{n} active", "badge_total": "{n} total",
        "btn_folder": "Folder", "btn_zip": "ZIP", "btn_live": "&#9654; Live",
        "btn_delete": "Delete", "btn_open": "Open", "btn_zip_dl": "ZIP Download",
        "btn_download": "Download", "btn_save": "Save", "btn_cancel": "Cancel",
        "btn_create": "Create", "btn_edit": "Edit", "btn_restart": "Restart server",
        "confirm_delete_folder": "Delete folder {name} and all files?",
        "confirm_delete_file": "Delete file «{name}»?",
        "confirm_restart": "Really restart the server?",
        "confirm_delete_user": "Really delete user «{name}»?",
        "files_title": "Files", "files_subtitle": "Log archives — each session gets its own folder (IP + start time)",
        "files_col_ip": "Miniserver IP", "files_col_start": "Start Time",
        "files_col_logs": "Log Files", "files_col_size": "Total Size", "files_col_action": "Actions",
        "files_no_logs": "No logs yet. Waiting for incoming UDP packets on port {port}.",
        "files_no_logs_folder": "No log files in this folder.",
        "files_miniserver_logs": "Debug logs for this Miniserver",
        "files_log_files": "Log Files", "files_folders": "Miniserver Folders",
        "files_col_filename": "Filename", "files_col_created": "Created",
        "files_zip_download": "Download ZIP archive ({size})",
        "files_delete_folder": "Delete folder",
        "files_confirm_folder": "Delete entire folder «{name}»?",
        "files_count": "{n} file(s) · {size} total",
        "files_not_found": "Folder not found.",
        "files_no_dl": "No files to download.",
        "files_invalid_path": "Invalid path.",
        "files_deleted": "File deleted.", "files_not_found_file": "File not found.",
        "folder_deleted": "Folder deleted.", "folder_not_found": "Folder not found.",
        "users_title": "User Management", "users_subtitle": "Manage credentials and permissions",
        "users_col_name": "Username", "users_col_role": "Role", "users_you": "(You)",
        "users_admin": "Administrator", "users_user": "User",
        "users_new": "Create new user",
        "users_edit_title": "Edit user: {name}",
        "users_edit_pw": "New password", "users_edit_pw_hint": "(leave empty to keep current)",
        "users_edit_role": "Role", "users_edit_role_disabled": "Cannot change own role",
        "users_err_empty": "Username and password must not be empty.",
        "users_err_exists": "User already exists.",
        "users_err_role": "Invalid role.",
        "users_created": "User '{name}' has been created.",
        "users_updated": "User '{name}' updated.",
        "users_deleted": "User '{name}' deleted.",
        "users_err_self": "Cannot delete own account.",
        "users_err_not_found": "User not found.",
        "users_err_last_admin_del": "Cannot delete the last administrator.",
        "users_err_last_admin_role": "Cannot demote the last administrator.",
        "users_page": "User: {name}",
        "settings_title": "Settings", "settings_subtitle": "Server configuration — port changes require a restart",
        "settings_params": "Server Parameters",
        "settings_http_port": "HTTP Port", "settings_http_port_hint": "(Web interface, restart required)",
        "settings_udp_port": "UDP Port", "settings_udp_port_hint": "(Miniserver debug stream, restart required)",
        "settings_timeout": "Stream Timeout", "settings_timeout_hint": "(seconds without data → stream considered ended, effective immediately)",
        "settings_auto_delete": "Auto-delete after", "settings_auto_delete_hint": "(days after stream end, 0 = disabled, effective immediately)",
        "settings_max_storage": "Maximum storage", "settings_max_storage_hint": "(GB, 0 = disabled — oldest folders are deleted automatically, effective immediately)",
        "settings_log_size": "Max. log file size", "settings_log_size_hint": "(MB per file — a new file is created automatically when reached, effective immediately)",
        "settings_log_size_lbl": "Log size",
        "settings_current": "Current Values", "settings_timeout_lbl": "Timeout",
        "settings_auto_delete_lbl": "Auto-Delete", "settings_auto_delete_off": "Off",
        "settings_max_storage_lbl": "Max. Storage", "settings_max_storage_off": "Off",
        "settings_restart_title": "Server Restart",
        "settings_restart_desc": "Restarts the server process. Active streams will be briefly interrupted. Port changes only take effect after a restart.",
        "settings_err": "Invalid input. Ports: 1–65535, Timeout: 1–3600 s, Auto-delete: ≥ 0, Max. storage: ≥ 0 GB.",
        "settings_saved": "Settings saved.",
        "settings_saved_restart": "Settings saved. Port changes will take effect after a server restart.",
        "settings_no_change": "No changes.",
        "history_title": "History", "history_subtitle": "Log of all actions: users, downloads, deletions, streams, restart",
        "history_log": "Activity Log", "history_entries": "{n} entries",
        "history_empty": "No entries yet.",
        "history_col_ts": "Timestamp", "history_col_user": "User",
        "history_col_action": "Action", "history_col_detail": "Detail",
        "restart_title": "Restarting server…",
        "restart_subtitle": "Please wait — the page will reload automatically once the server is ready.",
        "restart_connecting": "Reconnecting…",
        "live_subtitle": "Debug stream live view", "live_lines": "Last", "live_lines2": "lines",
        "live_autoscroll": "Auto-scroll", "live_connecting": "Connecting...",
        "live_ended": "— Stream ended —",
        "live_no_log": "No log found for this IP.",
        "logs_bc": "Logs", "before_n_s": "{n} s ago", "lang_label": "Language",
        "audit_login_ok": "Login", "audit_login_fail": "Login failed",
        "audit_stream_start": "Stream started", "audit_stream_end": "Stream ended",
        "audit_dl_file": "Download file", "audit_dl_zip": "Download ZIP",
        "audit_del_file": "File deleted", "audit_del_folder": "Folder deleted",
        "audit_auto_del": "Auto-deleted", "audit_storage_del": "Storage limit: deleted", "audit_user_add": "User created",
        "audit_user_edit": "User edited", "audit_user_del": "User deleted",
        "audit_settings": "Settings changed", "audit_restart": "Server restart",
        "audit_pw_changed": "Password changed", "audit_role": "Role",
        "audit_no_change": "no change",
        "footer": f"Loxone Debug Server {VERSION}",
        "update_title": "Software Update",
        "update_status_ok": "Up to date", "update_status_available": "Update available",
        "update_btn_check": "Check for update", "update_btn_pull": "Install update",
        "update_checking": "Checking…", "update_pulling": "Pulling…",
        "update_pull_ok": "Update installed – please restart the server.", "update_pull_fail": "Update failed",
        "audit_update_check": "Update check", "audit_git_pull": "Update installed",
        "weekdays": "Mon,Tue,Wed,Thu,Fri,Sat,Sun", "date_fmt": "%Y-%m-%d",
        "tbl_day": "Day", "tbl_days": "Days", "tbl_files": "Files", "n_days": "{n} day(s)",
        "installation": "Installation", "session_one": "Session", "btn_session_folder": "Whole session",
        "pick_title": "Download logs", "pick_month": "Whole month", "pick_format": "Format",
        "confirm_delete_day": "Delete all log files of {day}?\n{ms}",
        "day_deleted": "{n} file(s) deleted.",
        "day_kept": "{n} file(s) kept: still active or containing data of another day.",
        "tbl_role": "Role", "tbl_period": "Period", "tbl_sessions": "Sessions", "tbl_devices": "Devices",
        "period_now": "now",
        "months": "January,February,March,April,May,June,July,August,September,October,November,December",
        "group_subtitle": "All Miniservers of this installation, running and past recordings",
        "group_members": "Miniservers", "ms_subtitle": "Recordings by day, newest first",
        "api_title": "API access",
        "api_desc": "Returns the active sessions as JSON. Add ?status=all to include ended ones.",
        "api_btn_new": "Generate new key", "api_new_ok": "New API key generated.",
        "api_confirm_new": "Generate a new key? The current one will stop working.",
        "tbl_serials": "Serial Number (MAC)", "tbl_assigned_user": "Assigned To",
        "assign_none": "— nobody —",
        "dash_stat_of": "of", "dash_stat_unlimited": "unlimited",
        "err_delete_active": "Active streams cannot be deleted — please wait until the stream has ended.",
    },
}

def t(key: str, **kwargs) -> str:
    lang = "de"
    try:
        lang = session.get("lang", "de")
    except RuntimeError:
        pass
    text = TRANSLATIONS.get(lang, TRANSLATIONS["de"]).get(key) \
        or TRANSLATIONS["de"].get(key, key)
    if kwargs:
        try:
            text = text.format(**kwargs)
        except Exception:
            pass
    return text

# ── Passwort ───────────────────────────────────────────────────────────────
def hash_pw(pw: str) -> str:
    salt = secrets.token_hex(16)
    return salt + ":" + hashlib.sha256((salt + pw).encode()).hexdigest()

def check_pw(stored: str, pw: str) -> bool:
    try:
        salt, h = stored.split(":", 1)
        return hashlib.sha256((salt + pw).encode()).hexdigest() == h
    except Exception:
        return False

# ── Benutzer ───────────────────────────────────────────────────────────────
def load_users() -> dict:
    if not USERS_FILE.exists():
        u = {"admin": {"password": hash_pw("admin"), "role": "admin"}}
        USERS_FILE.write_text(json.dumps(u, indent=2))
        print("[WEB] Standardbenutzer erstellt: admin / admin -- bitte aendern!")
        return u
    return json.loads(USERS_FILE.read_text(encoding="utf-8"))

def save_users(u: dict):
    USERS_FILE.write_text(json.dumps(u, indent=2), encoding="utf-8")

# ── Decorators ─────────────────────────────────────────────────────────────
def login_req(f):
    @wraps(f)
    def w(*a, **kw):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return w

def admin_req(f):
    @wraps(f)
    def w(*a, **kw):
        if "user" not in session:
            return redirect(url_for("login"))
        if load_users().get(session["user"], {}).get("role") != "admin":
            flash(t("users_err_role"), "error")
            return redirect(url_for("dashboard"))
        return f(*a, **kw)
    return w

# ── Hilfsfunktionen ────────────────────────────────────────────────────────
def js_attr(text: str) -> str:
    """JS-String für HTML-Attribute (onsubmit="…"): Anführungszeichen müssen maskiert sein."""
    return html.escape(json.dumps(text))

def fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

def fmt_duration(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds} s"
    elif seconds < 3600:
        m, s = divmod(seconds, 60)
        return f"{m} min {s} s"
    elif seconds < 86400:
        h, rem = divmod(seconds, 3600)
        m, s = divmod(rem, 60)
        return f"{h}h {m}min {s}s"
    else:
        d, rem = divmod(seconds, 86400)
        h, rem2 = divmod(rem, 3600)
        m, s = divmod(rem2, 60)
        return f"{d}d {h}h {m}min {s}s"

LOG_FILE_GLOBS = ("*.log", "*.LxMon")

def log_files_in(folder: Path) -> list:
    return [f for g in LOG_FILE_GLOBS for f in folder.glob(g)]

def safe_path(base: Path, rel: str) -> Path:
    p = (base / rel).resolve()
    if not str(p).startswith(str(base.resolve())):
        abort(400, "Ungültiger Pfad")
    return p

def stream_stats():
    with _lock:
        return list(active_streams.values()), list(completed_streams)

# ── Sessions → Miniserver → Anlage (Gateway mit seinen Clients) ────────────
_OVERLAP_SLACK = 600

def build_index() -> tuple[list, dict]:
    """Ordnet alle Sessions ihrem Miniserver und diese ihrer Anlage zu.

    Miniserver = Seriennummer; ist nur die MAC-Endung bekannt: Endung + IP; sonst nur die IP.
    Anlage     = Gateway + Clients, verbunden über die Seriennummern, die das Gateway meldet,
                 oder über die Gateway-IP, die der Client meldet (gleiche Quelle, gleiche Zeit).
    Rückgabe: (Anlagen neueste zuerst, {Miniserver-ID: Anlage})
    """
    active, completed = stream_stats()
    sessions = []
    for s, is_active in [(s, True) for s in active] + [(s, False) for s in completed]:
        s = dict(s, active=is_active)
        s["t0"] = datetime.fromisoformat(s["start_time"]).timestamp()
        s["t1"] = max(s["last_seen"], s["t0"])
        sessions.append(s)

    serial_ips: dict = {}
    for s in sessions:
        if s.get("serial"):
            serial_ips.setdefault(s["serial"], set()).add(s["ip"])
        for ip, sn in (s.get("clients") or {}).items():
            if sn:
                serial_ips.setdefault(sn, set()).add(ip)

    nodes: dict = {}
    for s in sessions:
        tail = s.get("mac_tail", "")
        if not s.get("serial") and tail:
            hits = [sn for sn, ips in serial_ips.items() if sn.endswith(tail) and s["ip"] in ips]
            if len(hits) == 1:
                s["serial"] = hits[0]
        s["mid"] = s.get("serial") or (f"{tail}-{s['ip']}" if tail else f"ip-{s['ip']}")
        nodes.setdefault(s["mid"], []).append(s)

    parent = {mid: mid for mid in nodes}

    def root(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    by_ip: dict = {}
    for s in sessions:
        if s.get("role") != "client":
            by_ip.setdefault(s["ip"], []).append(s)
    for s in sessions:
        for sn in (s.get("clients") or {}).values():
            if sn in parent:
                parent[root(sn)] = root(s["mid"])
        for g in by_ip.get(s.get("gateway_ip") or None, []):
            if root(g["mid"]) == root(s["mid"]):
                continue
            same_source = s.get("ext_ip") and (
                s["ext_ip"] == g.get("ext_ip")
                or (s["ext_ip"] == s["ip"] and g.get("ext_ip") == g["ip"]))      # beide direkt im LAN
            if same_source and s["t0"] - _OVERLAP_SLACK <= g["t1"] and g["t0"] - _OVERLAP_SLACK <= s["t1"]:
                parent[root(s["mid"])] = root(g["mid"])

    groups: dict = {}
    for mid, sess in nodes.items():
        sess.sort(key=lambda s: (s["active"], s["t0"]), reverse=True)
        groups.setdefault(root(mid), []).append({
            "mid":      mid,
            "sessions": sess,
            "ip":       sess[0]["ip"],
            "serial":   next((x for x in map(format_serial, sess) if x), ""),
            "role":     next((s["role"] for s in sess if s.get("role")), ""),
            "active":   [s for s in sess if s["active"]],
            "t0":       min(s["t0"] for s in sess),
            "t1":       max(s["t1"] for s in sess),
            "bytes":    sum(s["bytes_written"] for s in sess),
        })

    result, lookup = [], {}
    for members in groups.values():
        members.sort(key=lambda n: ({"gateway": 0, "client": 2}.get(n["role"], 1), -n["t1"]))
        g = {"head": members[0], "members": members}
        result.append(g)
        for n in members:
            lookup[n["mid"]] = g
    return result, lookup

# ── Log-Dateien nach Tagen ─────────────────────────────────────────────────
_LOG_NAME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})(?:_\d+)*\.(log|LxMon)$")

def session_files(s: dict) -> list:
    """Log-Dateien einer Session mit Zeitraum. Beginn = Dateiname, Ende = letzte Änderung
    (höchstens Beginn der nächsten Datei, falls der Ordner kopiert wurde)."""
    files = []
    try:
        entries = list(os.scandir(LOG_BASE_DIR / s["folder"]))
    except OSError:
        return files
    for e in entries:
        if not e.name.endswith((".log", ".LxMon")):
            continue
        try:
            st = e.stat()
        except OSError:
            continue
        m  = _LOG_NAME_RE.match(e.name)
        t0 = datetime.strptime(m.group(1), "%Y-%m-%d_%H-%M-%S").timestamp() if m else st.st_mtime
        files.append({"folder": s["folder"], "name": e.name, "fmt": e.name.rsplit(".", 1)[1].lower(),
                      "size": st.st_size, "t0": t0, "t1": max(t0, st.st_mtime)})
    files.sort(key=lambda f: (f["fmt"], f["t0"], f["name"]))
    for a, b in zip(files, files[1:]):
        if a["fmt"] == b["fmt"]:
            a["t1"] = min(a["t1"], b["t0"])
    for f in files:
        d, last = datetime.fromtimestamp(f["t0"]).date(), datetime.fromtimestamp(f["t1"]).date()
        f["days"] = []
        while d <= last:
            f["days"].append(d.isoformat())
            d += timedelta(days=1)
    return files

def node_files(node: dict) -> list:
    return [f for s in node["sessions"] for f in session_files(s)]

def in_period(f: dict, period: str) -> bool:
    """period = Tag (JJJJ-MM-TT) oder Monat (JJJJ-MM)."""
    return any(d.startswith(period) for d in f["days"])

_PERIOD_RE = re.compile(r"^\d{4}-\d{2}(-\d{2})?$")

class _ZipSink:
    """Schreibziel ohne seek: zipfile erzeugt damit ein Archiv, das laufend gesendet werden kann."""
    def __init__(self):
        self.parts = []
    def write(self, data):
        self.parts.append(bytes(data))
        return len(data)
    def flush(self):
        pass
    def drain(self) -> bytes:
        data, self.parts = b"".join(self.parts), []
        return data

def zip_response(files: list, zip_name: str) -> Response:
    """Sendet [(Pfad, Name im Archiv)] als ZIP, ohne das Archiv im Speicher oder auf Platte aufzubauen."""
    def generate():
        sink = _ZipSink()
        with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as zf:
            for path, arcname in files:
                try:
                    info = zipfile.ZipInfo.from_file(path, arcname)
                    src  = open(path, "rb")
                except OSError:          # zwischenzeitlich gelöscht
                    continue
                left = info.file_size    # aktive Dateien wachsen weiter: nur der Stand von jetzt
                info.compress_type  = zipfile.ZIP_DEFLATED
                info._compresslevel = 1
                with src, zf.open(info, "w", force_zip64=True) as dst:
                    while left > 0 and (chunk := src.read(min(left, 1 << 20))):
                        left -= len(chunk)
                        dst.write(chunk)
                        yield sink.drain()
                yield sink.drain()
        yield sink.drain()
    return Response(generate(), mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{zip_name}"'})

# ── Loxone Paket-Parser ────────────────────────────────────────────────────
def extract_messages(data: bytes) -> list:
    """Extrahiert Textnachrichten aus einem Loxone UDP-Debug-Paket.

    Loxone-Protokoll (verifiziert gegen https://github.com/Smarteon/lox-debug):
      [Binär-Header]  [Nachrichtentext]  \x00\x1f\x1f
    Der Text steht am Ende des Pakets vor dem 3-Byte-Terminator.
    Extraktion: Rückwärts-Scan vom Terminator, UTF-8 erweitert (Umlaute etc.).
    Fallback: \x00\x01...\x00 Muster für ältere Firmware-Versionen.
    """
    # ── Primär: \x00\x1f\x1f Terminator (Loxone-Protokoll) ──────────────────
    term = data.find(b'\x00\x1f\x1f')
    if term > 0:
        payload = data[:term]
        # Rückwärts-Scan: letzten druckbaren Block finden
        # Bytes 0x20–0x7e (ASCII) + ≥0x80 (UTF-8 Multi-Byte-Sequenzen)
        i = len(payload) - 1
        while i >= 0 and not (0x20 <= payload[i] <= 0x7e or payload[i] >= 0x80):
            i -= 1
        if i >= 0:
            end = i + 1
            while i >= 0 and (0x20 <= payload[i] <= 0x7e or payload[i] >= 0x80):
                i -= 1
            text_bytes = payload[i + 1:end]
            if len(text_bytes) >= 4:
                try:
                    text = text_bytes.decode('utf-8').strip()
                except UnicodeDecodeError:
                    text = text_bytes.decode('latin-1').strip()
                if _is_valid_msg(text):
                    return [text]

    # ── Fallback: \x00\x01...\x00 Muster (ältere Firmware / LxMon-Format) ───
    matches = re.findall(rb'\x00\x01(.+?)\x00', data, re.DOTALL)
    results = []
    for m in matches:
        if len(m) < 4:
            continue
        try:
            text = m.decode('utf-8').strip()
        except UnicodeDecodeError:
            continue
        if _is_valid_msg(text):
            results.append(text)
    return results


def _is_valid_msg(text: str) -> bool:
    """Prüft ob ein dekodierter Text eine echte Loxone-Nachricht ist.
    Echte Meldungen: ≥ 8 Zeichen ODER enthalten mindestens ein Leerzeichen,
    ≥ 80 % druckbare Zeichen, mindestens 4 Zeichen nach strip().
    Filtert Binär-Fragmente wie '1\"\"\"', '@x', einzelne Symbole.
    """
    if not text or len(text) < 4:
        return False
    printable = sum(1 for c in text if c.isprintable())
    if printable / len(text) < 0.8:
        return False
    # Mindestens 8 Zeichen ODER mindestens ein Leerzeichen (echte Meldungen sind mehrteilig)
    return len(text) >= 8 or ' ' in text

# ── Hilfsfunktion: Stream anhand Ordner bzw. Anzeige-IP suchen ────────────
def _stream_by_display_ip(display_ip: str, folder: str = ""):
    """Gibt das aktive Stream-Dict zurück (bevorzugt per Ordner, sonst per IP)."""
    if folder:
        for s in active_streams.values():
            if s.get("folder") == folder:
                return s
    for s in active_streams.values():
        if s["ip"] == display_ip:
            return s
    return None

# ══════════════════════════════════════════════════════════════════════════
# Loxone Debug-Paket (verifiziert gegen LxMon-Dateien von Loxone Config)
# ══════════════════════════════════════════════════════════════════════════
#  Offset  Länge  Inhalt
#   0      2      Magic: 1f fa (Miniserver) | 18 f9 (Linux-Subsystem: lwsd, airplayd …)
#   2      2      Paketlänge inkl. Header (uint16 LE)
#   4      4      Flags/Kategorie
#   8      2      Sequenznummer
#  10      2      Millisekunden
#  12      4      Sekunden seit 01.01.2009 (Miniserver-Zeit)
#  16      4      IP-Adresse des SENDENDEN Miniservers (Gateway / Client)
#  20      8      1f fa: Bytes 24–25 = letzte 2 Bytes der MAC (= Seriennummer)
#                 18 f9: Byte 21      = letztes Byte der MAC
#  28      1      Typ: 1 = Text, 3 = Ping/ICMP-Ergebnis (binär)
#  29      …      Text (cp1252/UTF-8), \0-terminiert
# Ein UDP-Datagramm kann mehrere solcher Pakete hintereinander enthalten.
LOX_MAGICS     = (b"\x1f\xfa", b"\x18\xf9")
LOX_HEADER_LEN = 28
_SERIAL_PREFIXES = ("504F94", "EEE000")   # Loxone MAC-OUIs (Gen2 / Gen1)


def split_lox_packets(data: bytes) -> list:
    """Zerlegt ein UDP-Datagramm in einzelne Loxone-Pakete (leere Liste = unbekanntes Format)."""
    out, o = [], 0
    while o + LOX_HEADER_LEN <= len(data) and data[o:o + 2] in LOX_MAGICS:
        ln = struct.unpack_from("<H", data, o + 2)[0]
        if ln < LOX_HEADER_LEN or o + ln > len(data):
            break
        out.append(data[o:o + ln])
        o += ln
    return out


def _decode_lox_text(raw: bytes) -> str:
    """Wie Loxone Config: UTF-8, ungültige Bytes werden zu Leerzeichen.
    Vertikal-Tab (\\x0b) wird zum Leerzeichen – der Monitor zeigt ihn innerhalb der
    Zeile, nur die Kopierfunktion von Config macht daraus einen Umbruch ohne ID.
    Echte Zeilenumbrüche bleiben erhalten (monitor_line macht daraus eigene Zeilen)."""
    raw = raw.split(b"\x00", 1)[0]
    text = raw.decode("utf-8", errors="replace").replace("�", " ")
    return text.replace("\x0b", " ")


# Feste Meldungen ohne Text (Meldungs-ID = Bytes 6–7 im Header), aus Loxone-Config-Export
_LOX_FIXED_MSGS = {
    0x0647: "HTTP Keep-Alive",
    0x0648: "HTTP No Keep-Alive",
}
# Vorlagen für Text-Telegramme mit Meldungs-ID (Text = Parameter)
_LOX_TEXT_TEMPLATES = {
    0x0643: "HTTP {} disconnected",
}


def lox_time(pkt: bytes) -> str:
    """Miniserver-Zeitstempel des Telegramms (Sekunden seit 2009 + ms) als HH:MM:SS.mmm."""
    ms, secs = struct.unpack_from("<HI", pkt, 10)
    secs %= 86400
    return f"{secs // 3600:02d}:{secs // 60 % 60:02d}:{secs % 60:02d}.{ms % 1000:03d}"


def lox_text(pkt: bytes) -> str:
    """Text eines Telegramms genau so, wie der Loxone-Config-Monitor ihn anzeigt."""
    msg_id = struct.unpack_from("<H", pkt, 6)[0]
    if len(pkt) <= LOX_HEADER_LEN:
        return _LOX_FIXED_MSGS.get(msg_id, f"MSG {msg_id:04X}")
    kind = pkt[28]
    if kind == 3:
        # Meldung mit Parametern. Loxone Config zeigt bei den Zahlen zufällige negative
        # Werte (Fehler in Config, z.B. "-1001164848us"); wir schreiben die echten Werte.
        if msg_id == 0x0450 and len(pkt) >= 34 and pkt[33] == 1:          # int32, \x01, Text
            val = struct.unpack_from("<i", pkt, 29)[0]
            return f"ICMP Ping {val}us {_decode_lox_text(pkt[34:])}"
        if msg_id == 0x0901 and len(pkt) >= 37:                           # int32, int32
            cmd, ln = struct.unpack_from("<ii", pkt, 29)
            return f"LOXONE Config data command {cmd} Len {ln}"
        return f"MSG {msg_id:04X} {pkt[29:].rstrip(bytes(1)).hex(' ')}"
    text = _decode_lox_text(pkt[29:])
    if msg_id in _LOX_TEXT_TEMPLATES:          # Vorlage mit Text als Parameter
        return _LOX_TEXT_TEMPLATES[msg_id].format(text)
    return text


def monitor_line(index: int, ip: str, pkt: bytes = b"", note: str = "") -> str:
    """Zeile(n) im Format des Loxone-Config-Monitors:
    'TelegrammID IP Miniserver-Zeit Text' bzw. für Config-eigene Zeilen (SEQ_ERROR)
    'TelegrammID IP <13 Leerzeichen>Text'. Ein Telegramm steht vollständig in einer
    Zeile (Config würde nach 256 Zeichen teilen – bewusst nicht übernommen). Nur echte
    Zeilenumbrüche im Telegramm ergeben eigene Zeilen; JEDE Zeile beginnt mit der
    Telegramm-ID. Zeilenende CRLF wie im Config-Export."""
    if not pkt:
        return f"{index:08d} {ip} {note}\r\n"
    prefix = f"{index:08d} {ip} {lox_time(pkt)} "
    rows = [part.rstrip(" ")                  # Config entfernt Leerzeichen am Zeilenende
            for part in re.split(r"\r\n|\n|\r", lox_text(pkt))]
    if len(rows) > 1 and rows[-1] == "":
        rows.pop()                            # abschließender Umbruch erzeugt keine Leerzeile
    return "".join(f"{prefix}{r}\r\n" for r in rows)


def seq_error_note(seq: int, last: int) -> str:
    """Loxone-Config-Meldung bei Lücken/Vertauschungen in der Telegramm-Sequenznummer."""
    return f"{' ' * 13}SEQ_ERROR {seq - last - 1} lines missing {seq}/{last}"


def parse_lox_packet(pkt: bytes) -> dict:
    """Liest Absender-IP, MAC-Endung und Text aus einem einzelnen Loxone-Paket."""
    ip = ".".join(str(b) for b in pkt[16:20])
    if pkt[16:20] in (b"\xff\xff\xff\xff", b"\x00\x00\x00\x00"):
        ip = None          # Subsystem kennt seine IP (noch) nicht → über MAC/UDP-Quelle zuordnen
    if pkt[:2] == b"\x1f\xfa":
        tail = pkt[24:26].hex().upper()
        mac_tail = tail if tail != "0000" else ""
    else:
        mac_tail = pkt[21:22].hex().upper() if pkt[21] else ""
    kind = pkt[28] if len(pkt) > LOX_HEADER_LEN else None
    seq = struct.unpack_from("<H", pkt, 8)[0]
    return {"ip": ip, "mac_tail": mac_tail, "kind": kind, "seq": seq, "text": lox_text(pkt)}


def find_own_serial(text: str, ip: str, mac_tail: str) -> str | None:
    """Sucht in einer Meldung die vollständige Seriennummer (= MAC) des Absenders.

    Sicherste Quelle: '192-168-178-210.504F94D019C2.dyndns.loxonecloud.com'.
    Sonst: eine Seriennummer, deren Endung zur MAC-Endung im Paket-Header passt.
    """
    up = text.upper()
    if not mac_tail or ("504F94" not in up and "EEE000" not in up):
        return None
    m = re.search(re.escape(ip.replace(".", "-")) + r"\.([0-9A-F]{12})\.", up)
    if m and m.group(1).endswith(mac_tail):
        return m.group(1)
    for m in re.finditer(r"(?<![0-9A-F])((?:504F94|EEE000)[0-9A-F]{6})(?![0-9A-F])", up):
        sn = m.group(1)
        if sn.endswith(mac_tail) and not sn.startswith("504F94FFFE"):
            return sn
    return None


# Gateway/Client-Verbund: beide Seiten melden den Statusabgleich etwa alle 10 Sekunden.
#   Gateway: MS state received len 56 from 192.168.178.211 (504F94D0A18C 17031116 564167262 5)
#            (ältere Firmware ohne Seriennummer in der Klammer)
#   Client:  MS intercom send state data len 56 V:564167262 to 192.168.178.210
_GW_STATE_RE = re.compile(r"MS state received len \d+ from (\d+\.\d+\.\d+\.\d+) \((?:([0-9A-F]{12}) )?")
_CL_STATE_RE = re.compile(r"MS intercom send state data len \d+ V:\d+ to (\d+\.\d+\.\d+\.\d+)")

def learn_relation(s: dict, text: str) -> bool:
    """Erkennt an einer Meldung, ob der Absender Gateway oder Client ist. True = Metadaten geändert."""
    m = _GW_STATE_RE.search(text)
    if m:
        ip, sn = m.group(1), m.group(2) or ""
        known = s.get("clients") or {}
        if s.get("role") == "gateway" and ip in known and (known[ip] == sn or not sn):
            return False
        s["role"]    = "gateway"
        s["clients"] = {**known, ip: sn}      # neues Dict: Webseiten lesen parallel
        return True
    m = _CL_STATE_RE.search(text)
    if m and not m.group(1).endswith(".255"):
        if s.get("role") == "client" and s.get("gateway_ip") == m.group(1):
            return False
        s["role"], s["gateway_ip"] = "client", m.group(1)
        return True
    return False


def format_serial(s: dict) -> str:
    """Anzeigeform: volle Seriennummer oder 504F94··XXXX solange nur die Endung bekannt ist."""
    if s.get("serial"):
        return s["serial"]
    tail = s.get("mac_tail", "")
    if tail:
        return "504F94" + "·" * (6 - len(tail)) + tail
    return ""


# ── LxMon-Writer (identisches Format wie Loxone Config / Monitor) ─────────
#  Datei:   DWORD 10 (Version) | WORD Anzahl Zeilen | Zeilen …
#  Zeile:   MFC-CArchive-Objekt "CCommonLogDataLine" (1. Zeile mit Klassendef.,
#           danach Klassenreferenz 0x8001)
#           DWORD 11 | SYSTEMTIME Empfang | DWORD 0 | COLORREF Hintergrund |
#           COLORREF Schrift | CString "" | IP (4) | 16×00 | DWORD -1 | DWORD 0 |
#           WORD Länge | Original-Paket
LXMON_MAX_LINES = 0xFFFE   # danach würde MFC auf 32-Bit-Zähler wechseln → neue Datei
_LXMON_CLASS    = b"\xff\xff\x00\x00" + struct.pack("<H", 18) + b"CCommonLogDataLine"
_LXMON_CLASSREF = b"\x01\x80"
# Farben (gerade Zeile, ungerade Zeile, Schrift) – aus Loxone-Config-Dateien ermittelt
_LXMON_COLORS = {
    "default": (0x8CF0C8, 0xA8FFF0, 0x000000),
    "http":    (0xF0008C, 0xFF00A8, 0xFFFFFF),
    "tcp":     (0xC84040, 0xF04C4C, 0x00FFFF),
    "icmp":    (0x808080, 0x999999, 0xFFFFFF),
    "fs":      (0xC8DCF0, 0xF0FFFF, 0x000000),
    "dns":     (0xF0C8F0, 0xFFF0FF, 0x000000),
    "blank":   (0xFFFFFF, 0xFFFFFF, 0x000000),
    "note":    (0x8CBEFF, 0xA8E4FF, 0x000000),   # Config-eigene Zeilen (SEQ_ERROR)
}


def _lxmon_color_family(pkt: bytes) -> str:
    if not pkt:
        return "note"
    if len(pkt) <= LOX_HEADER_LEN:
        return "http"
    if pkt[28] == 3:
        # Ping-Ergebnis mit Ziel-IP ("..\0\0\x01192.168…") grau, andere Binärdaten Standard
        return "icmp" if pkt[32:34] == b"\x00\x01" else "default"
    raw = pkt[29:30 + 8]
    if raw.startswith(b"HTTP") and not raw.startswith(b"HTTP/"):
        return "http"
    if raw.startswith(b"TCP"):
        return "tcp"
    if raw.startswith(b"ICMP"):
        return "icmp"
    if raw.startswith(b"FS "):
        return "fs"
    if raw.startswith(b"DNS "):
        return "dns"
    if raw.startswith(b"\x00"):
        return "blank"
    return "default"


def _mfc_cstring(text: str) -> bytes:
    """MFC-CArchive-Unicode-CString (ff fe ff + Länge + UTF-16LE)."""
    data = text.encode("utf-16le")
    n = len(data) // 2
    if n < 0xFF:
        return b"\xff\xfe\xff" + bytes([n]) + data
    return b"\xff\xfe\xff\xff" + struct.pack("<H", n) + data


def lxmon_record(pkt: bytes, index: int, when: datetime, src_ip: bytes = b"", note: str = "") -> bytes:
    even_bg, odd_bg, fg = _LXMON_COLORS[_lxmon_color_family(pkt)]
    bg = odd_bg if index & 1 else even_bg
    systime = struct.pack("<8H", when.year, when.month, (when.weekday() + 1) % 7, when.day,
                          when.hour, when.minute, when.second, when.microsecond // 1000)
    return ((_LXMON_CLASS if index == 0 else _LXMON_CLASSREF)
            + struct.pack("<I", 11) + systime
            + struct.pack("<III", 0, bg, fg)
            + _mfc_cstring(note)                     # leer, außer bei Config-Zeilen (SEQ_ERROR)
            + (src_ip or pkt[16:20])                 # Absender-IP
            + b"\x00" * 16
            + struct.pack("<iI", -1, 0)
            + struct.pack("<H", len(pkt)) + pkt)


def lxmon_append(path: str, count: int, entries: list, when: datetime, src_ip: str = "") -> int:
    """Hängt Zeilen (Liste aus (paket, notiz)) an eine .LxMon-Datei an und aktualisiert
    den Zeilenzähler. Gibt den neuen Zähler zurück."""
    p = Path(path)
    try:
        src = socket.inet_aton(src_ip) if src_ip else b""
    except OSError:
        src = b""
    body = b"".join(lxmon_record(pk, count + i, when, src, note) for i, (pk, note) in enumerate(entries))
    count += len(entries)
    if not p.exists():
        p.write_bytes(struct.pack("<IH", 10, count) + body)
        return count
    with open(p, "r+b") as f:
        f.seek(0, 2)
        f.write(body)
        f.seek(4)
        f.write(struct.pack("<H", count))
    return count


def write_stream_meta(s: dict):
    try:
        meta = {"ip": s["ip"], "ext_ip": s.get("ext_ip", ""), "serial": s.get("serial", ""),
                "mac_tail": s.get("mac_tail", ""), "role": s.get("role", ""),
                "gateway_ip": s.get("gateway_ip", ""), "clients": s.get("clients", {})}
        (Path(s["logfile"]).parent / "stream.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except OSError:
        pass


def read_stream_meta(folder_path: Path) -> dict:
    try:
        return json.loads((folder_path / "stream.json").read_text(encoding="utf-8"))
    except Exception:
        return {}

_SCAN_BYTES = 5 * 1024 * 1024

def _scan_old_sessions():
    """Ergänzt einmalig Rolle und Seriennummer bei Ordnern älterer Versionen (Ergebnis in stream.json)."""
    with _lock:
        todo = [s for s in completed_streams if s.get("needs_scan")]
    for s in todo:
        folder = Path(s["logfile"]).parent
        had_meta = (folder / "stream.json").exists()
        found = {"role": "", "gateway_ip": "", "clients": {}, "serial": s["serial"]}
        try:
            with open(s["logfile"], "rb") as f:
                text = f.read(_SCAN_BYTES).decode("utf-8", errors="replace")
            if had_meta:      # Ordner vor V1.07 können Meldungen mehrerer Absender mischen
                for line in text.splitlines():
                    if "MS state received" in line or "MS intercom send state" in line:
                        learn_relation(found, line)
            if not found["serial"]:
                m = re.search(re.escape(s["ip"].replace(".", "-")) + r"\.([0-9A-Fa-f]{12})\.", text)
                if m and m.group(1).upper().endswith(s["mac_tail"]):
                    found["serial"] = m.group(1).upper()
            with _lock:
                s.update(found)
                s["needs_scan"] = False
            st = folder.stat()
            write_stream_meta(s)
            os.utime(folder, (st.st_atime, st.st_mtime))   # Auto-Löschen rechnet mit dem Ordnerdatum
        except OSError:
            continue

# ── Startup: vorhandene Log-Ordner als beendete Sessions laden ────────────
def _load_existing_sessions():
    """Scannt logs/ beim Start und füllt completed_streams mit vorhandenen Ordnern."""
    if not LOG_BASE_DIR.exists():
        return
    loaded = 0
    for folder in sorted(LOG_BASE_DIR.iterdir(), key=lambda d: d.stat().st_mtime):
        if not folder.is_dir():
            continue
        name = folder.name
        m = _FOLDER_RE.match(name)
        if not m:
            continue
        ip_part  = m.group(1).replace("_", ".")
        dt_part  = m.group(2)                          # YYYY-MM-DD_HH-MM-SS
        try:
            start_dt = datetime.strptime(dt_part, "%Y-%m-%d_%H-%M-%S")
        except ValueError:
            continue
        # Gesamtgröße und letzte Änderung ermitteln
        log_files = sorted(folder.glob("*.log"), key=lambda f: f.stat().st_mtime)
        if not log_files:
            continue
        total_bytes = sum(f.stat().st_size for f in log_files_in(folder))
        end_mtime   = max(f.stat().st_mtime for f in log_files_in(folder))
        end_dt      = datetime.fromtimestamp(end_mtime)
        meta        = read_stream_meta(folder)
        with _lock:
            completed_streams.append({
                "ip":            meta.get("ip") or ip_part,
                "ext_ip":        meta.get("ext_ip", ""),
                "serial":        meta.get("serial", ""),
                "mac_tail":      meta.get("mac_tail", ""),
                "role":          meta.get("role", ""),
                "gateway_ip":    meta.get("gateway_ip", ""),
                "clients":       meta.get("clients", {}),
                "needs_scan":    "role" not in meta,
                "folder":        name,
                "logfile":       str(log_files[-1]),
                "last_seen":     end_mtime,
                "bytes_written": total_bytes,
                "start_time":    start_dt.isoformat(),
                "end_time":      end_dt.isoformat(),
            })
        loaded += 1
    # Neueste zuerst
    with _lock:
        completed_streams.sort(key=lambda s: s.get("end_time", ""), reverse=True)
    if loaded:
        print(f"[START] {loaded} bestehende Session(s) aus logs/ geladen")

# ── Git-Hilfsfunktionen ────────────────────────────────────────────────────
_GIT_DIR = Path(__file__).parent

def _git_exe() -> str | None:
    """git im PATH oder an den üblichen Windows-Installationsorten suchen."""
    exe = shutil.which("git")
    if exe:
        return exe
    for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                 os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")):
        cand = Path(base) / "Git" / "cmd" / "git.exe"
        if cand.is_file():
            return str(cand)
    return None

def _git(*args, timeout=20) -> tuple[int, str, str]:
    exe = _git_exe()
    if not exe:
        return -1, "", "git not found"
    try:
        r = subprocess.run(
            [exe] + list(args),
            capture_output=True, text=True, timeout=timeout,
            cwd=str(_GIT_DIR)
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except FileNotFoundError:
        return -1, "", "git not found"
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:
        return -1, "", str(e)

def _use_git() -> bool:
    """Git-Update nur, wenn git vorhanden ist UND der Programmordner ein Git-Klon ist."""
    return _git_exe() is not None and (_GIT_DIR / ".git").exists()

# ── Update ohne Git: direkt von GitHub (HTTPS, nur Standardbibliothek) ────
GITHUB_REPO      = "BoriZ33/Loxone-Debug-Server"
GITHUB_BRANCH    = "main"
_INSTALLED_FILE  = _GIT_DIR / ".installed_commit"   # SHA der zuletzt per ZIP installierten Version
# Dateien/Ordner aus dem Repo-ZIP, die nie überschrieben werden (Laufzeitdaten)
_UPDATE_PROTECTED = {"logs", "users.json", "audit.json", "settings.json", "assignments.json", ".installed_commit"}

def _http_get(url: str, timeout: int = 30) -> bytes:
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "Loxone-Debug-Server-Updater",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def _remote_commit() -> str:
    data = json.loads(_http_get(f"https://api.github.com/repos/{GITHUB_REPO}/commits/{GITHUB_BRANCH}"))
    return data["sha"]

def _local_commit() -> str:
    if _use_git():
        _, sha, _ = _git("rev-parse", "HEAD")
        return sha
    try:
        return _INSTALLED_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""          # unbekannt (Ordner wurde manuell kopiert)

def _install_from_zip(sha: str) -> list:
    """Lädt den Repo-Stand als ZIP und überschreibt die Programmdateien. Gibt geänderte Dateien zurück."""
    blob = _http_get(f"https://codeload.github.com/{GITHUB_REPO}/zip/{sha}", timeout=120)
    changed = []
    base = _GIT_DIR.resolve()
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        for info in zf.infolist():
            parts = info.filename.split("/", 1)        # erster Ordner = "<repo>-<sha>/"
            if len(parts) < 2 or not parts[1] or info.is_dir():
                continue
            rel = parts[1]
            if rel.split("/", 1)[0] in _UPDATE_PROTECTED:
                continue
            target = (base / rel).resolve()
            if not str(target).startswith(str(base)):  # Pfad-Traversal verhindern
                continue
            data = zf.read(info)
            if target.is_file() and target.read_bytes() == data:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + ".update-tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)                     # atomar ersetzen
            changed.append(rel)
    _INSTALLED_FILE.write_text(sha, encoding="utf-8")
    return changed

# ── UDP Listener ───────────────────────────────────────────────────────────
def udp_listener():
    LOG_BASE_DIR.mkdir(exist_ok=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    port = load_settings()["udp_port"]
    sock.bind(("0.0.0.0", port))
    sock.settimeout(1.0)
    print(f"[UDP] Lausche auf Port {port}")

    while True:
        try:
            data, (ext_ip, _) = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except Exception as e:
            print(f"[UDP] Fehler: {e}")
            continue
        try:
            _handle_datagram(data, ext_ip)
        except Exception as e:
            print(f"[UDP] Fehler: {e}")


def _new_stream(key: str, ip: str, ext_ip: str, now: float) -> dict:
    safe_ip     = ip.replace(":", "_")
    ts          = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    folder_name = f"{safe_ip}_{ts}"
    idx = 2
    while (LOG_BASE_DIR / folder_name).exists():          # Gateway + Client in derselben Sekunde
        folder_name = f"{safe_ip}-{idx}_{ts}"
        idx += 1
    ip_dir = LOG_BASE_DIR / folder_name
    ip_dir.mkdir(parents=True, exist_ok=True)
    s = {
        "key":           key,
        "ip":            ip,          # IP des sendenden Miniservers (aus Paket-Header)
        "ext_ip":        ext_ip,      # UDP-Quelle (nach NAT, nur intern)
        "folder":        folder_name,
        "logfile":       str(ip_dir / f"{ts}.log"),
        "lxmon":         str(ip_dir / f"{ts}.LxMon"),
        "lxmon_count":   0,
        "serial":        "",
        "mac_tail":      "",
        "role":          "",          # "gateway" | "client" | "" (unbekannt / Einzelgerät)
        "gateway_ip":    "",          # nur Client: IP seines Gateways
        "clients":       {},          # nur Gateway: {Client-IP: Seriennummer}
        "last_seen":     now,
        "bytes_written": 0,
        "start_time":    datetime.now().isoformat(),
    }
    print(f"[UDP] Neuer Stream von {ip} (ext: {ext_ip})  >>  {s['logfile']}")
    add_audit("Stream gestartet", f"IP: {ip}  Ordner: {folder_name}", user="System")
    write_stream_meta(s)
    return s


def _rotate_if_needed(s: dict):
    max_mb = load_settings().get("max_log_size_mb", 10)
    too_big = False
    if max_mb > 0:
        try:
            too_big = Path(s["logfile"]).stat().st_size >= max_mb * 1024 * 1024
        except OSError:
            pass
    new_day = Path(s["logfile"]).name[:10] != datetime.now().strftime("%Y-%m-%d")   # Dateien tageweise trennen
    if not too_big and not new_day and s["lxmon_count"] < LXMON_MAX_LINES:
        return
    ip_dir = Path(s["logfile"]).parent
    new_ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    base, idx = new_ts, 2
    while (ip_dir / f"{base}.log").exists() or (ip_dir / f"{base}.LxMon").exists():
        base = f"{new_ts}_{idx}"
        idx += 1
    s["logfile"]     = str(ip_dir / f"{base}.log")
    s["lxmon"]       = str(ip_dir / f"{base}.LxMon")
    s["lxmon_count"] = 0
    print(f"[UDP] Log rotiert: {s['logfile']}")


def _resolve_unknown_sender(ext_ip: str, mac_tail: str) -> str:
    """Paket ohne IP im Header (18 f9 mit 255.255.255.255): Stream derselben UDP-Quelle
    mit passendem MAC-Endbyte, sonst den zuletzt aktiven Stream dieser Quelle verwenden."""
    with _lock:
        cands = [s for s in active_streams.values() if s.get("ext_ip") == ext_ip]
    if mac_tail:
        for s in cands:
            if s.get("mac_tail", "").endswith(mac_tail):
                return s["ip"]
    if cands:
        return max(cands, key=lambda s: s["last_seen"])["ip"]
    return ext_ip


def _handle_datagram(data: bytes, ext_ip: str):
    now     = time.time()
    now_dt  = datetime.now()
    ts      = now_dt.strftime("%H:%M:%S.%f")[:-3]
    pkts    = split_lox_packets(data)

    # Pakete nach sendendem Miniserver gruppieren (IP im Header, nicht UDP-Quelle)
    groups: dict = {}
    if pkts:
        for pk in pkts:
            info = parse_lox_packet(pk)
            if info["ip"] is None:
                info["ip"] = _resolve_unknown_sender(ext_ip, info["mac_tail"])
            groups.setdefault(info["ip"], []).append((pk, info))
    else:
        # Unbekanntes/älteres Format: alter Text-Extraktor, UDP-Quelle als IP
        groups[ext_ip] = [(None, {"ip": ext_ip, "mac_tail": "", "text": m}) for m in extract_messages(data)]

    with _lock:
        for ip, items in groups.items():
            if not items:
                continue
            key = f"{ext_ip}|{ip}"
            s = active_streams.get(key)
            if s is None:
                s = active_streams[key] = _new_stream(key, ip, ext_ip, now)
            s["last_seen"] = now
            _rotate_if_needed(s)

            meta_changed = False
            entries = []          # (paket, notiz) – identisch für .log und .LxMon
            seqs = s.setdefault("seq", {})
            for pk, info in items:
                if pk is None:    # unbekanntes Format: nur Text vorhanden
                    entries.append((b"", f"{ts} {info['text']}"))
                    continue
                if len(info["mac_tail"]) > len(s["mac_tail"]):   # 1f fa liefert 2 Bytes, 18 f9 nur 1
                    s["mac_tail"] = info["mac_tail"]
                    meta_changed = True
                # Sequenzprüfung wie Loxone Config (pro Absender und Pakettyp)
                seq_key = pk[:2]
                last = seqs.get(seq_key)
                if last is not None and info["seq"] != (last + 1) & 0xFFFF:
                    entries.append((b"", seq_error_note(info["seq"], last)))
                seqs[seq_key] = info["seq"]
                entries.append((pk, ""))
                text = info["text"]
                if text.startswith("MS ") and learn_relation(s, text):
                    meta_changed = True
                if text and not s["serial"]:
                    sn = find_own_serial(text, ip, s["mac_tail"])
                    if sn:
                        s["serial"] = sn
                        meta_changed = True
                        print(f"[UDP] Seriennummer {ip}: {sn}")
            if meta_changed:
                write_stream_meta(s)
            if not entries:
                continue

            # .log: eine Zeile pro Telegramm, Telegramm-ID = Zeilennummer in der .LxMon
            first = s["lxmon_count"]
            chunk = "".join(monitor_line(first + i, ip, pk, note)
                            for i, (pk, note) in enumerate(entries)).encode("utf-8")
            with open(s["logfile"], "ab") as f:
                f.write(chunk)
            s["bytes_written"] += len(chunk)

            before = Path(s["lxmon"]).stat().st_size if s["lxmon_count"] else 0
            s["lxmon_count"] = lxmon_append(s["lxmon"], s["lxmon_count"], entries, now_dt, s["ip"])
            s["bytes_written"] += Path(s["lxmon"]).stat().st_size - before

_last_cleanup = 0.0
_last_storage_check = 0.0

def _folder_size(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())

def _total_log_size() -> int:
    if not LOG_BASE_DIR.exists():
        return 0
    return sum(_folder_size(d) for d in LOG_BASE_DIR.iterdir() if d.is_dir())

def _auto_cleanup():
    days = load_settings().get("auto_delete_days", 0)
    if days <= 0 or not LOG_BASE_DIR.exists():
        return
    cutoff = time.time() - days * 86400
    with _lock:
        active_folders = {s.get("folder") for s in active_streams.values()}
    for d in list(LOG_BASE_DIR.iterdir()):
        if not d.is_dir() or d.name in active_folders:
            continue
        try:
            if d.stat().st_mtime < cutoff:
                shutil.rmtree(d)
                add_audit("Automatisch gelöscht", f"{d.name} (älter als {days} Tage)", user="System")
                print(f"[AUTO] Ordner gelöscht: {d.name}")
        except Exception as e:
            print(f"[AUTO] Fehler beim Löschen {d.name}: {e}")

def _storage_cleanup():
    limit_gb = load_settings().get("max_storage_gb", 0)
    if limit_gb <= 0 or not LOG_BASE_DIR.exists():
        return
    limit_bytes = limit_gb * 1024 * 1024 * 1024
    with _lock:
        active_folders = {s.get("folder") for s in active_streams.values()}
    while True:
        total = _total_log_size()
        if total <= limit_bytes:
            break
        candidates = sorted(
            [d for d in LOG_BASE_DIR.iterdir() if d.is_dir() and d.name not in active_folders],
            key=lambda d: d.stat().st_mtime
        )
        if not candidates:
            break
        oldest = candidates[0]
        try:
            shutil.rmtree(oldest)
            add_audit("Speicherlimit: gelöscht",
                      f"{oldest.name} ({fmt_bytes(total)} > {limit_gb} GB)",
                      user="System")
            print(f"[STORAGE] Ordner gelöscht: {oldest.name} (Limit: {limit_gb} GB)")
        except Exception as e:
            print(f"[STORAGE] Fehler beim Löschen {oldest.name}: {e}")
            break

def stream_monitor():
    global _last_cleanup, _last_storage_check
    while True:
        time.sleep(5)
        cfg     = load_settings()
        timeout = cfg["stream_timeout"]
        now     = time.time()
        with _lock:
            done = [ip for ip, s in active_streams.items()
                    if now - s["last_seen"] > timeout]
            for ip in done:
                s = active_streams.pop(ip)
                s["end_time"] = datetime.now().isoformat()
                completed_streams.insert(0, s)
                display_ip = s["ip"]  # interne IP für Anzeige
                add_audit("Stream beendet",
                          f"IP: {display_ip}  Volumen: {fmt_bytes(s['bytes_written'])}",
                          user="System")
                print(f"[UDP] Stream von {display_ip} beendet")
        if now - _last_cleanup >= 300:
            _last_cleanup = now
            _auto_cleanup()
        if now - _last_storage_check >= 60:
            _last_storage_check = now
            _storage_cleanup()

# ══════════════════════════════════════════════════════════════════════════
# Design – Loxone Corporate Style
# ══════════════════════════════════════════════════════════════════════════
CSS = """
:root {
  --green:       #69A533;
  --green-dark:  #558827;
  --green-light: #e8f4de;
  --nav-bg:      #1e1e1e;
  --nav-text:    #ffffff;
  --page-bg:     #f2f2f2;
  --card-bg:     #ffffff;
  --border:      #e0e0e0;
  --text:        #1a1a1a;
  --muted:       #6b6b6b;
  --danger:      #d0021b;
  --danger-bg:   #fff0f0;
  --danger-border:#f5c6cb;
  --success-bg:  #e8f4de;
  --success-border:#b7dfa0;
  --radius:      4px;
  --shadow:      0 1px 4px rgba(0,0,0,.10);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: "Segoe UI", Roboto, Arial, sans-serif; background: var(--page-bg);
       color: var(--text); min-height: 100vh; font-size: 14px; }
nav {
  background: var(--nav-bg); color: var(--nav-text);
  padding: 0 32px; display: flex; align-items: stretch;
  height: 56px; position: sticky; top: 0; z-index: 100;
  box-shadow: 0 2px 8px rgba(0,0,0,.35);
}
.nav-brand {
  display: flex; align-items: center; gap: 10px;
  font-size: 15px; font-weight: 700; letter-spacing: .02em;
  color: #fff; text-decoration: none; padding-right: 32px;
  border-right: 1px solid #333;
}
.nav-brand svg { flex-shrink: 0; }
.nav-links { display: flex; align-items: stretch; margin-left: 8px; }
.nav-links a {
  display: flex; align-items: center; padding: 0 18px;
  color: #ccc; text-decoration: none; font-size: 13px;
  font-weight: 500; transition: color .15s, background .15s;
  border-bottom: 3px solid transparent;
}
.nav-links a:hover { color: #fff; background: #2a2a2a; }
.nav-links a.active { color: var(--green); border-bottom-color: var(--green); }
.nav-right { margin-left: auto; display: flex; align-items: center;
             gap: 4px; font-size: 12px; color: #aaa; }
.nav-right a { color: #aaa; text-decoration: none; padding: 6px 10px;
               border-radius: var(--radius); }
.nav-right a:hover { background: #2a2a2a; color: #fff; }
.lang-switcher { display: flex; align-items: center; gap: 2px;
                 border: 1px solid #444; border-radius: var(--radius);
                 overflow: hidden; margin-right: 4px; }
.lang-switcher a {
  padding: 4px 8px; font-size: 11px; font-weight: 700;
  color: #888; text-decoration: none; letter-spacing: .04em;
  transition: background .15s, color .15s;
}
.lang-switcher a:hover { background: #2a2a2a; color: #fff; }
.lang-switcher a.lang-active { background: var(--green); color: #fff; }
.login-lang { position: absolute; top: 18px; right: 24px;
              display: flex; gap: 2px; border: 1px solid #444;
              border-radius: var(--radius); overflow: hidden; }
.login-lang a { padding: 4px 10px; font-size: 11px; font-weight: 700;
                color: #666; text-decoration: none; background: #fff; }
.login-lang a:hover { background: #f0f0f0; }
.login-lang a.lang-active { background: var(--green); color: #fff; }
.container { max-width: 1600px; margin: 0 auto; padding: 28px 24px; }
.page-header { margin-bottom: 24px; }
.page-header h1 { font-size: 20px; font-weight: 700; color: var(--text); }
.page-header p  { font-size: 13px; color: var(--muted); margin-top: 3px; }
.card {
  background: var(--card-bg); border: 1px solid var(--border);
  border-radius: var(--radius); box-shadow: var(--shadow);
  margin-bottom: 20px; overflow: hidden;
}
.card-header {
  padding: 14px 20px; border-bottom: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between;
  background: #fafafa;
}
.card-header h2 { font-size: 13px; font-weight: 700; color: var(--text);
                  text-transform: uppercase; letter-spacing: .06em; }
.card-body { padding: 20px; }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
              gap: 16px; margin-bottom: 20px; }
.stat-card {
  background: var(--card-bg); border: 1px solid var(--border);
  border-radius: var(--radius); box-shadow: var(--shadow);
  padding: 18px 20px; display: flex; flex-direction: column; gap: 4px;
}
.stat-card .val { font-size: 28px; font-weight: 800; color: var(--green); line-height: 1; }
.stat-card .lbl { font-size: 11px; color: var(--muted); text-transform: uppercase;
                  letter-spacing: .05em; font-weight: 600; }
.stat-card.accent { border-left: 4px solid var(--green); }
.tbl-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
thead tr { background: #fafafa; }
th { text-align: left; padding: 10px 16px; font-size: 11px; font-weight: 700;
     color: var(--muted); text-transform: uppercase; letter-spacing: .06em;
     border-bottom: 2px solid var(--border); white-space: nowrap; }
td { padding: 10px 16px; font-size: 13px; border-bottom: 1px solid #f0f0f0;
     vertical-align: middle; white-space: nowrap; }
tr:last-child td { border-bottom: none; }
tbody tr:hover td { background: #f9f9f9; }
.badge {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 3px 10px; border-radius: 12px; font-size: 11px; font-weight: 700;
  text-transform: uppercase; letter-spacing: .04em;
}
.badge-green  { background: var(--green-light); color: var(--green-dark); border: 1px solid #b7dfa0; }
.badge-gray   { background: #f0f0f0; color: #666; border: 1px solid #ddd; }
.badge-orange { background: #fff3e0; color: #e65100; border: 1px solid #ffcc80; }
.pulse { width: 7px; height: 7px; border-radius: 50%; display: inline-block; flex-shrink: 0; }
.pulse-green { background: var(--green); animation: pulse 1.8s ease-in-out infinite; }
.pulse-gray  { background: #aaa; }
@keyframes pulse {
  0%, 100% { opacity: 1; box-shadow: 0 0 0 0 rgba(105,165,51,.4); }
  50%       { opacity: .8; box-shadow: 0 0 0 5px rgba(105,165,51,0); }
}
.btn {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 7px 16px; border-radius: var(--radius); border: none;
  cursor: pointer; font-size: 13px; font-weight: 600;
  text-decoration: none; transition: background .15s, opacity .15s;
  white-space: nowrap;
}
.btn-sm { padding: 4px 12px; font-size: 12px; }
.btn-primary  { background: var(--green); color: #fff; }
.btn-primary:hover  { background: var(--green-dark); }
.btn-secondary { background: #fff; color: var(--text); border: 1px solid var(--border); }
.btn-secondary:hover { background: #f5f5f5; }
.btn-success  { background: #1565c0; color: #fff; }
.btn-success:hover  { background: #0d47a1; }
.btn-danger   { background: var(--danger); color: #fff; }
.btn-danger:hover   { background: #a50016; }
.btn-outline  { background: transparent; color: var(--green); border: 1px solid var(--green); }
.btn-outline:hover  { background: var(--green-light); }
form.inline { display: inline; }
.actions { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
.alert { padding: 12px 16px; border-radius: var(--radius); margin-bottom: 18px;
         font-size: 13px; border: 1px solid; display: flex; gap: 8px; align-items: flex-start; }
.alert-error   { background: var(--danger-bg);  color: #a00;  border-color: var(--danger-border); }
.alert-success { background: var(--success-bg); color: #2a6000; border-color: var(--success-border); }
.form-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 14px; align-items: end; }
.form-group { display: flex; flex-direction: column; gap: 5px; }
label { font-size: 12px; font-weight: 600; color: var(--muted); text-transform: uppercase;
        letter-spacing: .04em; }
input, select {
  padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius);
  font-size: 13px; color: var(--text); background: #fff; transition: border-color .15s;
}
input:focus, select:focus { outline: none; border-color: var(--green);
                             box-shadow: 0 0 0 3px rgba(105,165,51,.15); }
.bc { font-size: 12px; color: var(--muted); margin-bottom: 16px;
      display: flex; align-items: center; gap: 6px; }
.bc a { color: var(--green); text-decoration: none; font-weight: 600; }
.bc a:hover { text-decoration: underline; }
.bc-sep { color: #ccc; }
.empty { text-align: center; padding: 56px 24px; color: #aaa; }
.empty svg { display: block; margin: 0 auto 12px; opacity: .3; }
.empty p { font-size: 14px; }
.login-wrap { min-height: 100vh; display: flex; align-items: center;
              justify-content: center; background: var(--nav-bg); position: relative; }
.login-box {
  background: #fff; border-radius: 6px; box-shadow: 0 8px 32px rgba(0,0,0,.4);
  padding: 44px 40px; width: 100%; max-width: 400px;
}
.login-logo { display: flex; align-items: center; gap: 12px; margin-bottom: 32px; }
.login-logo .logo-mark {
  width: 42px; height: 42px; background: var(--green); border-radius: 6px;
  display: flex; align-items: center; justify-content: center;
}
.login-logo .name { font-size: 16px; font-weight: 700; color: var(--text); }
.login-logo .sub  { font-size: 11px; color: var(--muted); }
.login-box h2 { font-size: 18px; font-weight: 700; margin-bottom: 6px; }
.login-box p  { font-size: 13px; color: var(--muted); margin-bottom: 24px; }
.refresh-note { font-size: 11px; color: #aaa; text-align: right; margin-bottom: 10px; }
.mono { font-family: "Consolas", "Courier New", monospace; }
.role-admin { color: var(--green-dark); font-weight: 700; }
.role-user  { color: var(--muted); }
.row-link { color: var(--green-dark); font-weight: 700; text-decoration: none; }
.row-link:hover { text-decoration: underline; }
tr.month td { background: #fafafa; color: var(--muted); font-size: 11px; font-weight: 700;
              text-transform: uppercase; letter-spacing: .06em; padding: 8px 16px; }
tr.month[data-month], tr.day { cursor: pointer; }
.day-btn { background: none; border: none; padding: 0; font: inherit; font-weight: 700;
           color: var(--green-dark); cursor: pointer; }
tr.detail > td, tbody tr.detail:hover > td { background: #f4f6f2; padding: 14px 20px; }
tr.detail .card { margin-bottom: 12px; }
tr.detail .tbl-wrap { max-height: 420px; overflow-y: auto; }
tr.month .arrow, tr.day .arrow { display: inline-block; width: 14px; color: var(--green); }
.picker { display: flex; flex-wrap: wrap; gap: 32px; padding: 20px; }
.cal { width: 280px; }
.cal-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; }
.cal-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 4px; margin-bottom: 10px; text-align: center; }
.cal-grid span { font-size: 11px; font-weight: 700; color: var(--muted); padding: 4px 0; }
.cal-grid button { padding: 7px 0; border: 1px solid #b7dfa0; border-radius: var(--radius); cursor: pointer;
                   background: var(--green-light); color: var(--green-dark); font-weight: 700; font-size: 13px; }
.cal-grid button:hover { border-color: var(--green); }
.cal-grid button:disabled { background: none; border-color: transparent; color: #bbb; font-weight: 400; cursor: default; }
.cal-grid button.sel, #cal-month.sel { background: var(--green); color: #fff; }
.cal-head button:disabled { opacity: .3; cursor: default; }
.pick-side { display: flex; flex-direction: column; gap: 12px; min-width: 300px; }
.pick-label { font-size: 16px; font-weight: 700; }
.pick-ms, .pick-fmt { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 400;
                      color: var(--text); text-transform: none; letter-spacing: 0; }
.pick-ms { cursor: pointer; }
.pick-size { color: var(--muted); font-size: 12px; }
.off { opacity: .4; cursor: default; }
.assign-sel { font-size: 12px; padding: 3px 6px; cursor: pointer; }
.terminal { background: #0d1117; border-radius: var(--radius); padding: 16px;
            font-family: "Consolas","Courier New",monospace; font-size: 12.5px;
            line-height: 1.55; color: #c9d1d9; overflow-y: auto;
            height: calc(100vh - 220px); min-height: 300px; }
.terminal .ts { color: #58a6ff; margin-right: 8px; flex-shrink: 0; }
.terminal .ln { display: flex; }
.terminal .ln:hover { background: rgba(255,255,255,.04); }
.live-badge { display: inline-flex; align-items: center; gap: 6px;
              padding: 4px 12px; border-radius: 9999px; font-size: 12px;
              font-weight: 700; background: #052e16; color: #4ade80;
              border: 1px solid #166534; }
.live-badge .pulse { animation: pulse 1.2s ease-in-out infinite; }
td.size { color: var(--muted); font-variant-numeric: tabular-nums; }
.site-footer { text-align: center; padding: 28px 0 18px;
               font-size: 11px; color: #aaa; letter-spacing: .03em; }
"""

LOXONE_LOGO = """<svg width="90" height="20" viewBox="0 0 100 23" fill="none" xmlns="http://www.w3.org/2000/svg"><path fill-rule="evenodd" clip-rule="evenodd" d="M91.4149 18.1044V12.2562H96.9392V8.69613H91.4149V5.93341L90.1667 4.01636H92.8082H100V0.456299H87.6289V0.471142V4.01636V18.1044V19.7067L88.9035 21.6644H100V18.1044H91.4149ZM83.4455 21.6508H83.8794V0.471191H80.4177V15.7242L72.6247 0.471191H71.489H68.8387H68.0273V21.6508H71.489V5.65867L79.6594 21.6508H80.4177H83.4455ZM63.5224 18.7948C64.4444 17.1971 64.544 15.5118 64.544 14.8618V7.21299C64.5051 3.63618 62.7241 1.86947 61.2373 1.01732C59.6341 0.0989541 57.9447 0 57.2933 0H56.0908C52.5047 0.0384399 50.7329 1.81467 49.8784 3.29784C48.958 4.89632 48.8584 6.58083 48.8584 7.23126L48.8587 14.8804C48.8973 18.4572 50.6783 20.2236 52.1651 21.0761C53.7683 21.9941 55.4573 22.093 56.1091 22.093H57.2967H57.3062C60.8942 22.0534 62.6672 20.2776 63.5224 18.7948ZM61.1099 14.8617C61.1099 16.2661 60.6111 18.6265 57.2773 18.6676H56.1095C54.6998 18.6676 52.3292 18.171 52.293 14.8617V7.23122C52.293 5.82531 52.7917 3.46069 56.1095 3.42529H57.2937C58.703 3.42529 61.0744 3.92197 61.1099 7.23122V14.8617ZM44.0577 21.6861H48.2971L42.3396 12.5366L40.2197 15.7922L44.0577 21.6861ZM42.3396 9.62064L48.2971 0.471191H44.0577L40.2197 6.36505L42.3396 9.62064ZM41.3893 11.0787L34.482 0.471191H30.2422L37.1495 11.0787L30.2422 21.6862H34.482L41.3893 11.0787ZM28.6586 18.7948C29.5806 17.1971 29.6798 15.5118 29.6798 14.8618V7.21299C29.6416 3.63618 27.8602 1.86947 26.3731 1.01732C24.7703 0.0989541 23.0809 0 22.429 0H21.227C17.6405 0.0384399 15.869 1.81467 15.0146 3.29784C14.0937 4.89632 13.9941 6.58083 13.9941 7.23126V14.8804C14.0331 18.4572 15.8141 20.2236 17.3016 21.0761C18.904 21.9941 20.5931 22.093 21.2453 22.093H22.4329H22.442C26.0308 22.0534 27.8034 20.2776 28.6586 18.7948ZM26.2443 14.8617C26.2443 16.2661 25.7462 18.6265 22.4121 18.6676H21.2443C19.8346 18.6676 17.464 18.171 17.4277 14.8617V7.23122C17.4277 5.82531 17.9261 3.46069 21.2443 3.42529H22.4281C23.8382 3.42529 26.2092 3.92197 26.2443 7.23122V14.8617ZM1.25362 21.6644H12.3717V18.1044H3.78565V0.471133H0V18.1044V19.7398L1.25362 21.6644Z" fill="currentColor"/></svg>"""

LOXONE_ICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="36" height="36">
<rect width="48" height="48" rx="10" fill="#69A533"/>
<text x="5" y="38" font-family="Arial Black, Arial" font-weight="900" font-size="34" fill="white">L</text>
<text x="26" y="20" font-family="Arial, sans-serif" font-weight="700" font-size="12" fill="rgba(255,255,255,0.85)">DS</text>
</svg>"""

FAVICON = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'%3E%3Crect width='48' height='48' rx='10' fill='%2369A533'/%3E%3Ctext x='5' y='38' font-family='Arial Black,Arial' font-weight='900' font-size='34' fill='white'%3EL%3C/text%3E%3Ctext x='26' y='20' font-family='Arial,sans-serif' font-weight='700' font-size='12' fill='rgba(255,255,255,.85)'%3EDS%3C/text%3E%3C/svg%3E"

_FOLDER_RE = re.compile(r'^(.+)_(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})$')

def _parse_folder(name: str):
    m = _FOLDER_RE.match(name)
    if m:
        ip_part = m.group(1).replace("_", ".")
        dt_part = m.group(2).replace("_", " ").replace("-", ":", 2)
        return ip_part, dt_part
    return name.replace("_", ":"), "—"

def _lang_switcher(current: str, login_page: bool = False) -> str:
    de_cls = "lang-active" if current == "de" else ""
    en_cls = "lang-active" if current == "en" else ""
    cls    = "login-lang" if login_page else "lang-switcher"
    return (f'<div class="{cls}">'
            f'<a href="{url_for("set_lang", lang="de")}" class="{de_cls}">DE</a>'
            f'<a href="{url_for("set_lang", lang="en")}" class="{en_cls}">EN</a>'
            f'</div>')

def _nav(active_page=""):
    u        = session.get("user", "")
    lang     = session.get("lang", "de")
    is_admin = load_users().get(u, {}).get("role") == "admin"
    links    = [("dashboard", "/", t("nav_dashboard"))]
    if is_admin:
        links += [
            ("users",        "/users",        t("nav_users")),
            ("einstellungen","/einstellungen", t("nav_settings")),
            ("verlauf",      "/verlauf",       t("nav_history")),
        ]
    items = ""
    for key, href, label in links:
        cls = "active" if active_page == key else ""
        items += f'<a href="{href}" class="{cls}">{label}</a>'
    return f"""
<nav>
  <a class="nav-brand" href="/">
    {LOXONE_LOGO}
    <span style="color:#aaa;font-size:11px;font-weight:400;margin-left:8px;border-left:1px solid #444;padding-left:10px;letter-spacing:.04em">Debug Server</span>
  </a>
  <div class="nav-links">{items}</div>
  <div class="nav-right">
    {_lang_switcher(lang)}
    <span>{u}</span>
    <a href="{url_for('logout')}">{t('nav_logout')}</a>
  </div>
</nav>"""

def page(body: str, title: str = "Loxone Debug Server", active: str = "") -> str:
    lang  = session.get("lang", "de") if session else "de"
    msgs  = get_flashed_messages(with_categories=True)
    alerts = "".join(f'<div class="alert alert-{cat}">{msg}</div>' for cat, msg in msgs)
    nav_html = _nav(active) if session.get("user") else ""
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — Loxone Debug Server</title>
<link rel="icon" type="image/svg+xml" href="{FAVICON}">
<style>{CSS}</style>
</head>
<body>
{nav_html}
<div class="container">
{alerts}
{body}
</div>
<div class="site-footer">{t('footer')}</div>
</body>
</html>"""

# ══════════════════════════════════════════════════════════════════════════
# Sprache wechseln
# ══════════════════════════════════════════════════════════════════════════
@app.route("/lang/<lang>")
def set_lang(lang: str):
    if lang in ("de", "en"):
        session["lang"] = lang
    return redirect(request.referrer or url_for("dashboard"))

# ══════════════════════════════════════════════════════════════════════════
# Login / Logout
# ══════════════════════════════════════════════════════════════════════════
@app.route("/login", methods=["GET", "POST"])
def login():
    if "user" in session:
        return redirect(url_for("dashboard"))
    lang = session.get("lang", "de")
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        users    = load_users()
        if username in users and check_pw(users[username]["password"], password):
            session["user"] = username
            add_audit(t("audit_login_ok"), f"von {request.remote_addr}")
            return redirect(url_for("dashboard"))
        add_audit(t("audit_login_fail"), f"{t('login_user')}: {username} von {request.remote_addr}")
        flash(t("login_error"), "error")

    alerts = "".join(f'<div class="alert alert-{c}">{m}</div>'
                     for c, m in get_flashed_messages(with_categories=True))
    body = f"""
<div class="login-wrap">
  {_lang_switcher(lang, login_page=True)}
  <div class="login-box">
    <div class="login-logo">
      <div class="logo-mark">{LOXONE_ICON}</div>
      <div>
        <div class="name">Loxone Debug Server</div>
        <div class="sub">Miniserver Log Management</div>
      </div>
    </div>
    <h2>{t('login_title')}</h2>
    <p>{t('login_subtitle')}</p>
    {alerts}
    <form method="post">
      <div class="form-group" style="margin-bottom:14px">
        <label>{t('login_user')}</label>
        <input name="username" autofocus autocomplete="username">
      </div>
      <div class="form-group" style="margin-bottom:22px">
        <label>{t('login_pw')}</label>
        <input type="password" name="password" autocomplete="current-password">
      </div>
      <button class="btn btn-primary" style="width:100%;justify-content:center;padding:10px">
        {t('login_btn')}
      </button>
    </form>
  </div>
</div>"""
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t('login_title')} — Loxone Debug Server</title>
<link rel="icon" type="image/svg+xml" href="{FAVICON}">
<style>{CSS}</style>
</head>
<body>{body}</body>
</html>"""


@app.route("/logout")
def logout():
    lang = session.get("lang", "de")
    session.clear()
    session["lang"] = lang
    return redirect(url_for("login"))

# ══════════════════════════════════════════════════════════════════════════
# Dashboard
# ══════════════════════════════════════════════════════════════════════════
def _auto_refresh(markup: str) -> str:
    return markup.replace("</head>", '<meta http-equiv="refresh" content="10"></head>', 1)

def _card(title: str, content: str, badge: str = "") -> str:
    return f'<div class="card"><div class="card-header"><h2>{title}</h2>{badge}</div>{content}</div>'

def _table(heads: list, rows: str) -> str:
    ths = "".join(f"<th>{h}</th>" for h in heads)
    return f'<div class="tbl-wrap"><table><thead><tr>{ths}</tr></thead><tbody>{rows}</tbody></table></div>'

def _status_badge(is_active: bool) -> str:
    color, key = ("green", "badge_active") if is_active else ("gray", "badge_ended")
    return f'<span class="badge badge-{color}"><span class="pulse pulse-{color}"></span>{t(key)}</span>'

def _role_badge(role: str, empty: str = "—") -> str:
    if role not in ("gateway", "client"):
        return empty
    return f'<span class="badge badge-{"green" if role == "gateway" else "gray"}">{role.capitalize()}</span>'

def _node_title(n: dict) -> str:
    return f'{n["serial"]} · {n["ip"]}' if n["serial"] else n["ip"]

def _fmt_period(t0: float, t1: float, running: bool) -> str:
    a, b  = datetime.fromtimestamp(t0), datetime.fromtimestamp(t1)
    start = a.strftime("%Y-%m-%d %H:%M")
    if running:
        return f'{start} – {t("period_now")}'
    return f'{start} – {b.strftime("%H:%M" if a.date() == b.date() else "%Y-%m-%d %H:%M")}'

def _month_label(ym: str) -> str:
    year, month = ym.split("-")
    return f'{t("months").split(",")[int(month) - 1]} {year}'

def _day_label(day: str) -> str:
    d = datetime.strptime(day, "%Y-%m-%d")
    return f'{t("weekdays").split(",")[d.weekday()]} {d.strftime(t("date_fmt"))}'

def _day_span(files: list, day: str) -> str:
    """Aufgezeichnete Uhrzeit innerhalb des Tages (erste bis letzte Datei)."""
    start = datetime.strptime(day, "%Y-%m-%d")
    end   = start + timedelta(days=1)
    t0 = max(min(f["t0"] for f in files), start.timestamp())
    t1 = max(f["t1"] for f in files)
    last = "24:00" if t1 >= end.timestamp() else datetime.fromtimestamp(t1).strftime("%H:%M")
    return f'{datetime.fromtimestamp(t0).strftime("%H:%M")} – {last}'

def _ms_breadcrumb(group: dict, node: dict) -> str:
    sep   = '<span class="bc-sep">›</span>'
    parts = [f'<a href="{url_for("dashboard")}">{t("dash_title")}</a>']
    if len(group["members"]) > 1:
        head = group["head"]
        parts.append(f'<a href="{url_for("anlage", mid=head["mid"])}">{t("installation")} '
                     f'<span class="mono">{head["serial"] or head["ip"]}</span></a>')
    parts.append(f'<span>{node["role"].capitalize() or "Miniserver"} <span class="mono">{node["ip"]}</span></span>')
    return f'<div class="bc">{sep.join(parts)}</div>'

def _live_part(content: str, running: bool) -> str:
    """Bereich, der bei laufenden Streams alle 10 s erneuert wird, ohne die Kalenderauswahl zu verlieren."""
    return f'<div id="live">{content}</div>' + (_LIVE_JS if running else "")

_LIVE_JS = """
<script>
setInterval(function() {
  fetch(location.href).then(function(r){ return r.text(); }).then(function(txt) {
    var fresh = new DOMParser().parseFromString(txt, 'text/html').getElementById('live');
    if (!fresh) { location.reload(); return; }
    document.getElementById('live').innerHTML = fresh.innerHTML;
    if (window.showMonths) showMonths();
  }).catch(function(){});
}, 10000);
</script>"""

_MONTH_JS = """
<script>
var openMonths = {}, openDays = {};      // openDays: Tag -> aufgeklappte Detailzeile
function showMonths() {
  document.querySelectorAll('tr.month[data-month]').forEach(function(h, i) {
    var m = h.dataset.month;
    if (!(m in openMonths)) openMonths[m] = i === 0;
    h.querySelector('.arrow').textContent = openMonths[m] ? '▾' : '▸';
    document.querySelectorAll('tr.day[data-in="' + m + '"]').forEach(function(r) {
      var detail = openDays[r.dataset.day];
      r.hidden = !openMonths[m];
      r.querySelector('.arrow').textContent = detail ? '▾' : '▸';
      r.querySelector('.day-btn').setAttribute('aria-expanded', !!detail);
      if (detail) { detail.hidden = r.hidden; if (r.nextSibling !== detail) r.after(detail); }
    });
  });
}
document.addEventListener('click', function(e) {
  if (e.target.closest('a, form, tr.detail')) return;
  var h = e.target.closest('tr.month[data-month]'), r = e.target.closest('tr.day');
  if (h) {
    openMonths[h.dataset.month] = !openMonths[h.dataset.month];
  } else if (r) {
    var day = r.dataset.day, tr = openDays[day];
    if (tr) { tr.remove(); delete openDays[day]; }
    else {
      tr = openDays[day] = document.createElement('tr');
      tr.className = 'detail';
      tr.innerHTML = '<td colspan="5">…</td>';
      fetch(r.dataset.url).then(function(x){ if (!x.ok) throw x.status; return x.text(); })
        .then(function(txt){ tr.firstChild.innerHTML = txt; })
        .catch(function(err){ tr.firstChild.textContent = 'Error ' + err; });
    }
  } else return;
  showMonths();
});
showMonths();
</script>"""

def _picker(group: dict, files: dict, selected: list) -> str:
    """Kalender: Tag oder Monat und Miniserver wählen, dann ZIP laden. Nur Tage mit Daten sind wählbar."""
    periods: dict = {}
    for mid, flist in files.items():
        for f in flist:
            for p in {*f["days"], *(d[:7] for d in f["days"])}:
                sums = periods.setdefault(p, {}).setdefault(mid, {"log": [0, 0], "lxmon": [0, 0]})[f["fmt"]]
                sums[0] += 1
                sums[1] += f["size"]
    if not periods:
        return ""
    data = {"periods": periods, "url": url_for("download_period", mid=group["head"]["mid"], period="PERIOD"),
            "months": t("months").split(","), "weekdays": t("weekdays").split(","), "files": t("tbl_files"),
            "whole": t("pick_month")}
    boxes = "".join(
        f'<label class="pick-ms"><input type="checkbox" value="{n["mid"]}" {"checked" if n["mid"] in selected else ""}>'
        f'{_role_badge(n["role"], "Miniserver")} <span class="mono">{n["ip"]}</span><span class="pick-size"></span></label>'
        for n in group["members"])
    content = f"""
    <div class="picker" id="picker">
      <div class="cal">
        <div class="cal-head"><button type="button" class="btn btn-sm btn-secondary" id="cal-prev">‹</button>
          <strong id="cal-title"></strong>
          <button type="button" class="btn btn-sm btn-secondary" id="cal-next">›</button></div>
        <div class="cal-grid" id="cal-grid"></div>
        <button type="button" class="btn btn-sm btn-outline" id="cal-month"></button>
      </div>
      <div class="pick-side">
        <div class="pick-label" id="pick-label"></div>
        {boxes}
        <label class="pick-fmt">{t("pick_format")}
          <select id="pick-fmt"><option value="all">.log + .LxMon</option><option value="log">.log</option>
            <option value="lxmon">.LxMon</option></select></label>
        <div><a class="btn btn-primary" id="pick-go">{t("btn_zip_dl")}</a> <span class="pick-size" id="pick-sum"></span></div>
      </div>
    </div>
    <script>
    (function() {{
      var D = {json.dumps(data).replace("<", chr(92) + "u003c")};
      {_PICKER_JS}
    }})();
    </script>"""
    return _card(t("pick_title"), content)

_PICKER_JS = """
var $ = function(id) { return document.getElementById(id); };
var months = Object.keys(D.periods).filter(function(p){ return p.length === 7; }).sort();
var sel = Object.keys(D.periods).filter(function(p){ return p.length === 10; }).sort().pop();
var view = months.indexOf(sel.slice(0, 7));
function size(n) {
  var u = ['B','KB','MB','GB','TB'], i = 0;
  while (n >= 1024 && i < 4) { n /= 1024; i++; }
  return n.toFixed(1) + ' ' + u[i];
}
function name(m) { return D.months[+m.slice(5) - 1] + ' ' + m.slice(0, 4); }
function draw() {
  var m = months[view], y = +m.slice(0, 4), mo = +m.slice(5), grid = $('cal-grid');
  $('cal-title').textContent = name(m);
  $('cal-prev').disabled = view === 0;
  $('cal-next').disabled = view === months.length - 1;
  $('cal-month').textContent = D.whole + ': ' + name(m);
  $('cal-month').classList.toggle('sel', sel === m);
  grid.textContent = '';
  D.weekdays.forEach(function(w){ var e = document.createElement('span'); e.textContent = w; grid.appendChild(e); });
  for (var i = (new Date(y, mo - 1, 1).getDay() + 6) % 7; i > 0; i--) grid.appendChild(document.createElement('i'));
  for (var d = 1, n = new Date(y, mo, 0).getDate(); d <= n; d++) {
    var b = document.createElement('button'), key = m + '-' + (d < 10 ? '0' : '') + d;
    b.type = 'button'; b.textContent = d; b.dataset.day = key; b.disabled = !D.periods[key];
    b.className = key === sel || sel === m && D.periods[key] ? 'sel' : '';
    grid.appendChild(b);
  }
  var fmt = $('pick-fmt').value, count = 0, bytes = 0, q = [];
  document.querySelectorAll('.pick-ms').forEach(function(l) {
    var box = l.querySelector('input'), p = D.periods[sel][box.value], c = 0, s = 0;
    if (p) ['log', 'lxmon'].forEach(function(f){ if (fmt === 'all' || fmt === f) { c += p[f][0]; s += p[f][1]; } });
    box.disabled = !c;
    l.classList.toggle('off', !c);
    l.querySelector('.pick-size').textContent = c ? size(s) : '–';
    if (c && box.checked) { count += c; bytes += s; q.push('mid=' + encodeURIComponent(box.value)); }
  });
  $('pick-label').textContent = sel.length === 7 ? name(sel)
    : D.weekdays[(new Date(+sel.slice(0, 4), +sel.slice(5, 7) - 1, +sel.slice(8)).getDay() + 6) % 7] + ' ' + (+sel.slice(8)) + '. ' + name(sel.slice(0, 7));
  $('pick-sum').textContent = count ? count + ' ' + D.files + ' · ' + size(bytes) : '';
  var go = $('pick-go');
  go.classList.toggle('off', !count);
  if (count) go.href = D.url.replace('PERIOD', sel) + '?' + q.join('&') + '&fmt=' + fmt; else go.removeAttribute('href');
}
$('cal-prev').onclick = function() { view--; draw(); };
$('cal-next').onclick = function() { view++; draw(); };
$('cal-month').onclick = function() { sel = months[view]; draw(); };
$('cal-grid').onclick = function(e) { if (e.target.dataset.day) { sel = e.target.dataset.day; draw(); } };
$('picker').addEventListener('change', draw);
draw();
"""

def _group_table(groups: list, running: bool) -> str:
    """Eine Zeile pro Anlage; running = Zahlen der laufenden, sonst der beendeten Sessions."""
    entries = []
    for g in groups:
        sess = [(n, s) for n in g["members"] for s in n["sessions"] if s["active"] == running]
        entries.append((max(s["t1"] for _, s in sess), g, sess))
    entries.sort(key=lambda e: e[0], reverse=True)
    rows = ""
    for last, g, sess in entries:
        head = g["head"]
        mids = {n["mid"] for n, _ in sess}
        link = (url_for("anlage", mid=head["mid"]) if len(g["members"]) > 1
                else url_for("miniserver", mid=head["mid"]))
        when = (t("before_n_s", n=max(0, int(time.time() - last))) if running
                else datetime.fromtimestamp(last).strftime("%Y-%m-%d %H:%M"))
        devices = " ".join(_role_badge(n["role"], '<span class="badge badge-gray">Miniserver</span>')
                           for n in g["members"] if n["mid"] in mids)
        rows += f"""
        <tr>
          <td>{_status_badge(running)}</td>
          <td><a class="row-link mono" href="{link}">{head["serial"] or "—"}</a></td>
          <td class="mono">{head["ip"]}</td>
          <td>{devices}</td>
          <td>{when}</td>
          <td>{len(sess)}</td>
          <td class="size">{fmt_bytes(sum(s["bytes_written"] for _, s in sess))}</td>
          <td><a class="btn btn-sm btn-outline" href="{link}">{t("btn_open")}</a></td>
        </tr>"""
    return _table([t("tbl_status"), t("tbl_serials"), t("tbl_ip"), t("tbl_devices"),
                   t("tbl_last_pkt"), t("tbl_sessions"), t("tbl_volume"), t("tbl_actions")], rows)

_ASSIGN_JS = """
<script>
document.addEventListener('change', function(e) {
  if (!e.target.classList.contains('assign-sel')) return;
  var sel = e.target;
  var fd  = new FormData();
  fd.append('folder', sel.dataset.folder);
  fd.append('user',   sel.value);
  sel.style.opacity = '0.5';
  fetch('/api/assign', {method:'POST', body:fd})
    .then(function(r){ return r.json(); })
    .then(function(){ sel.style.opacity = '1'; })
    .catch(function(){ sel.style.opacity = '1'; });
});
</script>"""

@app.route("/")
@login_req
def dashboard():
    active, completed = stream_stats()
    cfg = load_settings()
    groups, lookup = build_index()
    disk_bytes = _total_log_size()
    max_gb     = cfg.get("max_storage_gb", 0)
    if max_gb > 0:
        limit_str = fmt_bytes(int(max_gb * 1024 ** 3))
        vol_sub   = f'{t("dash_stat_of")} {limit_str}'
    else:
        vol_sub   = f'{t("dash_stat_of")} {t("dash_stat_unlimited")}'

    stats = f"""
<div class="stats-grid">
  <div class="stat-card accent">
    <div class="val">{len(active)}</div>
    <div class="lbl">{t('dash_stat_active')}</div>
  </div>
  <div class="stat-card">
    <div class="val">{len(completed)}</div>
    <div class="lbl">{t('dash_stat_completed')}</div>
  </div>
  <div class="stat-card">
    <div class="val">{len(lookup)}</div>
    <div class="lbl">{t('dash_stat_servers')}</div>
  </div>
  <div class="stat-card">
    <div class="val" style="font-size:20px">{fmt_bytes(disk_bytes)}</div>
    <div style="font-size:11px;color:var(--muted);margin-top:2px">{vol_sub}</div>
    <div class="lbl" style="margin-top:4px">{t('dash_stat_volume')}</div>
  </div>
</div>"""

    running = [g for g in groups if any(n["active"] for n in g["members"])]
    ended   = [g for g in groups if any(len(n["sessions"]) > len(n["active"]) for n in g["members"])]
    if running:
        active_card = _card(t("dash_active_streams"), _group_table(running, True),
                            f'<span class="badge badge-green"><span class="pulse pulse-green"></span>'
                            f'{t("badge_active_count", n=len(active))}</span>')
    else:
        active_card = _card(t("dash_active_streams"), f"""
          <div class="empty">
            <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
              <circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>
            </svg>
            <p>{t('dash_no_active', port=cfg['udp_port'])}</p>
          </div>""")
    if ended:
        completed_card = _card(t("dash_completed"), _group_table(ended, False),
                               f'<span class="badge badge-gray">{t("badge_total", n=len(completed))}</span>')
    else:
        completed_card = _card(t("dash_completed"), f'<div class="empty"><p>{t("dash_no_completed")}</p></div>')

    header = f"""
    <div class="page-header">
      <h1>{t('dash_title')}</h1>
      <p>{t('dash_subtitle')}</p>
    </div>
    <div class="refresh-note">{t('dash_refresh')}</div>"""

    return _auto_refresh(page(header + stats + active_card + completed_card, t("dash_title"), "dashboard"))

# ══════════════════════════════════════════════════════════════════════════
# Anlage (Gateway + Clients) und einzelner Miniserver
# ══════════════════════════════════════════════════════════════════════════
@app.route("/anlage/<mid>")
@login_req
def anlage(mid: str):
    group = build_index()[1].get(mid)
    if not group:
        return redirect(url_for("dashboard"))
    files = {n["mid"]: node_files(n) for n in group["members"]}
    rows  = ""
    for n in group["members"]:
        link = url_for("miniserver", mid=n["mid"])
        live = ""
        if n["active"]:
            s = n["active"][0]
            live = (f'<a class="btn btn-sm btn-success" '
                    f'href="{url_for("live_stream", ip=s["ip"], folder=s["folder"])}">{t("btn_live")}</a>')
        rows += f"""
        <tr>
          <td>{_status_badge(bool(n["active"]))}</td>
          <td>{_role_badge(n["role"])}</td>
          <td><a class="row-link mono" href="{link}">{n["serial"] or "—"}</a></td>
          <td class="mono">{n["ip"]}</td>
          <td>{_fmt_period(n["t0"], n["t1"], bool(n["active"]))}</td>
          <td>{len({d for f in files[n["mid"]] for d in f["days"]})}</td>
          <td class="size">{fmt_bytes(sum(f["size"] for f in files[n["mid"]]))}</td>
          <td><div class="actions"><a class="btn btn-sm btn-outline" href="{link}">{t("btn_open")}</a>{live}</div></td>
        </tr>"""
    table = _table([t("tbl_status"), t("tbl_role"), t("tbl_serials"), t("tbl_ip"), t("tbl_period"),
                    t("tbl_days"), t("tbl_volume"), t("tbl_actions")], rows)
    title = _node_title(group["head"])
    body = (f'<div class="page-header"><h1 class="mono">{title}</h1><p>{t("group_subtitle")}</p></div>'
            f'<div class="bc"><a href="{url_for("dashboard")}">{t("dash_title")}</a>'
            f'<span class="bc-sep">›</span><span class="mono">{title}</span></div>'
            + _picker(group, files, [n["mid"] for n in group["members"]])
            + _live_part(_card(t("group_members"), table), any(n["active"] for n in group["members"])))
    return page(body, title, "dashboard")


@app.route("/miniserver/<mid>")
@login_req
def miniserver(mid: str):
    group = build_index()[1].get(mid)
    if not group:
        return redirect(url_for("dashboard"))
    node  = next(n for n in group["members"] if n["mid"] == mid)
    files = {n["mid"]: node_files(n) for n in group["members"]}
    days: dict = {}
    for f in files[mid]:
        for d in f["days"]:
            days.setdefault(d, []).append(f)
    today, rows, month = datetime.now().strftime("%Y-%m-%d"), "", None
    for day in sorted(days, reverse=True):
        if day[:7] != month:
            month   = day[:7]
            mfiles  = [f for f in files[mid] if in_period(f, month)]
            rows += f"""
            <tr class="month" data-month="{month}">
              <td colspan="3"><span class="arrow">▸</span> {_month_label(month)}
                · {t("n_days", n=sum(d.startswith(month) for d in days))}</td>
              <td class="size">{fmt_bytes(sum(f["size"] for f in mfiles))}</td>
              <td><a class="btn btn-sm btn-primary"
                     href="{url_for('download_period', mid=mid, period=month)}">{t('btn_zip')}</a></td>
            </tr>"""
        dfiles  = days[day]
        running = next((s for s in node["active"] if day == today), None)
        live    = (f'<a class="btn btn-sm btn-success" href="{url_for("live_stream", ip=running["ip"], folder=running["folder"])}">'
                   f'{t("btn_live")}</a>') if running else ""
        rows += f"""
        <tr class="day" data-in="{month}" data-day="{day}" data-url="{url_for('day_details', mid=mid, day=day)}">
          <td><span class="arrow">▸</span> <button type="button" class="day-btn">{_day_label(day)}</button> {_status_badge(True) if running else ""}</td>
          <td>{_day_span(dfiles, day)}</td>
          <td>{len(dfiles)}</td>
          <td class="size">{fmt_bytes(sum(f["size"] for f in dfiles))}</td>
          <td><div class="actions">
            <a class="btn btn-sm btn-primary" href="{url_for('download_period', mid=mid, period=day)}">{t('btn_zip')}</a>
            {live}
            <form class="inline" method="post" action="{url_for('delete_day')}"
                  onsubmit="return confirm({js_attr(t('confirm_delete_day', day=_day_label(day), ms=_node_title(node)))})">
              <input type="hidden" name="mid" value="{mid}">
              <input type="hidden" name="day" value="{day}">
              <button class="btn btn-sm btn-danger">{t('btn_delete')}</button>
            </form>
          </div></td>
        </tr>"""
    table = _table([t("tbl_day"), t("tbl_period"), t("tbl_files"), t("tbl_volume"), t("tbl_actions")], rows)
    title = _node_title(node)
    body  = (f'<div class="page-header"><h1 class="mono">{title} {_role_badge(node["role"], "")}</h1>'
             f'<p>{t("ms_subtitle")}</p></div>'
             + _ms_breadcrumb(group, node)
             + _picker(group, files, [mid])
             + _live_part(_card(t("tbl_days"), table,
                                f'<span class="badge badge-gray">{t("n_days", n=len(days))}</span>'),
                          bool(node["active"]))
             + _MONTH_JS + _ASSIGN_JS)
    return page(body, title, "dashboard")


@app.route("/miniserver/<mid>/<day>")
@login_req
def day_details(mid: str, day: str):
    """HTML-Ausschnitt mit den Dateien eines Tages; wird in der Tagesliste aufgeklappt."""
    group = build_index()[1].get(mid)
    if not group:
        abort(404)
    node        = next(n for n in group["members"] if n["mid"] == mid)
    assignments = load_assignments()
    all_users   = sorted(load_users())
    cards = ""
    for s in node["sessions"]:
        pairs: dict = {}
        for f in session_files(s):
            if day in f["days"]:
                pairs.setdefault(f["name"].rsplit(".", 1)[0], {})[f["fmt"]] = f
        if not pairs:
            continue
        rows, hour = "", None
        for base, pair in sorted(pairs.items(), key=lambda p: min(f["t0"] for f in p[1].values()), reverse=True):
            t0   = min(f["t0"] for f in pair.values())
            t1   = max(f["t1"] for f in pair.values())
            name = datetime.fromtimestamp(t0).strftime("%H")
            if datetime.fromtimestamp(t0).strftime("%Y-%m-%d") != day:
                name = "00"                       # Datei vom Vortag, läuft über Mitternacht
            if name != hour:
                hour  = name
                rows += f'<tr class="month"><td colspan="4">{hour}:00 – {hour}:59</td></tr>'
            links = " ".join(
                f'<a class="btn btn-sm btn-success" '
                f'href="{url_for("download_file_single", folder=s["folder"], filename=pair[x]["name"])}">'
                f'.{pair[x]["name"].rsplit(".", 1)[1]} · {fmt_bytes(pair[x]["size"])}</a>'
                for x in ("log", "lxmon") if x in pair)
            rows += f"""
            <tr>
              <td>{_fmt_period(t0, t1, False)}</td>
              <td class="mono">{base}</td>
              <td class="size">{fmt_bytes(sum(f["size"] for f in pair.values()))}</td>
              <td><div class="actions">{links}</div></td>
            </tr>"""
        folder = s["folder"]
        opts = f'<option value="">{t("assign_none")}</option>' + "".join(
            f'<option value="{html.escape(u)}" {"selected" if u == assignments.get(folder) else ""}>'
            f'{html.escape(u)}</option>' for u in all_users)
        tools = (f'<div class="actions">{_status_badge(s["active"])}<label>{t("tbl_assigned_user")}</label>'
                 f'<select class="assign-sel" data-folder="{folder}">{opts}</select>'
                 f'<a class="btn btn-sm btn-outline" href="{url_for("files", folder=folder)}">{t("btn_session_folder")}</a></div>')
        cards += _card(f'{t("session_one")} {_fmt_period(s["t0"], s["t1"], s["active"])}',
                       _table([t("tbl_period"), t("files_col_filename"), t("tbl_volume"), t("btn_download")], rows), tools)
    return cards or f'<div class="empty"><p>{t("files_no_logs_folder")}</p></div>'

# ══════════════════════════════════════════════════════════════════════════
# Datei-Browser
# ══════════════════════════════════════════════════════════════════════════
@app.route("/files/")
@app.route("/files")
@login_req
def files():
    folder = request.args.get("folder", "").strip()
    cfg    = load_settings()
    LOG_BASE_DIR.mkdir(exist_ok=True)

    if not folder:
        entries = []
        for d in sorted(LOG_BASE_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if d.is_dir():
                logs   = log_files_in(d)
                size   = sum(f.stat().st_size for f in logs)
                disp_ip, disp_dt = _parse_folder(d.name)
                entries.append((d.name, disp_ip, disp_dt, len(logs), size))

        if entries:
            rows = ""
            for name, disp_ip, disp_dt, cnt, size in entries:
                rows += f"""
                <tr>
                  <td class="mono">
                    <a href="{url_for('files', folder=name)}" style="color:var(--green);font-weight:600">{disp_ip}</a>
                  </td>
                  <td style="color:var(--muted);font-size:12px">{disp_dt}</td>
                  <td>{cnt}</td>
                  <td class="size">{fmt_bytes(size)}</td>
                  <td>
                    <div class="actions">
                      <a class="btn btn-sm btn-outline" href="{url_for('files', folder=name)}">{t('btn_open')}</a>
                      <a class="btn btn-sm btn-primary" href="{url_for('download_folder', folder=name)}">{t('btn_zip_dl')}</a>
                      <form class="inline" method="post" action="{url_for('delete_folder')}"
                            onsubmit="return confirm({js_attr(t('confirm_delete_folder', name=name))})">
                        <input type="hidden" name="folder" value="{name}">
                        <button class="btn btn-sm btn-danger">{t('btn_delete')}</button>
                      </form>
                    </div>
                  </td>
                </tr>"""
            table = f"""
            <div class="tbl-wrap">
            <table>
              <thead><tr>
                <th>{t('files_col_ip')}</th><th>{t('files_col_start')}</th>
                <th>{t('files_col_logs')}</th><th>{t('files_col_size')}</th>
                <th>{t('files_col_action')}</th>
              </tr></thead>
              <tbody>{rows}</tbody>
            </table>
            </div>"""
        else:
            table = f'<div class="empty"><p>{t("files_no_logs", port=cfg["udp_port"])}</p></div>'

        bc   = f'<div class="bc"><span>{t("logs_bc")}</span></div>'
        body = (f'<div class="page-header"><h1>{t("files_title")}</h1>'
                f'<p>{t("files_subtitle")}</p></div>'
                + bc
                + f'<div class="card"><div class="card-header"><h2>{t("files_folders")}</h2></div>{table}</div>')
        return page(body, t("files_title"), "files")

    try:
        ip_dir = safe_path(LOG_BASE_DIR, folder)
    except Exception:
        abort(400)
    if not ip_dir.is_dir():
        flash(t("files_not_found"), "error")
        return redirect(url_for("files"))

    logs = sorted(log_files_in(ip_dir), key=lambda f: f.stat().st_mtime, reverse=True)
    disp_ip, disp_dt = _parse_folder(folder)
    display_ip = (f"{disp_ip}"
                  + (f" &nbsp;<span style='font-size:13px;font-weight:400;color:var(--muted)'>{disp_dt}</span>"
                     if disp_dt != "—" else ""))

    if logs:
        rows = ""
        total_size = 0
        for f in logs:
            stat  = f.stat()
            mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
            total_size += stat.st_size
            rows += f"""
            <tr>
              <td class="mono">{f.name}</td>
              <td class="size">{fmt_bytes(stat.st_size)}</td>
              <td>{mtime}</td>
              <td>
                <div class="actions">
                  <a class="btn btn-sm btn-success"
                     href="{url_for('download_file_single', folder=folder, filename=f.name)}">{t('btn_download')}</a>
                  <form class="inline" method="post" action="{url_for('delete_file')}"
                        onsubmit="return confirm({js_attr(t('confirm_delete_file', name=f.name))})">
                    <input type="hidden" name="folder"   value="{folder}">
                    <input type="hidden" name="filename" value="{f.name}">
                    <button class="btn btn-sm btn-danger">{t('btn_delete')}</button>
                  </form>
                </div>
              </td>
            </tr>"""
        table = f"""
        <div class="tbl-wrap">
        <table>
          <thead><tr>
            <th>{t('files_col_filename')}</th><th>{t('files_col_size')}</th>
            <th>{t('files_col_created')}</th><th>{t('tbl_actions')}</th>
          </tr></thead>
          <tbody>{rows}</tbody>
        </table>
        </div>
        <div style="padding:12px 16px;border-top:1px solid var(--border);background:#fafafa;font-size:12px;color:var(--muted);">
          {t('files_count', n=len(logs), size=fmt_bytes(total_size))}
        </div>"""

        zip_btn = (f'<a class="btn btn-primary" href="{url_for("download_folder", folder=folder)}">'
                   f'{t("files_zip_download", size=fmt_bytes(total_size))}</a>')
        del_btn = f"""
        <form class="inline" method="post" action="{url_for('delete_folder')}"
              onsubmit="return confirm({js_attr(t('files_confirm_folder', name=folder))})">
          <input type="hidden" name="folder" value="{folder}">
          <button class="btn btn-danger">{t('files_delete_folder')}</button>
        </form>"""
        action_bar = f'<div class="actions" style="margin-bottom:16px">{zip_btn}{del_btn}</div>'
    else:
        table = f'<div class="empty"><p>{t("files_no_logs_folder")}</p></div>'
        action_bar = ""

    bc = f"""
    <div class="bc">
      <a href="{url_for('files')}">{t('logs_bc')}</a>
      <span class="bc-sep">›</span>
      <span class="mono">{disp_ip}</span>
      {f'<span class="bc-sep">›</span><span>{disp_dt}</span>' if disp_dt != "—" else ""}
    </div>"""
    header = f"""
    <div class="page-header">
      <h1 class="mono">{display_ip}</h1>
      <p>{t('files_miniserver_logs')}</p>
    </div>"""
    body = (header + bc + action_bar
            + f'<div class="card"><div class="card-header"><h2>{t("files_log_files")}</h2></div>{table}</div>')
    return page(body, disp_ip, "files")


@app.route("/download/<folder>/<filename>")
@login_req
def download_file_single(folder: str, filename: str):
    try:
        path = safe_path(LOG_BASE_DIR, folder + "/" + filename)
    except Exception:
        abort(400)
    if not path.is_file():
        abort(404)
    add_audit(t("audit_dl_file"), f"{folder}/{filename}")
    return send_file(path, as_attachment=True, download_name=filename)


@app.route("/download/<folder>")
@login_req
def download_folder(folder: str):
    try:
        ip_dir = safe_path(LOG_BASE_DIR, folder)
    except Exception:
        abort(400)
    if not ip_dir.is_dir():
        abort(404)

    logs = log_files_in(ip_dir)
    if not logs:
        flash(t("files_no_dl"), "error")
        return redirect(url_for("files", folder=folder))

    add_audit(t("audit_dl_zip"), f"{folder} ({len(logs)} files)")
    return zip_response([(f, f.name) for f in sorted(logs)], f"loxone-debug-{folder.replace('_', '-')}.zip")


@app.route("/download_period/<mid>/<period>")
@login_req
def download_period(mid: str, period: str):
    """ZIP eines Tages oder Monats; ?mid=… (mehrfach) wählt Miniserver der Anlage, ?fmt=log|lxmon das Format."""
    group = build_index()[1].get(mid)
    if not group or not _PERIOD_RE.match(period):
        abort(404)
    wanted = request.args.getlist("mid") or [mid]
    fmt    = request.args.get("fmt", "all")
    files  = []
    for n in group["members"]:
        if n["mid"] in wanted:
            prefix = (n["role"] or "miniserver").capitalize()
            files += [(LOG_BASE_DIR / f["folder"] / f["name"], f'{prefix}_{f["folder"]}/{f["name"]}')
                      for f in node_files(n) if in_period(f, period) and fmt in ("all", f["fmt"])]
    if not files:
        flash(t("files_no_dl"), "error")
        return redirect(url_for("miniserver", mid=mid))
    add_audit(t("audit_dl_zip"), f'{period}: {", ".join(wanted)} ({len(files)} files)')
    name = re.sub(r"[^0-9A-Za-z.-]", "-", group["head"].get("serial") or group["head"]["ip"])
    return zip_response(sorted(files), f"loxone-debug-{name}-{period}.zip")


@app.route("/delete_day", methods=["POST"])
@login_req
def delete_day():
    """Löscht die Dateien eines Tages. Laufende Dateien und solche über Mitternacht bleiben erhalten."""
    global completed_streams
    mid, day = request.form.get("mid", ""), request.form.get("day", "")
    group = build_index()[1].get(mid)
    if not group:
        return redirect(url_for("dashboard"))
    node = next(n for n in group["members"] if n["mid"] == mid)
    deleted = kept = 0
    for s in node["sessions"]:
        files = [f for f in session_files(s) if day in f["days"]]
        with _lock:
            current = {Path(a[k]).name for a in active_streams.values() if a["folder"] == s["folder"]
                       for k in ("logfile", "lxmon")}
        size = 0
        for f in files:
            if f["days"] != [day] or f["name"] in current:
                kept += 1
                continue
            try:
                (LOG_BASE_DIR / f["folder"] / f["name"]).unlink()
            except OSError:
                kept += 1
                continue
            deleted += 1
            size    += f["size"]
        if not size and not files:
            continue
        folder = LOG_BASE_DIR / s["folder"]
        rest   = sorted(folder.glob("*.log"))
        with _lock:
            live = next((x for x in [*active_streams.values(), *completed_streams] if x["folder"] == s["folder"]), None)
            if live:
                live["bytes_written"] = max(0, live["bytes_written"] - size)
            if not s["active"] and live:
                if log_files_in(folder):
                    if rest:
                        live["logfile"] = str(rest[-1])
                else:
                    shutil.rmtree(folder, ignore_errors=True)
                    completed_streams = [x for x in completed_streams if x["folder"] != s["folder"]]
    if deleted:
        add_audit(t("audit_del_file"), f"{mid} {day} ({deleted} files)")
    flash(t("day_deleted", n=deleted) + (" " + t("day_kept", n=kept) if kept else ""), "success" if deleted else "error")
    return redirect(url_for("miniserver", mid=mid))


@app.route("/delete_file", methods=["POST"])
@login_req
def delete_file():
    folder   = request.form.get("folder",   "").strip()
    filename = request.form.get("filename", "").strip()
    try:
        path = safe_path(LOG_BASE_DIR, folder + "/" + filename)
    except Exception:
        flash(t("files_invalid_path"), "error")
        return redirect(url_for("files"))
    if path.is_file():
        path.unlink()
        add_audit(t("audit_del_file"), f"{folder}/{filename}")
        flash(t("files_deleted"), "success")
    else:
        flash(t("files_not_found_file"), "error")
    return redirect(url_for("files", folder=folder))


@app.route("/delete_folder", methods=["POST"])
@login_req
def delete_folder():
    folder    = request.form.get("folder", "").strip()
    next_page = request.form.get("next", "files")   # "dashboard" oder "files"
    back = url_for("dashboard" if next_page == "dashboard" else "files")
    try:
        path = safe_path(LOG_BASE_DIR, folder)
    except Exception:
        flash(t("files_invalid_path"), "error")
        return redirect(back)
    # Aktive Streams dürfen nicht gelöscht werden
    with _lock:
        active_folders = {s.get("folder") for s in active_streams.values()}
    if folder in active_folders:
        flash(t("err_delete_active"), "error")
        return redirect(back)

    if path.is_dir():
        shutil.rmtree(path)
        add_audit(t("audit_del_folder"), folder)
        flash(t("folder_deleted"), "success")
        # Aus dem In-Memory-Cache entfernen
        with _lock:
            global completed_streams
            completed_streams = [s for s in completed_streams if s.get("folder") != folder]
    else:
        flash(t("folder_not_found"), "error")
    return redirect(back)

# ══════════════════════════════════════════════════════════════════════════
# Live Stream
# ══════════════════════════════════════════════════════════════════════════
@app.route("/live/<path:ip>")
@login_req
def live_stream(ip: str):
    want_folder = request.args.get("folder", "")
    with _lock:
        active_s = _stream_by_display_ip(ip, want_folder)
        is_active = active_s is not None
        if is_active:
            logfile = active_s["logfile"]
            folder  = active_s.get("folder", ip.replace(".", "_"))
        else:
            match   = (next((s for s in completed_streams if want_folder and s.get("folder") == want_folder), None)
                       or next((s for s in completed_streams if s["ip"] == ip), None))
            logfile = match["logfile"] if match else None
            folder  = match.get("folder", ip.replace(".", "_")) if match else ip.replace(".", "_")

    if not logfile:
        flash(t("live_no_log"), "error")
        return redirect(url_for("dashboard"))

    status_badge = (
        '<span class="live-badge"><span class="pulse pulse-green"></span>LIVE</span>'
        if is_active else
        f'<span class="badge badge-gray">{t("badge_ended")}</span>'
    )
    ended_msg = json.dumps(t("live_ended"))

    body = f"""
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;flex-wrap:wrap;gap:10px">
      <div>
        <div class="page-header" style="margin-bottom:0">
          <h1 class="mono" style="display:inline">{ip}</h1>
          &nbsp;&nbsp;{status_badge}
        </div>
        <p style="font-size:13px;color:var(--muted);margin-top:4px">{t('live_subtitle')}</p>
      </div>
      <div class="actions">
        <a class="btn btn-secondary" href="{url_for('files', folder=folder)}">{t('btn_folder')}</a>
        <a class="btn btn-primary"   href="{url_for('download_folder', folder=folder)}">{t('btn_zip_dl')}</a>
        <a class="btn btn-secondary" href="{url_for('dashboard')}">&#8592; {t('nav_dashboard')}</a>
      </div>
    </div>
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
      <span style="font-size:12px;color:var(--muted)">{t('live_lines')} <strong id="line-count">—</strong> {t('live_lines2')}</span>
      <label style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px;cursor:pointer">
        <input type="checkbox" id="autoscroll" checked> {t('live_autoscroll')}
      </label>
    </div>
    <div class="terminal" id="terminal">
      <div style="color:#58a6ff;padding:8px 0">{t('live_connecting')}</div>
    </div>
    <script>
    var lastCount = 0;
    var ip = {json.dumps(ip)};
    var active = {'true' if is_active else 'false'};
    function fetchLines() {{
      fetch('/api/tail/' + encodeURIComponent(ip) + '?after=' + lastCount + '&folder=' + encodeURIComponent({json.dumps(folder)}))
        .then(function(r){{ return r.json(); }})
        .then(function(d){{
          var term = document.getElementById('terminal');
          if (d.lines && d.lines.length > 0) {{
            if (lastCount === 0) term.innerHTML = '';
            d.lines.forEach(function(l) {{
              var div = document.createElement('div');
              div.className = 'ln';
              div.textContent = l;
              term.appendChild(div);
            }});
            lastCount = d.total;
            document.getElementById('line-count').textContent = d.total;
            if (document.getElementById('autoscroll').checked)
              term.scrollTop = term.scrollHeight;
          }}
          if (!d.active && lastCount > 0) {{
            var div = document.createElement('div');
            div.style.color='#f0883e'; div.style.padding='8px 0';
            div.textContent = {ended_msg};
            term.appendChild(div);
            return;
          }}
          if (active || d.active) setTimeout(fetchLines, 2000);
        }})
        .catch(function(){{ setTimeout(fetchLines, 3000); }});
    }}
    fetchLines();
    </script>"""
    return page(body, f"Live: {ip}", "dashboard")


@app.route("/api/tail/<path:ip>")
@login_req
def api_tail(ip: str):
    after = int(request.args.get("after", 0))
    want_folder = request.args.get("folder", "")
    with _lock:
        active_s  = _stream_by_display_ip(ip, want_folder)
        is_active = active_s is not None
        logfile   = active_s["logfile"] if is_active else None
        if not is_active:
            match = (next((s for s in completed_streams if want_folder and s.get("folder") == want_folder), None)
                     or next((s for s in completed_streams if s["ip"] == ip), None))
            logfile = match["logfile"] if match else None

    if not logfile or not Path(logfile).is_file():
        return jsonify({"lines": [], "total": 0, "active": False})

    try:
        with open(logfile, "r", encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
        total = len(all_lines)
        if after == 0:
            lines = [l.rstrip() for l in all_lines[-200:]]
            return jsonify({"lines": lines, "total": total, "active": is_active})
        new_lines = [l.rstrip() for l in all_lines[after:]]
        return jsonify({"lines": new_lines, "total": total, "active": is_active})
    except Exception as e:
        return jsonify({"lines": [], "total": 0, "active": False, "error": str(e)})

# ══════════════════════════════════════════════════════════════════════════
# Benutzerverwaltung
# ══════════════════════════════════════════════════════════════════════════
@app.route("/users")
@admin_req
def users():
    all_users = load_users()

    rows = ""
    for uname, info in sorted(all_users.items()):
        is_self  = uname == session["user"]
        role_cls = "role-admin" if info.get("role") == "admin" else "role-user"
        role_lbl = t("users_admin") if info.get("role") == "admin" else t("users_user")
        you      = f' <span style="font-size:11px;color:var(--muted)">{t("users_you")}</span>' if is_self else ""
        del_btn  = "" if is_self else f"""
            <form class="inline" method="post" action="{url_for('user_delete')}"
                  onsubmit="return confirm({js_attr(t('confirm_delete_user', name=uname))})">
              <input type="hidden" name="username" value="{uname}">
              <button class="btn btn-sm btn-danger">{t('btn_delete')}</button>
            </form>"""
        rows += f"""
        <tr>
          <td><strong>{uname}</strong>{you}</td>
          <td><span class="{role_cls}">{role_lbl}</span></td>
          <td>
            <div class="actions">
              <a class="btn btn-sm btn-secondary" href="{url_for('user_edit', username=uname)}">{t('btn_edit')}</a>
              {del_btn}
            </div>
          </td>
        </tr>"""

    user_table = f"""
    <div class="card">
      <div class="card-header">
        <h2>{t('users_col_name')}</h2>
        <span class="badge badge-gray">{t('badge_total', n=len(all_users))}</span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th>{t('users_col_name')}</th><th>{t('users_col_role')}</th><th>{t('tbl_actions')}</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>"""

    add_form = f"""
    <div class="card">
      <div class="card-header"><h2>{t('users_new')}</h2></div>
      <div class="card-body">
        <form method="post" action="{url_for('user_add')}">
          <div class="form-row">
            <div class="form-group">
              <label>{t('users_col_name')}</label>
              <input name="username" required autocomplete="off">
            </div>
            <div class="form-group">
              <label>{t('users_edit_pw')}</label>
              <input type="password" name="password" required autocomplete="new-password">
            </div>
            <div class="form-group">
              <label>{t('users_col_role')}</label>
              <select name="role">
                <option value="user">{t('users_user')}</option>
                <option value="admin">{t('users_admin')}</option>
              </select>
            </div>
            <div class="form-group" style="justify-content:flex-end">
              <button class="btn btn-primary">{t('btn_create')}</button>
            </div>
          </div>
        </form>
      </div>
    </div>"""

    header = f"""
    <div class="page-header">
      <h1>{t('users_title')}</h1>
      <p>{t('users_subtitle')}</p>
    </div>"""
    return page(header + user_table + add_form, t("users_title"), "users")


@app.route("/users/add", methods=["POST"])
@admin_req
def user_add():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role     = request.form.get("role", "user")
    users    = load_users()
    if not username or not password:
        flash(t("users_err_empty"), "error")
    elif username in users:
        flash(t("users_err_exists"), "error")
    elif role not in ("admin", "user"):
        flash(t("users_err_role"), "error")
    else:
        users[username] = {"password": hash_pw(password), "role": role}
        save_users(users)
        role_lbl = t("users_admin") if role == "admin" else t("users_user")
        add_audit(t("audit_user_add"), f"{username} ({t('users_col_role')}: {role_lbl})")
        flash(t("users_created", name=username), "success")
    return redirect(url_for("users"))


@app.route("/users/edit/<username>", methods=["GET", "POST"])
@admin_req
def user_edit(username: str):
    all_users = load_users()
    if username not in all_users:
        flash(t("users_err_not_found"), "error")
        return redirect(url_for("users"))

    if request.method == "POST":
        new_pw   = request.form.get("password", "").strip()
        new_role = request.form.get("role", "")
        if new_pw:
            all_users[username]["password"] = hash_pw(new_pw)
        if new_role in ("admin", "user"):
            if username == session["user"] and new_role != "admin":
                admins = [u for u, v in all_users.items() if v.get("role") == "admin"]
                if len(admins) <= 1:
                    flash(t("users_err_last_admin_role"), "error")
                    return redirect(url_for("user_edit", username=username))
            all_users[username]["role"] = new_role
        save_users(all_users)
        changes = []
        if new_pw:                       changes.append(t("audit_pw_changed"))
        if new_role in ("admin", "user"): changes.append(f"{t('audit_role')}: {new_role}")
        add_audit(t("audit_user_edit"),
                  f"{username} – {', '.join(changes) if changes else t('audit_no_change')}")
        flash(t("users_updated", name=username), "success")
        return redirect(url_for("users"))

    info      = all_users[username]
    is_self   = username == session["user"]
    role_opts = "".join(
        f'<option value="{r}" {"selected" if info["role"]==r else ""}>'
        f'{t("users_admin") if r=="admin" else t("users_user")}</option>'
        for r in ("user", "admin")
    )
    dis_role = f'disabled title="{t("users_edit_role_disabled")}"' if is_self else ""

    bc = f"""
    <div class="bc">
      <a href="{url_for('users')}">{t('nav_users')}</a>
      <span class="bc-sep">›</span>
      <span>{username}</span>
    </div>"""
    form = f"""
    <div class="card" style="max-width:480px">
      <div class="card-header"><h2>{t('users_edit_title', name=username)}</h2></div>
      <div class="card-body">
        <form method="post">
          <div class="form-group" style="margin-bottom:16px">
            <label>{t('users_edit_pw')} <span style="font-weight:400;text-transform:none;color:#aaa">{t('users_edit_pw_hint')}</span></label>
            <input type="password" name="password" autocomplete="new-password">
          </div>
          <div class="form-group" style="margin-bottom:24px">
            <label>{t('users_edit_role')}</label>
            <select name="role" {dis_role}>{role_opts}</select>
          </div>
          <div class="actions">
            <button class="btn btn-primary">{t('btn_save')}</button>
            <a class="btn btn-secondary" href="{url_for('users')}">{t('btn_cancel')}</a>
          </div>
        </form>
      </div>
    </div>"""
    header = f'<div class="page-header"><h1>{t("users_page", name=username)}</h1></div>'
    return page(header + bc + form, t("users_page", name=username), "users")


@app.route("/users/delete", methods=["POST"])
@admin_req
def user_delete():
    username  = request.form.get("username", "").strip()
    all_users = load_users()
    if username == session["user"]:
        flash(t("users_err_self"), "error")
    elif username not in all_users:
        flash(t("users_err_not_found"), "error")
    else:
        admins = [u for u, v in all_users.items() if v.get("role") == "admin"]
        if all_users[username].get("role") == "admin" and len(admins) <= 1:
            flash(t("users_err_last_admin_del"), "error")
        else:
            del all_users[username]
            save_users(all_users)
            add_audit(t("audit_user_del"), username)
            flash(t("users_deleted", name=username), "success")
    return redirect(url_for("users"))

# ══════════════════════════════════════════════════════════════════════════
# Einstellungen
# ══════════════════════════════════════════════════════════════════════════
@app.route("/einstellungen", methods=["GET", "POST"])
@admin_req
def einstellungen():
    cfg = load_settings()
    port_changed = False

    if request.method == "POST":
        old_cfg = dict(cfg)
        try:
            http_port    = int(request.form.get("http_port",             cfg["http_port"]))
            udp_port     = int(request.form.get("udp_port",              cfg["udp_port"]))
            timeout      = int(request.form.get("stream_timeout",        cfg["stream_timeout"]))
            auto_delete  = int(request.form.get("auto_delete_days",      cfg["auto_delete_days"]))
            max_storage  = float(request.form.get("max_storage_gb",      cfg.get("max_storage_gb", 0)))
            max_log_size = int(request.form.get("max_log_size_mb",       cfg.get("max_log_size_mb", 10)))
            if not (1 <= http_port <= 65535 and 1 <= udp_port <= 65535):
                raise ValueError
            if not (1 <= timeout <= 3600) or auto_delete < 0 or max_storage < 0 or max_log_size < 1:
                raise ValueError
        except (ValueError, TypeError):
            flash(t("settings_err"), "error")
            return redirect(url_for("einstellungen"))

        cfg = {**old_cfg, "http_port": http_port, "udp_port": udp_port,
               "stream_timeout": timeout, "auto_delete_days": auto_delete,
               "max_storage_gb": max_storage, "max_log_size_mb": max_log_size}
        save_settings(cfg)

        changes = []
        if old_cfg["http_port"]                         != http_port:    changes.append(f"HTTP Port {old_cfg['http_port']} → {http_port}");                   port_changed = True
        if old_cfg["udp_port"]                          != udp_port:     changes.append(f"UDP Port {old_cfg['udp_port']} → {udp_port}");                      port_changed = True
        if old_cfg["stream_timeout"]                    != timeout:      changes.append(f"Timeout {old_cfg['stream_timeout']} → {timeout} s")
        if old_cfg["auto_delete_days"]                  != auto_delete:  changes.append(f"Auto-Delete {old_cfg['auto_delete_days']} → {auto_delete} d")
        if old_cfg.get("max_storage_gb", 0)             != max_storage:  changes.append(f"Max. Storage {old_cfg.get('max_storage_gb', 0)} → {max_storage} GB")
        if old_cfg.get("max_log_size_mb", 10)           != max_log_size: changes.append(f"Max. Log Size {old_cfg.get('max_log_size_mb', 10)} → {max_log_size} MB")

        if changes:
            add_audit(t("audit_settings"), "; ".join(changes))
            flash(t("settings_saved_restart") if port_changed else t("settings_saved"), "success")
        else:
            flash(t("settings_no_change"), "success")
        return redirect(url_for("einstellungen"))

    auto_del_val  = cfg.get("auto_delete_days", 0)
    max_store_val = cfg.get("max_storage_gb", 0)
    max_log_val   = cfg.get("max_log_size_mb", 10)

    body = f"""
    <div class="page-header">
      <h1>{t('settings_title')}</h1>
      <p>{t('settings_subtitle')}</p>
    </div>
    <div class="card">
      <div class="card-header"><h2>{t('settings_params')}</h2></div>
      <div class="card-body">
        <form method="post" style="max-width:480px">
          <div class="form-group" style="margin-bottom:18px">
            <label>{t('settings_http_port')} <span style="font-weight:400;text-transform:none;color:#aaa">{t('settings_http_port_hint')}</span></label>
            <input type="number" name="http_port" value="{cfg['http_port']}" min="1" max="65535" required>
          </div>
          <div class="form-group" style="margin-bottom:18px">
            <label>{t('settings_udp_port')} <span style="font-weight:400;text-transform:none;color:#aaa">{t('settings_udp_port_hint')}</span></label>
            <input type="number" name="udp_port" value="{cfg['udp_port']}" min="1" max="65535" required>
          </div>
          <div class="form-group" style="margin-bottom:18px">
            <label>{t('settings_timeout')} <span style="font-weight:400;text-transform:none;color:#aaa">{t('settings_timeout_hint')}</span></label>
            <input type="number" name="stream_timeout" value="{cfg['stream_timeout']}" min="1" max="3600" required>
          </div>
          <div class="form-group" style="margin-bottom:18px">
            <label>{t('settings_auto_delete')} <span style="font-weight:400;text-transform:none;color:#aaa">{t('settings_auto_delete_hint')}</span></label>
            <input type="number" name="auto_delete_days" value="{auto_del_val}" min="0" max="3650" required>
          </div>
          <div class="form-group" style="margin-bottom:18px">
            <label>{t('settings_max_storage')} <span style="font-weight:400;text-transform:none;color:#aaa">{t('settings_max_storage_hint')}</span></label>
            <input type="number" name="max_storage_gb" value="{max_store_val}" min="0" max="10000" step="0.1" required>
          </div>
          <div class="form-group" style="margin-bottom:28px">
            <label>{t('settings_log_size')} <span style="font-weight:400;text-transform:none;color:#aaa">{t('settings_log_size_hint')}</span></label>
            <input type="number" name="max_log_size_mb" value="{max_log_val}" min="1" max="10000" required>
          </div>
          <div class="actions">
            <button class="btn btn-primary">{t('btn_save')}</button>
          </div>
        </form>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="card-header"><h2>{t('settings_current')}</h2></div>
      <div class="card-body" style="display:grid;grid-template-columns:repeat(6,1fr);gap:14px">
        <div class="stat-card accent"><div class="val">{cfg['http_port']}</div><div class="lbl">HTTP Port</div></div>
        <div class="stat-card accent"><div class="val">{cfg['udp_port']}</div><div class="lbl">UDP Port</div></div>
        <div class="stat-card accent"><div class="val">{cfg['stream_timeout']} s</div><div class="lbl">{t('settings_timeout_lbl')}</div></div>
        <div class="stat-card {'accent' if auto_del_val > 0 else ''}">
          <div class="val" style="font-size:20px">{f'{auto_del_val} d' if auto_del_val > 0 else t('settings_auto_delete_off')}</div>
          <div class="lbl">{t('settings_auto_delete_lbl')}</div>
        </div>
        <div class="stat-card {'accent' if max_store_val > 0 else ''}">
          <div class="val" style="font-size:20px">{f'{max_store_val:g} GB' if max_store_val > 0 else t('settings_max_storage_off')}</div>
          <div class="lbl">{t('settings_max_storage_lbl')}</div>
        </div>
        <div class="stat-card accent">
          <div class="val" style="font-size:20px">{max_log_val} MB</div>
          <div class="lbl">{t('settings_log_size_lbl')}</div>
        </div>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="card-header"><h2>{t('update_title')}</h2><span id="upd-badge"></span></div>
      <div class="card-body">
        <p id="upd-msg" style="font-size:13px;color:var(--muted);margin-bottom:16px;min-height:18px"></p>
        <div class="actions">
          <button class="btn btn-secondary" id="btn-check" onclick="doCheck()">{t('update_btn_check')}</button>
          <button class="btn btn-primary"   id="btn-pull"  onclick="doPull()"  style="display:none">{t('update_btn_pull')}</button>
        </div>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="card-header"><h2>{t('settings_restart_title')}</h2></div>
      <div class="card-body">
        <p style="font-size:13px;color:var(--muted);margin-bottom:16px">{t('settings_restart_desc')}</p>
        <form method="post" action="{url_for('restart_server')}"
              onsubmit="return confirm({js_attr(t('confirm_restart'))})">
          <button class="btn btn-danger">{t('btn_restart')}</button>
        </form>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="card-header"><h2>{t('api_title')}</h2></div>
      <div class="card-body">
        <p style="font-size:13px;color:var(--muted);margin-bottom:12px">{t('api_desc')}</p>
        <p class="mono" style="margin-bottom:8px">GET {html.escape(url_for('api_sessions', _external=True))}</p>
        <p class="mono" style="margin-bottom:16px;word-break:break-all">X-API-Key: {html.escape(api_key())}</p>
        <form method="post" action="{url_for('api_new_key')}"
              onsubmit="return confirm({js_attr(t('api_confirm_new'))})">
          <button class="btn btn-secondary">{t('api_btn_new')}</button>
        </form>
      </div>
    </div>
    <script>
    function setMsg(txt, color) {{
      var el = document.getElementById('upd-msg');
      el.textContent = txt;
      el.style.color = color || 'var(--muted)';
    }}
    function setBadge(html) {{ document.getElementById('upd-badge').innerHTML = html; }}

    function doCheck() {{
      var btn = document.getElementById('btn-check');
      btn.disabled = true; btn.textContent = '{t("update_checking")}';
      setMsg(''); setBadge('');
      document.getElementById('btn-pull').style.display = 'none';
      fetch('{url_for("api_check_update")}', {{method:'POST'}})
        .then(function(r){{ return r.json(); }})
        .then(function(d){{
          btn.disabled = false; btn.textContent = '{t("update_btn_check")}';
          if (!d.ok) {{
            setBadge('<span class="badge" style="background:#e65100;color:#fff">Error</span>');
            setMsg(d.msg, 'var(--danger)');
          }} else if (d.up_to_date) {{
            setBadge('<span class="badge badge-green">&#10003; {t("update_status_ok")}</span>');
            setMsg('Local: ' + d.current + '  ·  Remote: ' + d.remote);
          }} else {{
            setBadge('<span class="badge" style="background:#e65100;color:#fff">&#9650; {t("update_status_available")}</span>');
            setMsg('Local: ' + d.current + '  →  Remote: ' + d.remote, '#e65100');
            document.getElementById('btn-pull').style.display = 'inline-block';
          }}
        }})
        .catch(function(e){{ btn.disabled=false; btn.textContent='{t("update_btn_check")}'; setMsg(String(e),'var(--danger)'); }});
    }}

    function doPull() {{
      var btn = document.getElementById('btn-pull');
      btn.disabled = true; btn.textContent = '{t("update_pulling")}';
      setMsg('');
      fetch('{url_for("api_git_pull")}', {{method:'POST'}})
        .then(function(r){{ return r.json(); }})
        .then(function(d){{
          btn.disabled = false; btn.textContent = '{t("update_btn_pull")}';
          if (d.ok) {{
            setMsg('{t("update_pull_ok")} ' + d.msg, 'var(--green)');
            document.getElementById('btn-pull').style.display = 'none';
          }} else {{
            setMsg('{t("update_pull_fail")}: ' + d.msg, 'var(--danger)');
          }}
        }})
        .catch(function(e){{ btn.disabled=false; btn.textContent='{t("update_btn_pull")}'; setMsg(String(e),'var(--danger)'); }});
    }}
    </script>"""
    return page(body, t("settings_title"), "einstellungen")

# ══════════════════════════════════════════════════════════════════════════
# Server-Neustart
# ══════════════════════════════════════════════════════════════════════════
@app.route("/restart", methods=["POST"])
@admin_req
def restart_server():
    add_audit(t("audit_restart"), f"{session.get('user','?')} ({request.remote_addr})")

    def do_restart():
        time.sleep(1.5)
        try:
            subprocess.Popen([sys.executable] + sys.argv, close_fds=True, creationflags=0)
        except TypeError:
            subprocess.Popen([sys.executable] + sys.argv, close_fds=True)
        os._exit(0)

    threading.Thread(target=do_restart, daemon=False).start()

    body = f"""
    <div class="page-header" style="text-align:center;padding-top:60px">
      <h1>{t('restart_title')}</h1>
      <p style="margin-top:8px">{t('restart_subtitle')}</p>
    </div>
    <div class="card" style="max-width:400px;margin:24px auto">
      <div class="card-body" style="text-align:center;padding:40px">
        <div style="font-size:40px;margin-bottom:16px;animation:spin 1s linear infinite;display:inline-block">&#8635;</div>
        <p style="color:var(--muted);font-size:13px">{t('restart_connecting')}</p>
      </div>
    </div>
    <style>@keyframes spin{{from{{transform:rotate(0deg)}}to{{transform:rotate(360deg)}}}}</style>
    <script>
    setTimeout(function(){{
      var i = setInterval(function(){{
        fetch('/login').then(function(r){{ if(r.ok){{ clearInterval(i); location.href='/'; }} }}).catch(function(){{}});
      }}, 1000);
    }}, 2500);
    </script>"""
    return page(body, t("restart_title"), "einstellungen")

# ══════════════════════════════════════════════════════════════════════════
# Update-Routen (AJAX)
# ══════════════════════════════════════════════════════════════════════════
@app.route("/api/check_update", methods=["POST"])
@admin_req
def api_check_update():
    if _use_git():
        method = "git"
        rc, _, err = _git("fetch", "origin", timeout=20)
        if rc != 0:
            return jsonify({"ok": False, "msg": err or "fetch failed"})
        _, local,  _ = _git("rev-parse", "HEAD")
        _, remote, _ = _git("rev-parse", f"origin/{GITHUB_BRANCH}")
        up_to_date = (local == remote) or not local or not remote
    else:
        method = "download"
        try:
            remote = _remote_commit()
        except Exception as e:
            return jsonify({"ok": False, "msg": f"GitHub nicht erreichbar: {e}"})
        local = _local_commit()
        up_to_date = local == remote
    add_audit(t("audit_update_check"),
              f"[{method}] local={local[:7] or '?'}  remote={remote[:7]}  {'up-to-date' if up_to_date else 'UPDATE AVAILABLE'}",
              user=session.get("user", "?"))
    return jsonify({"ok": True, "up_to_date": up_to_date, "method": method,
                    "current": local[:7] or VERSION, "remote": remote[:7]})

@app.route("/api/git_pull", methods=["POST"])
@admin_req
def api_git_pull():
    if _use_git():
        rc, out, err = _git("pull", timeout=60)
        msg, ok = out or err, rc == 0
    else:
        try:
            sha = _remote_commit()
            changed = _install_from_zip(sha)
            ok = True
            msg = (f"{sha[:7]}: {len(changed)} Datei(en) aktualisiert ({', '.join(changed)})"
                   if changed else f"{sha[:7]}: keine Dateien geändert")
        except Exception as e:
            ok, msg = False, str(e)
    add_audit(t("audit_git_pull"), msg[:200], user=session.get("user", "?"))
    return jsonify({"ok": ok, "msg": msg})

# ══════════════════════════════════════════════════════════════════════════
# API: Sessions auslesen
# ══════════════════════════════════════════════════════════════════════════
def _api_authorized() -> bool:
    if session.get("user") in load_users():
        return True
    given = request.headers.get("X-API-Key") or request.args.get("key", "")
    return secrets.compare_digest(given.encode(), api_key().encode())

@app.route("/api/sessions")
def api_sessions():
    """Aktive Sessions als JSON; ?status=ended oder ?status=all für beendete bzw. alle."""
    if not _api_authorized():
        return jsonify({"error": "unauthorized"}), 401
    status = request.args.get("status", "active")
    if status not in ("active", "ended", "all"):
        return jsonify({"error": "status must be active, ended or all"}), 400

    def iso(ts: float) -> str:
        return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")

    now, result = time.time(), []
    for g in build_index()[0]:
        gateways   = [n for n in g["members"] if n["role"] == "gateway"]
        gw_serial  = next((s["serial"] for n in gateways for s in n["sessions"] if s.get("serial")), None)
        for n in g["members"]:
            for s in n["sessions"]:
                if status != "all" and s["active"] != (status == "active"):
                    continue
                result.append({
                    "status":           "active" if s["active"] else "ended",
                    "ip":               s["ip"],
                    "source_ip":        s.get("ext_ip") or None,
                    "serial":           s.get("serial") or None,      # null, bis sie vollständig bekannt ist
                    "serial_suffix":    s.get("mac_tail") or None,
                    "role":             n["role"] or None,
                    "gateway_serial":   gw_serial,
                    "start":            iso(s["t0"]),
                    "last_packet":      iso(s["t1"]),
                    "duration_seconds": max(0, int((now if s["active"] else s["t1"]) - s["t0"])),
                    "bytes":            s["bytes_written"],
                    "folder":           s["folder"],
                })
    result.sort(key=lambda r: r["last_packet"], reverse=True)
    return jsonify({"version": VERSION, "time": iso(now), "count": len(result), "sessions": result})

@app.route("/api/new_key", methods=["POST"])
@admin_req
def api_new_key():
    cfg = load_settings()
    cfg["api_key"] = secrets.token_hex(24)
    save_settings(cfg)
    add_audit(t("audit_settings"), t("api_title"))
    flash(t("api_new_ok"), "success")
    return redirect(url_for("einstellungen"))

# ══════════════════════════════════════════════════════════════════════════
# Zuordnung (User-Assignment pro Session)
# ══════════════════════════════════════════════════════════════════════════
@app.route("/api/assign", methods=["POST"])
@login_req
def api_assign():
    folder = request.form.get("folder", "").strip()
    user   = request.form.get("user",   "").strip()
    if not folder:
        return jsonify({"ok": False})
    save_assignment(folder, user)
    return jsonify({"ok": True})

# ══════════════════════════════════════════════════════════════════════════
# Verlauf (Audit Log)
# ══════════════════════════════════════════════════════════════════════════
@app.route("/verlauf")
@admin_req
def verlauf():
    with _audit_lock:
        try:
            log = json.loads(AUDIT_FILE.read_text(encoding="utf-8")) if AUDIT_FILE.exists() else []
        except Exception:
            log = []

    if log:
        rows = ""
        for e in log:
            action_lower = e["action"].lower()
            action_cls = ""
            if any(w in action_lower for w in ["gelöscht", "deleted", "auto-del"]):
                action_cls = 'style="color:var(--danger);font-weight:600"'
            elif any(w in action_lower for w in ["download"]):
                action_cls = 'style="color:var(--green-dark);font-weight:600"'
            elif any(w in action_lower for w in ["fehlgeschlagen", "failed", "neustart", "restart"]):
                action_cls = 'style="color:#e65100;font-weight:600"'
            elif any(w in action_lower for w in ["gestartet", "started"]):
                action_cls = 'style="color:var(--green);font-weight:600"'
            elif any(w in action_lower for w in ["beendet", "ended"]):
                action_cls = 'style="color:var(--muted);font-weight:600"'
            rows += f"""
            <tr>
              <td class="mono" style="white-space:nowrap;font-size:12px">{e['ts']}</td>
              <td><strong>{e['user']}</strong></td>
              <td {action_cls}>{e['action']}</td>
              <td style="color:var(--muted);font-size:12px">{e.get('detail','')}</td>
            </tr>"""
        table = f"""
        <div class="tbl-wrap">
        <table>
          <thead><tr>
            <th>{t('history_col_ts')}</th><th>{t('history_col_user')}</th>
            <th>{t('history_col_action')}</th><th>{t('history_col_detail')}</th>
          </tr></thead>
          <tbody>{rows}</tbody>
        </table>
        </div>"""
    else:
        table = f'<div class="empty"><p>{t("history_empty")}</p></div>'

    header = f"""
    <div class="page-header">
      <h1>{t('history_title')}</h1>
      <p>{t('history_subtitle')}</p>
    </div>"""
    body = (header
            + f'<div class="card"><div class="card-header">'
            + f'<h2>{t("history_log")}</h2>'
            + f'<span class="badge badge-gray">{t("history_entries", n=len(log))}</span>'
            + f'</div>{table}</div>')
    return page(body, t("history_title"), "verlauf")

# ══════════════════════════════════════════════════════════════════════════
# Start
# ══════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    LOG_BASE_DIR.mkdir(exist_ok=True)
    load_users()
    api_key()
    _load_existing_sessions()

    for target in (udp_listener, stream_monitor, _scan_old_sessions):
        threading.Thread(target=target, daemon=True).start()

    cfg = load_settings()
    print(f"[WEB] Webinterface auf http://0.0.0.0:{cfg['http_port']}")
    print(f"[WEB] Login: admin / admin  -- nach erstem Login bitte aendern!")
    app.run(host="0.0.0.0", port=cfg["http_port"], debug=False, use_reloader=False)
